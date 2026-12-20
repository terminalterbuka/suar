package runbooks

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/ssh"
)

func setupScheduleTestFixture(t *testing.T, clock func() time.Time, runner ScriptRunner) (*Service, *failingAuditWriter, Actor, int64, int64) {
	t.Helper()
	db := database.OpenTestDB(t)
	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	uid := insertTestUser(t, db, "sched-admin")
	srvID := insertTestServer(t, db, "sched-node-1", "10.0.0.1")
	aud := &failingAuditWriter{}
	svc := NewService(ServiceOptions{
		DB:                    db,
		Audit:                 aud,
		Resolver:              &fakeResolver{hostMap: map[int64]string{srvID: "10.0.0.1"}},
		Runner:                runner,
		Log:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:                 clock,
		SchedulePollInterval:  20 * time.Millisecond,
		ScheduleLeaseDuration: 30 * time.Second,
		MisfireGraceWindow:    2 * time.Minute,
	})
	actor := Actor{ID: uid, Username: "sched-admin"}
	rb, err := svc.Create(ctx, actor, CreateRequest{
		Name:             "Scheduled Echo",
		Script:           "echo ok",
		Interpreter:      InterpreterSH,
		TimeoutSeconds:   30,
		MaxConcurrency:   2,
		DefaultScopeType: ScopeServer,
		DefaultScopeID:   &srvID,
	})
	if err != nil {
		t.Fatalf("create runbook: %v", err)
	}
	return svc, aud, actor, rb.ID, srvID
}

func TestScheduleCRUDPauseResumeAndDeletePreservesHistory(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	runner := &fakeRunner{fn: func(_ context.Context, _ server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
		return ssh.RunbookCommandResult{ExitCode: 0, Output: []byte("ok\n")}, nil
	}}
	svc, aud, actor, rbID, srvID := setupScheduleTestFixture(t, clock, runner)
	defer func() { _ = svc.Shutdown(context.Background()) }()

	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	cron := "0 * * * *"
	sc, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:          "Hourly Check",
		RunbookID:     rbID,
		ScheduleType:  ScheduleTypeRecurring,
		CronExpr:      &cron,
		Timezone:      "Asia/Jakarta",
		ScopeType:     ScopeServer,
		ScopeID:       &srvID,
		OverlapPolicy: OverlapPolicySkip,
		MisfirePolicy: MisfirePolicySkip,
	})
	if err != nil {
		t.Fatalf("CreateSchedule: %v", err)
	}
	if sc.NextRunAt == nil || !sc.NextRunAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("nextRunAt = %v, want %v", sc.NextRunAt, now.Add(time.Hour))
	}

	// Pause, advance clock by 3 hours, resume -> next_run_at must recompute from NOW (14:00Z).
	disabled := false
	paused, err := svc.UpdateSchedule(ctx, actor, sc.ID, ScheduleUpdateRequest{Enabled: &disabled})
	if err != nil || paused.Enabled || paused.NextRunAt != nil {
		t.Fatalf("pause failed: %+v err=%v", paused, err)
	}
	now = now.Add(3 * time.Hour)
	enabled := true
	resumed, err := svc.UpdateSchedule(ctx, actor, sc.ID, ScheduleUpdateRequest{Enabled: &enabled})
	if err != nil || !resumed.Enabled || resumed.NextRunAt == nil || !resumed.NextRunAt.Equal(time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)) {
		t.Fatalf("resume recompute failed: %+v err=%v", resumed, err)
	}

	// Run Now creates a linked run; deleting the schedule preserves the run with schedule_id = NULL.
	det, err := svc.RunNowSchedule(ctx, actor, sc.ID)
	if err != nil {
		t.Fatalf("RunNowSchedule: %v", err)
	}
	if det.Run.TriggerType != TriggerScheduleManualNow || det.Run.ScheduleID == nil || *det.Run.ScheduleID != sc.ID {
		t.Fatalf("unexpected run metadata: %+v", det.Run)
	}
	time.Sleep(150 * time.Millisecond)

	if err := svc.DeleteSchedule(ctx, actor, sc.ID); err != nil {
		t.Fatalf("DeleteSchedule: %v", err)
	}
	hist, err := svc.GetRun(ctx, det.Run.ID)
	if err != nil {
		t.Fatalf("GetRun after schedule delete: %v", err)
	}
	if hist.Run.ScheduleID != nil {
		t.Fatalf("expected schedule_id NULL after delete, got %v", *hist.Run.ScheduleID)
	}

	aud.mu.Lock()
	var sawCreate, sawUpdate, sawExec, sawDelete bool
	for _, ev := range aud.events {
		switch ev.Action {
		case audit.ActionRunbookScheduleCreated:
			sawCreate = true
		case audit.ActionRunbookScheduleUpdated:
			sawUpdate = true
		case audit.ActionRunbookScheduleExecuted:
			sawExec = true
		case audit.ActionRunbookScheduleDeleted:
			sawDelete = true
		}
	}
	aud.mu.Unlock()
	if !sawCreate || !sawUpdate || !sawExec || !sawDelete {
		t.Fatalf("missing audit events: create=%v update=%v exec=%v delete=%v", sawCreate, sawUpdate, sawExec, sawDelete)
	}
}

func TestSchedulerConcurrentClaimSingleFireAndOneTimeAutoDisable(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := now
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	var calls atomic.Int32
	runner := &fakeRunner{fn: func(_ context.Context, _ server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
		calls.Add(1)
		time.Sleep(30 * time.Millisecond)
		return ssh.RunbookCommandResult{ExitCode: 0, Output: []byte("done\n")}, nil
	}}

	svc1, _, actor, rbID, srvID := setupScheduleTestFixture(t, clock, runner)
	defer func() { _ = svc1.Shutdown(context.Background()) }()

	// Second service instance pointing at the same DB simulates multi-instance deployment.
	svc2 := NewService(ServiceOptions{
		DB:                    svc1.store.db,
		Audit:                 &failingAuditWriter{},
		Resolver:              svc1.resolver,
		Runner:                runner,
		Log:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:                 clock,
		ScheduleLeaseDuration: 30 * time.Second,
		InstanceID:            "worker-2",
	})
	defer func() { _ = svc2.Shutdown(context.Background()) }()

	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	runAt := now.Add(time.Minute)
	sc, err := svc1.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:         "One-time Deploy",
		RunbookID:    rbID,
		ScheduleType: ScheduleTypeOnce,
		RunAt:        &runAt,
		Timezone:     "UTC",
		ScopeType:    ScopeServer,
		ScopeID:      &srvID,
	})
	if err != nil {
		t.Fatalf("CreateSchedule once: %v", err)
	}

	mu.Lock()
	curNow = runAt.Add(time.Second)
	mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		svc1.runSchedulerTick(context.Background())
	}()
	go func() {
		defer wg.Done()
		svc2.runSchedulerTick(context.Background())
	}()
	wg.Wait()

	// Wait for execution to finalize.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		det, err := svc1.GetSchedule(ctx, sc.ID)
		if err == nil && !det.Schedule.Enabled && det.Schedule.LastStatus != nil && *det.Schedule.LastStatus == RunStatusCompleted {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 execution across 2 concurrent workers, got %d", got)
	}
	det, err := svc1.GetSchedule(ctx, sc.ID)
	if err != nil {
		t.Fatalf("GetSchedule: %v", err)
	}
	if det.Schedule.Enabled || det.Schedule.NextRunAt != nil {
		t.Fatalf("expected one-time schedule auto-disabled, got enabled=%v next=%v", det.Schedule.Enabled, det.Schedule.NextRunAt)
	}
}

func TestSchedulerAntiOverlapSkipsSecondRun(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := now
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	runner := &fakeRunner{fn: func(_ context.Context, _ server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return ssh.RunbookCommandResult{ExitCode: 0, Output: []byte("ok\n")}, nil
	}}

	svc, _, actor, rbID, srvID := setupScheduleTestFixture(t, clock, runner)
	defer func() {
		close(release)
		_ = svc.Shutdown(context.Background())
	}()

	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	cron := "* * * * *"
	sc, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:          "Every Minute Job",
		RunbookID:     rbID,
		ScheduleType:  ScheduleTypeRecurring,
		CronExpr:      &cron,
		Timezone:      "UTC",
		ScopeType:     ScopeServer,
		ScopeID:       &srvID,
		OverlapPolicy: OverlapPolicySkip,
		MisfirePolicy: MisfirePolicySkip,
	})
	if err != nil {
		t.Fatalf("CreateSchedule: %v", err)
	}

	// Start run #1 via Run Now and hold it running.
	if _, err := svc.RunNowSchedule(ctx, actor, sc.ID); err != nil {
		t.Fatalf("RunNowSchedule #1: %v", err)
	}
	<-started

	// Trigger second Run Now while #1 is still running -> must return skipped_overlap and not call runner.
	det2, err := svc.RunNowSchedule(ctx, actor, sc.ID)
	if err != nil {
		t.Fatalf("RunNowSchedule #2: %v", err)
	}
	if det2.Run.Status != RunStatusSkippedOverlap {
		t.Fatalf("expected skipped_overlap, got %s", det2.Run.Status)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected SSH runner called once, got %d", got)
	}
}

func TestSchedulerMisfireSkipAndRunOnce(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := now
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	var calls atomic.Int32
	runner := &fakeRunner{fn: func(_ context.Context, _ server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
		calls.Add(1)
		return ssh.RunbookCommandResult{ExitCode: 0}, nil
	}}

	svc, _, actor, rbID, srvID := setupScheduleTestFixture(t, clock, runner)
	defer func() { _ = svc.Shutdown(context.Background()) }()

	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	cron := "* * * * *"
	scSkip, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:          "Misfire Skip",
		RunbookID:     rbID,
		ScheduleType:  ScheduleTypeRecurring,
		CronExpr:      &cron,
		Timezone:      "UTC",
		ScopeType:     ScopeServer,
		ScopeID:       &srvID,
		MisfirePolicy: MisfirePolicySkip,
	})
	if err != nil {
		t.Fatalf("CreateSchedule skip: %v", err)
	}
	scOnce, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:          "Misfire RunOnce",
		RunbookID:     rbID,
		ScheduleType:  ScheduleTypeRecurring,
		CronExpr:      &cron,
		Timezone:      "UTC",
		ScopeType:     ScopeServer,
		ScopeID:       &srvID,
		MisfirePolicy: MisfirePolicyRunOnce,
	})
	if err != nil {
		t.Fatalf("CreateSchedule run_once: %v", err)
	}

	// Jump 5 cycles ahead (simulate downtime).
	mu.Lock()
	curNow = now.Add(6 * time.Minute)
	mu.Unlock()

	svc.runSchedulerTick(context.Background())
	time.Sleep(150 * time.Millisecond)

	detSkip, err := svc.GetSchedule(ctx, scSkip.ID)
	if err != nil {
		t.Fatalf("GetSchedule skip: %v", err)
	}
	if detSkip.Schedule.LastStatus == nil || *detSkip.Schedule.LastStatus != RunStatusSkippedMisfire {
		t.Fatalf("expected skipped_misfire, got %v", detSkip.Schedule.LastStatus)
	}
	if detSkip.Schedule.NextRunAt == nil || !detSkip.Schedule.NextRunAt.After(curNow) {
		t.Fatalf("expected nextRunAt in future after misfire skip, got %v", detSkip.Schedule.NextRunAt)
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 execution (only run_once, no burst), got %d", got)
	}
	detOnce, err := svc.GetSchedule(ctx, scOnce.ID)
	if err != nil {
		t.Fatalf("GetSchedule run_once: %v", err)
	}
	if detOnce.Schedule.NextRunAt == nil || !detOnce.Schedule.NextRunAt.After(curNow) {
		t.Fatalf("expected nextRunAt in future after run_once, got %v", detOnce.Schedule.NextRunAt)
	}
}

func TestSchedulerStaleLeaseRecovery(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var calls atomic.Int32
	runner := &fakeRunner{fn: func(_ context.Context, _ server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
		calls.Add(1)
		return ssh.RunbookCommandResult{ExitCode: 0}, nil
	}}

	svc, _, actor, rbID, srvID := setupScheduleTestFixture(t, clock, runner)
	defer func() { _ = svc.Shutdown(context.Background()) }()

	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	runAt := now.Add(time.Minute)
	sc, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:         "Stale Lease Job",
		RunbookID:    rbID,
		ScheduleType: ScheduleTypeOnce,
		RunAt:        &runAt,
		Timezone:     "UTC",
		ScopeType:    ScopeServer,
		ScopeID:      &srvID,
	})
	if err != nil {
		t.Fatalf("CreateSchedule: %v", err)
	}

	// Simulate a crashed worker holding an expired lease in the past.
	now = runAt.Add(time.Minute)
	if _, err := svc.store.db.Exec(`
		UPDATE runbook_schedules
		SET locked_by = 'crashed-pod', locked_until = $2
		WHERE id = $1`, sc.ID, now.Add(-time.Second)); err != nil {
		t.Fatalf("seed expired lease: %v", err)
	}

	svc.runSchedulerTick(context.Background())
	time.Sleep(150 * time.Millisecond)

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected stale lease to be reclaimed and executed once, got %d", got)
	}
}

func TestScheduleScopeModeInheritVsOverrideAndPreview(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var mu sync.Mutex
	var executedHosts []string
	runner := &fakeRunner{fn: func(_ context.Context, req server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
		mu.Lock()
		executedHosts = append(executedHosts, req.Host)
		mu.Unlock()
		return ssh.RunbookCommandResult{ExitCode: 0}, nil
	}}

	svc, _, actor, rbID, srv1ID := setupScheduleTestFixture(t, clock, runner)
	defer func() { _ = svc.Shutdown(context.Background()) }()

	srv2ID := insertTestServer(t, svc.store.db, "sched-node-2", "10.0.0.2")
	svc.resolver.(*fakeResolver).mu.Lock()
	svc.resolver.(*fakeResolver).hostMap[srv2ID] = "10.0.0.2"
	svc.resolver.(*fakeResolver).mu.Unlock()

	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: true})
	cron := "0 * * * *"

	// 1. Inherit schedule follows parent runbook default scope dynamically.
	scInherit, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:         "Inherit Scope Job",
		RunbookID:    rbID,
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     &cron,
		Timezone:     "UTC",
		ScopeMode:    ScopeModeInherit,
	})
	if err != nil {
		t.Fatalf("CreateSchedule inherit: %v", err)
	}
	if scInherit.ScopeMode != ScopeModeInherit {
		t.Fatalf("expected scopeMode=inherit, got %q", scInherit.ScopeMode)
	}

	// Update parent runbook default scope from srv1 -> srv2.
	newScopeType := ScopeServer
	if _, err := svc.Update(ctx, actor, rbID, UpdateRequest{
		DefaultScopeType:  &newScopeType,
		DefaultScopeIDSet: true,
		DefaultScopeID:    &srv2ID,
	}); err != nil {
		t.Fatalf("Update runbook default scope: %v", err)
	}

	prev, err := svc.PreviewSchedule(ctx, SchedulePreviewRequest{
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     cron,
		Timezone:     "UTC",
		RunbookID:    &rbID,
		ScopeMode:    ScopeModeInherit,
	})
	if err != nil {
		t.Fatalf("PreviewSchedule inherit: %v", err)
	}
	if prev.EffectiveTargetCount == nil || *prev.EffectiveTargetCount != 1 || len(prev.EffectiveTargets) != 1 || prev.EffectiveTargets[0] != "sched-node-2" {
		t.Fatalf("unexpected inherit preview: %+v", prev)
	}

	if _, err := svc.RunNowSchedule(ctx, actor, scInherit.ID); err != nil {
		t.Fatalf("RunNowSchedule inherit: %v", err)
	}
	time.Sleep(120 * time.Millisecond)

	mu.Lock()
	gotInherit := append([]string(nil), executedHosts...)
	executedHosts = nil
	mu.Unlock()
	if len(gotInherit) != 1 || gotInherit[0] != "10.0.0.2" {
		t.Fatalf("expected inherit run on 10.0.0.2 only, got %v", gotInherit)
	}

	// 2. Override schedule runs strictly its own target (srv1), ignoring runbook's srv2 (no union).
	scOverride, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:         "Override Scope Job",
		RunbookID:    rbID,
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     &cron,
		Timezone:     "UTC",
		ScopeMode:    ScopeModeOverride,
		ScopeType:    ScopeServer,
		ScopeID:      &srv1ID,
	})
	if err != nil {
		t.Fatalf("CreateSchedule override: %v", err)
	}
	if _, err := svc.RunNowSchedule(ctx, actor, scOverride.ID); err != nil {
		t.Fatalf("RunNowSchedule override: %v", err)
	}
	time.Sleep(120 * time.Millisecond)

	mu.Lock()
	gotOverride := append([]string(nil), executedHosts...)
	mu.Unlock()
	if len(gotOverride) != 1 || gotOverride[0] != "10.0.0.1" {
		t.Fatalf("expected override run on 10.0.0.1 only, got %v", gotOverride)
	}

	// 3. Override with empty target is rejected.
	if _, err := svc.CreateSchedule(ctx, actor, ScheduleCreateRequest{
		Name:         "Bad Override",
		RunbookID:    rbID,
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     &cron,
		Timezone:     "UTC",
		ScopeMode:    ScopeModeOverride,
		ScopeType:    ScopeServer,
		ScopeID:      nil,
	}); err == nil {
		t.Fatal("expected error for override with missing scopeId")
	}
}
