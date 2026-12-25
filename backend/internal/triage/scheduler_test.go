package triage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
)

type syncFakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *syncFakeAudit) Insert(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *syncFakeAudit) snapshot() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]audit.Event, len(a.events))
	copy(out, a.events)
	return out
}

type recordingDigestSender struct {
	mu       sync.Mutex
	calls    []digestSendCall
	report   alerts.DigestSendReport
	sendErr  error
	notifyCh chan struct{}
}

type digestSendCall struct {
	channelIDs []int64
	msg        alerts.DigestMessage
}

func (r *recordingDigestSender) SendDigestToChannels(_ context.Context, channelIDs []int64, msg alerts.DigestMessage) (alerts.DigestSendReport, error) {
	r.mu.Lock()
	r.calls = append(r.calls, digestSendCall{channelIDs: append([]int64(nil), channelIDs...), msg: msg})
	rep := r.report
	err := r.sendErr
	ch := r.notifyCh
	r.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	if err != nil {
		return alerts.DigestSendReport{}, err
	}
	if rep.Sent == 0 && rep.Failed == 0 {
		rep.Sent = len(channelIDs)
	}
	return rep, nil
}

type poolFakeDialer struct {
	mu          sync.Mutex
	inflight    atomic.Int32
	maxInflight atomic.Int32
	delay       time.Duration
	outputs     map[int64]map[string]CommandResult
	dialErrs    map[int64]error
	names       map[int64]string
	dialCount   atomic.Int32
}

func (d *poolFakeDialer) DialTriageSession(_ context.Context, serverID int64) (TriageSession, string, error) {
	d.dialCount.Add(1)
	cur := d.inflight.Add(1)
	for {
		prev := d.maxInflight.Load()
		if cur <= prev || d.maxInflight.CompareAndSwap(prev, cur) {
			break
		}
	}

	if d.delay > 0 {
		time.Sleep(d.delay)
	}

	if err := d.dialErrs[serverID]; err != nil {
		d.inflight.Add(-1)
		return nil, "", err
	}

	d.mu.Lock()
	name := d.names[serverID]
	if name == "" {
		name = fmt.Sprintf("srv-%d", serverID)
	}
	resMap := d.outputs[serverID]
	d.mu.Unlock()

	return &poolFakeSession{
		dialer:  d,
		outputs: resMap,
	}, name, nil
}

type poolFakeSession struct {
	dialer  *poolFakeDialer
	outputs map[string]CommandResult
	closed  atomic.Bool
}

func (s *poolFakeSession) Run(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
	for prefix, res := range s.outputs {
		if len(cmd) >= len(prefix) && cmd[:len(prefix)] == prefix {
			return res, nil
		}
	}
	return CommandResult{Stdout: "", ExitCode: 0}, nil
}

func (s *poolFakeSession) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.dialer.inflight.Add(-1)
	}
	return nil
}

func insertScheduleTestChannel(t *testing.T, db *sql.DB, name string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`
		INSERT INTO alert_channels (name, kind, enabled, encrypted_config, target_hint)
		VALUES ($1, 'webhook', TRUE, $2, 'hooks.example.com')
		RETURNING id`, name, []byte("cipher")).Scan(&id); err != nil {
		t.Fatalf("insert alert channel %q: %v", name, err)
	}
	return id
}

func insertTrustedServerWithTelemetry(
	t *testing.T,
	db *sql.DB,
	name, host string,
	trusted, hasCred bool,
	tempCPU, tempMax *float64,
	rebootReq *bool,
) int64 {
	t.Helper()
	now := time.Now().UTC()
	var hostKey *string
	if trusted {
		k := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey"
		hostKey = &k
	}
	var cred *string
	if hasCred {
		c := "v1.nonce.cipher"
		cred = &c
	}
	var srvID int64
	if err := db.QueryRow(`
		INSERT INTO servers (name, hostname, port, username, auth_method, credential_ciphertext, host_key, status, created_at, updated_at)
		VALUES ($1, $2, 22, 'suar-mon', 'password', $3, $4, 'reachable', $5, $5)
		RETURNING id`, name, host, cred, hostKey, now).Scan(&srvID); err != nil {
		t.Fatalf("insert server %q: %v", name, err)
	}
	if tempCPU != nil || tempMax != nil || rebootReq != nil {
		if _, err := db.Exec(`
			INSERT INTO server_monitoring_snapshots (server_id, operational_status, checked_at, temp_cpu_c, temp_max_c, reboot_required)
			VALUES ($1, 'online', $2, $3, $4, $5)`,
			srvID, now, tempCPU, tempMax, rebootReq); err != nil {
			t.Fatalf("insert snapshot for %q: %v", name, err)
		}
	}
	return srvID
}

func TestTriageComputeNextRunAt(t *testing.T) {
	jakartaLoc, err := time.LoadLocation("Asia/Jakarta")
	if err != nil {
		t.Fatalf("LoadLocation Asia/Jakarta: %v", err)
	}

	// 2026-12-17 07:30 WIB (00:30 UTC) with ["20:00", "08:00"] -> 08:00 WIB same day (01:00 UTC)
	now := time.Date(2026, 12, 17, 7, 30, 0, 0, jakartaLoc)
	next, err := ComputeNextRunAt(now, []string{"20:00", "08:00"}, "Asia/Jakarta")
	if err != nil {
		t.Fatalf("ComputeNextRunAt: %v", err)
	}
	want := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next = %s, want %s", next, want)
	}

	// Exactly at 08:00 WIB -> picks 20:00 WIB same day (13:00 UTC)
	nowAt := time.Date(2026, 12, 17, 8, 0, 0, 0, jakartaLoc)
	next, err = ComputeNextRunAt(nowAt, []string{"08:00", "20:00"}, "Asia/Jakarta")
	if err != nil {
		t.Fatalf("ComputeNextRunAt exact: %v", err)
	}
	want = time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next at exact = %s, want %s", next, want)
	}

	// Midnight rollover in UTC: 23:30 UTC -> next day 02:00 UTC
	nowLate := time.Date(2026, 12, 17, 23, 30, 0, 0, time.UTC)
	next, err = ComputeNextRunAt(nowLate, []string{"02:00"}, "UTC")
	if err != nil {
		t.Fatalf("ComputeNextRunAt rollover: %v", err)
	}
	want = time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next rollover = %s, want %s", next, want)
	}

	// Invalid inputs
	if _, err := ComputeNextRunAt(now, []string{"08:00"}, "Mars/Olympus"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid tz, got %v", err)
	}
	if _, err := ComputeNextRunAt(now, []string{"25:00"}, "UTC"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid runTime, got %v", err)
	}
	if _, err := ComputeNextRunAt(now, []string{"08:00", "08:00"}, "UTC"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for duplicate runTime, got %v", err)
	}
}

func TestTriageScheduleCRUDScopeAndAudit(t *testing.T) {
	ctx := context.Background()
	db, store, srvID, userID := seedTriageTestDB(t)
	chID := insertScheduleTestChannel(t, db, "Ops Webhook")
	aud := &syncFakeAudit{}

	var grpID, otherGrpID int64
	if err := db.QueryRow(`INSERT INTO server_groups (name, name_key) VALUES ('Prod', 'prod') RETURNING id`).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO server_groups (name, name_key) VALUES ('Dev', 'dev') RETURNING id`).Scan(&otherGrpID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2)`, srvID, grpID); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		Store: store,
		Audit: aud,
		Now:   func() time.Time { return now },
	})

	schedAll, err := svc.CreateSchedule(ctx, &userID, CreateScheduleInput{
		Name:         "Fleet Nightly",
		ScopeType:    ScopeAll,
		Checks:       []string{"dmesg", "failed_services"},
		RunTimes:     []string{"20:00", "08:00"},
		Timezone:     "Asia/Jakarta",
		DeliveryMode: DeliveryAlways,
		ChannelIDs:   []int64{chID, chID},
	})
	if err != nil {
		t.Fatalf("CreateSchedule all: %v", err)
	}
	if len(schedAll.RunTimes) != 2 || schedAll.RunTimes[0] != "08:00" || schedAll.RunTimes[1] != "20:00" {
		t.Fatalf("expected sorted runTimes, got %v", schedAll.RunTimes)
	}
	if len(schedAll.ChannelIDs) != 1 || schedAll.ChannelIDs[0] != chID {
		t.Fatalf("expected deduplicated channelIDs [%d], got %v", chID, schedAll.ChannelIDs)
	}
	if schedAll.NextRunAt == nil || !schedAll.NextRunAt.After(now) {
		t.Fatalf("expected future NextRunAt, got %v", schedAll.NextRunAt)
	}

	// Duplicate case-insensitive name rejected.
	if _, err := svc.CreateSchedule(ctx, &userID, CreateScheduleInput{
		Name:         "fleet nightly",
		ScopeType:    ScopeAll,
		Checks:       []string{"dmesg"},
		RunTimes:     []string{"08:00"},
		Timezone:     "UTC",
		DeliveryMode: DeliveryAlways,
		ChannelIDs:   []int64{chID},
	}); !errors.Is(err, ErrDuplicateName) {
		t.Fatalf("expected ErrDuplicateName, got %v", err)
	}

	// Group-scoped schedule visible to scoped user; all-scoped and other-group hidden.
	schedGrp, err := svc.CreateSchedule(ctx, &userID, CreateScheduleInput{
		Name:         "Prod Group",
		ScopeType:    ScopeGroup,
		ScopeID:      &grpID,
		Checks:       []string{"dmesg"},
		RunTimes:     []string{"09:00"},
		Timezone:     "UTC",
		DeliveryMode: DeliveryOnlyOnFindings,
		ChannelIDs:   []int64{chID},
	})
	if err != nil {
		t.Fatalf("CreateSchedule group: %v", err)
	}
	if _, err := svc.CreateSchedule(ctx, &userID, CreateScheduleInput{
		Name:         "Dev Group",
		ScopeType:    ScopeGroup,
		ScopeID:      &otherGrpID,
		Checks:       []string{"dmesg"},
		RunTimes:     []string{"09:00"},
		Timezone:     "UTC",
		DeliveryMode: DeliveryAlways,
		ChannelIDs:   []int64{chID},
	}); err != nil {
		t.Fatalf("CreateSchedule other group: %v", err)
	}

	scopedCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{GroupIDs: []int64{grpID}})
	visible, err := svc.ListSchedules(scopedCtx)
	if err != nil {
		t.Fatalf("ListSchedules scoped: %v", err)
	}
	if len(visible) != 1 || visible[0].ID != schedGrp.ID {
		t.Fatalf("scoped ListSchedules = %+v, want only Prod Group (%d)", visible, schedGrp.ID)
	}
	if _, err := svc.GetSchedule(scopedCtx, schedAll.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scoped GetSchedule all-scope err = %v, want ErrNotFound", err)
	}

	// Disable schedule clears next_run_at; switching group->all clears scope_id.
	disabled := false
	allType := ScopeAll
	updated, err := svc.UpdateSchedule(ctx, &userID, schedGrp.ID, UpdateScheduleInput{
		Enabled:   &disabled,
		ScopeType: &allType,
	})
	if err != nil {
		t.Fatalf("UpdateSchedule: %v", err)
	}
	if updated.Enabled || updated.NextRunAt != nil || updated.ScopeType != ScopeAll || updated.ScopeID != nil {
		t.Fatalf("unexpected updated schedule: %+v", updated)
	}

	if err := svc.DeleteSchedule(ctx, &userID, schedAll.ID); err != nil {
		t.Fatalf("DeleteSchedule: %v", err)
	}
	if _, err := svc.GetSchedule(ctx, schedAll.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted GetSchedule err = %v, want ErrNotFound", err)
	}

	events := aud.snapshot()
	if len(events) != 5 {
		t.Fatalf("audit count = %d, want 5", len(events))
	}
	if events[0].Action != audit.ActionTriageScheduleCreated ||
		events[3].Action != audit.ActionTriageScheduleUpdated ||
		events[4].Action != audit.ActionTriageScheduleDeleted {
		t.Fatalf("unexpected audit actions: %+v", events)
	}
}

func TestTriageSchedulerWorkerPoolClaimAndDeliveryModes(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	chID := insertScheduleTestChannel(t, db, "Digest Webhook")
	aud := &syncFakeAudit{}
	sender := &recordingDigestSender{}

	// 6 trusted servers with credentials + 1 untrusted + 1 missing creds.
	var trustedIDs []int64
	names := make(map[int64]string)
	outputs := make(map[int64]map[string]CommandResult)
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("pool-srv-%02d", i)
		id := insertTrustedServerWithTelemetry(t, db, name, fmt.Sprintf("10.20.0.%d", i), true, true, nil, nil, nil)
		trustedIDs = append(trustedIDs, id)
		names[id] = name
		outputs[id] = map[string]CommandResult{
			"journalctl": {Stdout: "-- No entries --\n", ExitCode: 0},
		}
	}
	insertTrustedServerWithTelemetry(t, db, "untrusted-srv", "10.20.0.98", false, true, nil, nil, nil)
	insertTrustedServerWithTelemetry(t, db, "nocred-srv", "10.20.0.99", true, false, nil, nil, nil)

	dialer := &poolFakeDialer{
		delay:   25 * time.Millisecond,
		outputs: outputs,
		names:   names,
	}

	now := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		Store:            store,
		Dialer:           dialer,
		Audit:            aud,
		Alerts:           sender,
		MaxParallelHosts: 4,
		HostTimeout:      5 * time.Second,
		Now:              func() time.Time { return now },
	})

	// Create schedule in only_on_findings mode -> all clean -> skipped!
	sched, err := svc.CreateSchedule(ctx, nil, CreateScheduleInput{
		Name:         "Pool Schedule",
		ScopeType:    ScopeAll,
		Checks:       []string{"dmesg"},
		RunTimes:     []string{"02:00"},
		Timezone:     "UTC",
		DeliveryMode: DeliveryOnlyOnFindings,
		ChannelIDs:   []int64{chID},
	})
	if err != nil {
		t.Fatalf("CreateSchedule: %v", err)
	}

	// Force next_run_at <= now to test ClaimDueSchedules anti-double-fire.
	dueTime := now.Add(-1 * time.Minute)
	if _, err := db.Exec(`UPDATE triage_schedules SET next_run_at = $1 WHERE id = $2`, dueTime, sched.ID); err != nil {
		t.Fatal(err)
	}

	claimed, err := store.ClaimDueSchedules(ctx, now)
	if err != nil {
		t.Fatalf("ClaimDueSchedules: %v", err)
	}
	if len(claimed) != 1 || claimed[0].ID != sched.ID {
		t.Fatalf("claimed = %+v, want schedule %d", claimed, sched.ID)
	}
	if claimed[0].NextRunAt == nil || !claimed[0].NextRunAt.After(now) {
		t.Fatalf("ClaimDueSchedules did not advance next_run_at: %v", claimed[0].NextRunAt)
	}
	// Second immediate claim must return empty.
	claimedAgain, err := store.ClaimDueSchedules(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimedAgain) != 0 {
		t.Fatalf("expected 0 claimed on immediate second claim, got %d", len(claimedAgain))
	}

	res, err := svc.executeSchedule(ctx, nil, claimed[0], TriggerScheduled)
	if err != nil {
		t.Fatalf("executeSchedule: %v", err)
	}
	if res.TotalTargets != 6 || res.CleanCount != 6 {
		t.Fatalf("unexpected targets/clean counts: %+v", res)
	}
	if gotMax := dialer.maxInflight.Load(); gotMax > 4 || gotMax < 2 {
		t.Fatalf("maxInflight = %d, want between 2 and 4 (bounded worker pool)", gotMax)
	}
	if res.DeliveryStatus != "skipped_no_findings" {
		t.Fatalf("deliveryStatus = %q, want skipped_no_findings", res.DeliveryStatus)
	}
	if len(sender.calls) != 0 {
		t.Fatalf("expected 0 digest sends when skipped_no_findings, got %d", len(sender.calls))
	}

	gotSched, err := store.GetSchedule(ctx, sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSched.LastStatus == nil || *gotSched.LastStatus != ScheduleStatusSkipped {
		t.Fatalf("last_status = %v, want skipped", gotSched.LastStatus)
	}

	// Verify triage_runs rows saved with schedule_id and trigger_source='scheduled'.
	var schedRuns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM triage_runs WHERE schedule_id = $1 AND trigger_source = 'scheduled'`, sched.ID).Scan(&schedRuns); err != nil {
		t.Fatal(err)
	}
	if schedRuns != 6 {
		t.Fatalf("persisted scheduled triage_runs = %d, want 6", schedRuns)
	}

	// Inject a warning on server 1 and verify digest IS sent.
	outputs[trustedIDs[0]]["journalctl"] = CommandResult{
		Stdout:   "2026-12-17T01:50:00+0000 host kernel: usb 1-1: device error -71\n",
		ExitCode: 0,
	}
	res2, err := svc.RunScheduleNow(ctx, nil, sched.ID)
	if err != nil {
		t.Fatalf("RunScheduleNow with finding: %v", err)
	}
	if res2.WarningCount != 1 || res2.OverallStatus != "warning" || res2.DeliveryStatus != "sent" {
		t.Fatalf("unexpected finding execution result: %+v", res2)
	}
	if len(sender.calls) != 1 {
		t.Fatalf("expected 1 digest send when warning present, got %d", len(sender.calls))
	}

	// Verify deliveryMode = "always" sends even when all servers are clean.
	alwaysMode := DeliveryAlways
	outputs[trustedIDs[0]]["journalctl"] = CommandResult{Stdout: "-- No entries --\n", ExitCode: 0}
	if _, err := svc.UpdateSchedule(ctx, nil, sched.ID, UpdateScheduleInput{DeliveryMode: &alwaysMode}); err != nil {
		t.Fatal(err)
	}
	res3, err := svc.RunScheduleNow(ctx, nil, sched.ID)
	if err != nil {
		t.Fatalf("RunScheduleNow always clean: %v", err)
	}
	if res3.OverallStatus != "clean" || res3.DeliveryStatus != "sent" || len(sender.calls) != 2 {
		t.Fatalf("unexpected always-mode result: %+v (calls=%d)", res3, len(sender.calls))
	}
}

func TestTriageSchedulerStartStopLifecycle(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	chID := insertScheduleTestChannel(t, db, "Lifecycle Hook")

	// Defense-in-depth scope check rejects out-of-scope schedule creation.
	emptyScopeCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{Unrestricted: false})
	if _, err := store.CreateSchedule(emptyScopeCtx, nil, CreateScheduleInput{
		Name:         "Forbidden Schedule",
		ScopeType:    ScopeAll,
		Checks:       []string{string(CheckDmesg)},
		RunTimes:     []string{"07:00"},
		Timezone:     "UTC",
		DeliveryMode: DeliveryAlways,
		ChannelIDs:   []int64{chID},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateSchedule empty scope err = %v, want ErrNotFound", err)
	}
	srvID := insertTrustedServerWithTelemetry(t, db, "lc-srv", "10.30.0.1", true, true, nil, nil, nil)

	sentCh := make(chan struct{}, 2)
	sender := &recordingDigestSender{notifyCh: sentCh}
	dialer := &poolFakeDialer{
		names:   map[int64]string{srvID: "lc-srv"},
		outputs: map[int64]map[string]CommandResult{srvID: {"journalctl": {Stdout: "-- No entries --\n", ExitCode: 0}}},
	}

	svc := NewService(ServiceOptions{
		Store:        store,
		Dialer:       dialer,
		Audit:        &fakeAudit{},
		Alerts:       sender,
		PollInterval: 20 * time.Millisecond,
	})
	sched, err := svc.CreateSchedule(ctx, nil, CreateScheduleInput{
		Name:         "Background Poll",
		ScopeType:    ScopeAll,
		Checks:       []string{"dmesg"},
		RunTimes:     []string{"02:00"},
		Timezone:     "UTC",
		DeliveryMode: DeliveryAlways,
		ChannelIDs:   []int64{chID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE triage_schedules SET next_run_at = NOW() - INTERVAL '1 second' WHERE id = $1`, sched.ID); err != nil {
		t.Fatal(err)
	}

	svc.Start()
	select {
	case <-sentCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for background scheduler to execute due schedule")
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := svc.Stop(stopCtx); err != nil {
		t.Fatalf("svc.Stop: %v", err)
	}
}
