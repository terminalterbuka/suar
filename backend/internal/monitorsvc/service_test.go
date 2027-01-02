package monitorsvc

import (
	"context"
	"errors"
	"testing"
	"time"

	"suar/internal/monitoring"
	"suar/internal/server"
)

func TestTokenBucketsDerivedFromQueueSize(t *testing.T) {
	small, _ := newTestService(t, func(o *Options) { o.QueueSize, o.Workers = 2, 2 }, nil)
	if len(small.slotsScheduled) != 1 || len(small.slotsOnDemand) != 1 || cap(small.jobs) != 2 {
		t.Fatalf("small buckets = %d/%d queue=%d", len(small.slotsScheduled), len(small.slotsOnDemand), cap(small.jobs))
	}
	large, _ := newTestService(t, func(o *Options) { o.QueueSize, o.Workers = 64, 4 }, nil)
	if len(large.slotsScheduled) != 48 || len(large.slotsOnDemand) != 16 || cap(large.jobs) != 64 {
		t.Fatalf("large buckets = %d/%d queue=%d", len(large.slotsScheduled), len(large.slotsOnDemand), cap(large.jobs))
	}
}

func TestReservationDecisionBroadcast(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t, nil, nil)
	owner, err := svc.ReserveManual(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	waiters := make([]*Reservation, 3)
	for i := range waiters {
		w, err := svc.ReserveManual(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		waiters[i] = w
	}
	if err := owner.Accept(); err != nil {
		t.Fatal(err)
	}
	wantID := owner.Result().Job.ID
	for i, w := range waiters {
		if err := w.Wait(ctx); err != nil {
			t.Fatalf("waiter %d: %v", i, err)
		}
		result := w.Result()
		if !result.Accepted || result.Job.ID != wantID || result.Job.Status != "pending" {
			t.Fatalf("waiter %d decision = %+v", i, result)
		}
		w.Done()
	}
	owner.Done()
}

func TestReservationAbortBroadcast(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t, nil, nil)
	owner, err := svc.ReserveManual(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	waiter, err := svc.ReserveManual(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	owner.Abort("audit_failed")
	if err := waiter.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	result := waiter.Result()
	if result.Accepted || result.Code != "audit_failed" {
		t.Fatalf("abort decision = %+v", result)
	}
	if svc.CooldownActive(2) {
		t.Fatal("aborted reservation must not start cooldown")
	}
	waiter.Done()
	owner.Done()
}

func TestWaiterCancellationDoesNotCancelOwner(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	owner, err := svc.ReserveManual(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}
	waiterCtx, cancel := context.WithCancel(context.Background())
	waiter, err := svc.ReserveManual(waiterCtx, 3)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := waiter.Wait(waiterCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter cancel = %v", err)
	}
	if owner.job.state != stateReserved {
		t.Fatalf("owner state = %v, want reserved", owner.job.state)
	}
	if err := owner.Accept(); err != nil {
		t.Fatalf("owner accept after waiter cancel: %v", err)
	}
	waiter.Done()
	owner.Done()
}

func TestCooldownBoundaryAndLastJobEvictionIndependence(t *testing.T) {
	svc, clock := newTestService(t, nil, nil)
	ctx := context.Background()
	r, err := svc.ReserveManual(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(r.job, stateCompleted, "")
	svc.mu.Unlock()
	r.Done()

	if !svc.CooldownActive(4) {
		t.Fatal("cooldown should be active immediately after terminal")
	}
	clock.Advance(15*time.Second - time.Millisecond)
	if !svc.CooldownActive(4) {
		t.Fatal("cooldown should still be active before 15s")
	}
	clock.Advance(time.Millisecond)
	if svc.CooldownActive(4) {
		t.Fatal("cooldown must be inactive exactly at 15s")
	}

	// Re-finish another job so cooldown is active again, then flood lastJob.
	r2, err := svc.ReserveManual(ctx, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(r2.job, stateCompleted, "")
	for i := int64(1000); i < 3000; i++ {
		svc.lastJob[i] = JobView{ID: string(rune(i)), ServerID: i, FinishedAt: &[]time.Time{clock.Now().Add(-time.Hour)}[0]}
	}
	svc.mu.Unlock()
	r2.Done()

	if !svc.CooldownActive(5) {
		t.Fatal("cooldown must remain active before eviction test")
	}
	svc.CleanupExpired(ctx)
	if !svc.CooldownActive(5) {
		t.Fatal("lastJob eviction must not affect active cooldown")
	}
	svc.mu.Lock()
	size := len(svc.lastJob)
	svc.mu.Unlock()
	if size > 1024 {
		t.Fatalf("lastJob size = %d, want <= 1024", size)
	}
}

func TestFinalizerIsIdempotent(t *testing.T) {
	svc, _ := newTestService(t, func(o *Options) { o.QueueSize, o.Workers = 2, 2 }, nil)
	ctx := context.Background()
	r, err := svc.ReserveManual(ctx, 6)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(r.job, stateCompleted, "")
	svc.finalizeLocked(r.job, stateCompleted, "")
	tokens := len(svc.slotsOnDemand)
	inflight := len(svc.inflight)
	svc.mu.Unlock()
	if tokens != 1 || inflight != 0 {
		t.Fatalf("tokens=%d inflight=%d, want 1/0", tokens, inflight)
	}
	r.Done()
}

func TestQueueFullRejection(t *testing.T) {
	svc, _ := newTestService(t, func(o *Options) { o.QueueSize, o.Workers = 2, 2 }, nil)
	ctx := context.Background()
	r, err := svc.ReserveManual(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	j := svc.newScheduledJobLocked(8)
	err = svc.enqueueLocked(j)
	svc.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReserveManual(ctx, 9); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("reserve with full queue = %v", err)
	}
	r.Done()
}

func TestExactCooldownExpiryWithoutCleanup(t *testing.T) {
	svc, clock := newTestService(t, nil, nil)
	ctx := context.Background()
	r, err := svc.ReserveManual(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(r.job, stateCompleted, "")
	svc.mu.Unlock()
	r.Done()

	clock.Advance(15 * time.Second)
	if svc.CooldownActive(10) {
		t.Fatal("cooldown must be inactive exactly at boundary without cleanup")
	}
	if _, err := svc.ReserveManual(ctx, 10); err != nil {
		t.Fatalf("admission after exact cooldown expiry: %v", err)
	}
}

func TestWakeCoalescing(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	svc.mu.Lock()
	for i := 0; i < 5; i++ {
		svc.signalWakeLocked()
	}
	svc.mu.Unlock()
	if n := len(svc.wake); n != 1 {
		t.Fatalf("wake queue = %d, want 1", n)
	}
}

func TestServerDeletionCleanupRemovesCooldownAndLastJob(t *testing.T) {
	svc, _ := newTestService(t, func(o *Options) {
		o.Getter = &fakeGetter{err: server.ErrNoServer}
	}, nil)
	ctx := context.Background()
	r, err := svc.ReserveManual(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(r.job, stateCompleted, "")
	svc.mu.Unlock()
	r.Done()

	if !svc.CooldownActive(20) {
		t.Fatal("precondition: cooldown active")
	}
	svc.CleanupExpired(ctx)
	if svc.CooldownActive(20) {
		t.Fatal("server deletion must clear cooldown")
	}
	if _, ok := svc.LastJob(20); ok {
		t.Fatal("server deletion must clear lastJob")
	}
}

func TestServerDeletionCleanupRemovesLastCapabilities(t *testing.T) {
	getter := &fakeGetter{}
	svc, clock := newTestService(t, func(o *Options) {
		o.Getter = getter
	}, nil)
	ctx := context.Background()

	// Seed lastCapabilities directly (simulating expired cooldown/lastJob while
	// lastCapabilities is still retained within the 15m capabilities window).
	svc.mu.Lock()
	svc.lastCapabilities[21] = clock.Now()
	svc.mu.Unlock()

	j := &job{serverID: 21, source: sourceScheduled}
	if got := svc.collectorsForJob(j); len(got) != len(monitoring.RoutineCollectors) {
		t.Fatalf("collectors len = %d, want RoutineCollectors (%d)", len(got), len(monitoring.RoutineCollectors))
	}

	getter.err = server.ErrNoServer
	svc.CleanupExpired(ctx)

	svc.mu.Lock()
	_, exists := svc.lastCapabilities[21]
	svc.mu.Unlock()
	if exists {
		t.Fatal("server deletion must clear lastCapabilities")
	}
}

func TestAbortBeforeAcceptance(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	r, err := svc.ReserveManual(context.Background(), 40)
	if err != nil {
		t.Fatal(err)
	}
	r.Abort("audit_failed")
	result := r.Result()
	if result.Accepted || result.Code != "audit_failed" {
		t.Fatalf("abort result = %+v", result)
	}
	svc.mu.Lock()
	state := r.job.state
	tokens := len(svc.slotsOnDemand)
	inflight := len(svc.inflight)
	_, hasCooldown := svc.cooldowns[40]
	_, hasLast := svc.lastJob[40]
	svc.mu.Unlock()
	if state != stateAborted || inflight != 0 || hasCooldown || hasLast {
		t.Fatalf("state=%v inflight=%d cooldown=%v last=%v", state, inflight, hasCooldown, hasLast)
	}
	if tokens != 16 {
		t.Fatalf("on-demand tokens = %d, want 16", tokens)
	}
	r.Done()
}

func TestAbortAfterAcceptanceIsNoOp(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	r, err := svc.ReserveManual(context.Background(), 41)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	accepted := r.Result()
	r.Abort("late_abort")
	after := r.Result()
	if !after.Accepted || after.Job.ID != accepted.Job.ID || after.Code != "" {
		t.Fatalf("decision changed after late abort: %+v -> %+v", accepted, after)
	}
	svc.mu.Lock()
	state := r.job.state
	finished := r.job.finishedAt
	svc.mu.Unlock()
	if state != statePending || finished != nil {
		t.Fatalf("state=%v finished=%v", state, finished)
	}
	r.Done()
}

func TestAbortWhileRunningIsNoOp(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	r, err := svc.ReserveManual(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	r.job.state = stateRunning
	svc.mu.Unlock()
	r.Abort("late_abort")
	svc.mu.Lock()
	state := r.job.state
	finalized := r.job.finalized
	_, hasLast := svc.lastJob[42]
	svc.mu.Unlock()
	if state != stateRunning || finalized || hasLast {
		t.Fatalf("state=%v finalized=%v last=%v", state, finalized, hasLast)
	}
	r.Done()
}

func TestAbortAfterTerminalIsNoOp(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	r, err := svc.ReserveManual(context.Background(), 43)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(r.job, stateCompleted, "")
	before, _ := svc.lastJob[43]
	cooldownBefore := svc.cooldowns[43]
	svc.mu.Unlock()

	r.Abort("after_terminal")

	svc.mu.Lock()
	after, _ := svc.lastJob[43]
	cooldownAfter := svc.cooldowns[43]
	state := r.job.state
	svc.mu.Unlock()
	if state != stateCompleted || before.ID != after.ID || !cooldownBefore.Equal(cooldownAfter) {
		t.Fatalf("terminal state mutated: state=%v before=%+v after=%+v cooldown=%v/%v",
			state, before, after, cooldownBefore, cooldownAfter)
	}
	r.Done()
}

type batchExistenceSpy struct {
	existing   map[int64]bool
	batchCalls int
	getCalls   int
}

func (b *batchExistenceSpy) Get(_ context.Context, _ int64) (server.Server, error) {
	b.getCalls++
	return server.Server{}, server.ErrNoServer
}

func (b *batchExistenceSpy) ExistingServerIDs(_ context.Context, ids []int64) (map[int64]bool, error) {
	b.batchCalls++
	out := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if b.existing[id] {
			out[id] = true
		}
	}
	return out, nil
}

func TestCleanupExpiredUsesBatchExistenceCheck(t *testing.T) {
	spy := &batchExistenceSpy{existing: map[int64]bool{101: true}}
	svc, clk := newTestService(t, func(o *Options) {
		o.Getter = spy
	}, nil)

	now := clk.Now()
	svc.mu.Lock()
	svc.lastCapabilities[101] = now
	svc.lastCapabilities[202] = now
	svc.cooldowns[101] = now
	svc.cooldowns[202] = now
	svc.lastJob[101] = JobView{ID: "j1", ServerID: 101, FinishedAt: &now}
	svc.lastJob[202] = JobView{ID: "j2", ServerID: 202, FinishedAt: &now}
	svc.mu.Unlock()

	svc.CleanupExpired(context.Background())

	if spy.batchCalls != 1 || spy.getCalls != 0 {
		t.Fatalf("expected 1 batch existence call and 0 per-server Get calls, got batch=%d get=%d",
			spy.batchCalls, spy.getCalls)
	}
	svc.mu.Lock()
	_, cap101 := svc.lastCapabilities[101]
	_, cap202 := svc.lastCapabilities[202]
	_, cd202 := svc.cooldowns[202]
	_, job202 := svc.lastJob[202]
	svc.mu.Unlock()
	if !cap101 || cap202 || cd202 || job202 {
		t.Fatalf("deleted server 202 not purged or live server 101 removed: cap101=%v cap202=%v cd202=%v job202=%v",
			cap101, cap202, cd202, job202)
	}
}
