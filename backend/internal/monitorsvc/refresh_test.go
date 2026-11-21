package monitorsvc

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/server"
)

// testAuditActor is the authenticated identity all new audit tests assert on.
const testAuditActor int64 = 77

func finishReservationForCooldown(t *testing.T, svc *Service, serverID int64) {
	t.Helper()
	reservation, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	if err := reservation.Accept(); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.finalizeLocked(reservation.job, stateCompleted, "")
	svc.mu.Unlock()
	reservation.Done()
}

func TestCooldownRemainingCeilAndExpiry(t *testing.T) {
	svc, clock := newTestService(t, nil, nil)
	finishReservationForCooldown(t, svc, 1)

	if remaining := svc.CooldownRemaining(1); remaining != 15*time.Second {
		t.Fatalf("initial remaining = %v, want 15s", remaining)
	}
	clock.Advance(13*time.Second + 800*time.Millisecond)
	if remaining := svc.CooldownRemaining(1); remaining != 2*time.Second {
		t.Fatalf("1.2s remaining = %v, want 2s", remaining)
	}
	clock.Advance(time.Second)
	if remaining := svc.CooldownRemaining(1); remaining != time.Second {
		t.Fatalf("0.2s remaining = %v, want 1s", remaining)
	}
	clock.Advance(200 * time.Millisecond)
	if svc.CooldownActive(1) || svc.CooldownRemaining(1) != 0 {
		t.Fatalf("cooldown should expire exactly at boundary: active=%v remaining=%v",
			svc.CooldownActive(1), svc.CooldownRemaining(1))
	}
}

func TestLastJobEvictionDoesNotClearActiveCooldown(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	finishReservationForCooldown(t, svc, 2)

	svc.mu.Lock()
	for id := int64(1000); id < 4000; id++ {
		svc.lastJob[id] = JobView{ID: "old", ServerID: id, FinishedAt: &[]time.Time{svc.now().Add(-time.Hour)}[0]}
	}
	svc.mu.Unlock()
	svc.CleanupExpired(context.Background())

	if !svc.CooldownActive(2) {
		t.Fatal("lastJob eviction removed an active cooldown")
	}
	if remaining := svc.CooldownRemaining(2); remaining != 15*time.Second {
		t.Fatalf("remaining after eviction = %v, want 15s", remaining)
	}
}

func TestRequestedAuditOwner(t *testing.T) {
	writer := &fakeAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)
	reservation, err := svc.ReserveManual(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	if reservation.Joined() {
		t.Fatal("new reservation reported as joined")
	}
	if err := reservation.WriteRequestedAudit(42); err != nil {
		t.Fatal(err)
	}
	events := writer.Events()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	event := events[0]
	if event.UserID == nil || *event.UserID != 42 ||
		event.Action != audit.ActionMonitoringRefreshRequested ||
		event.Outcome != audit.OutcomeSuccess ||
		event.ResourceType != audit.ResourceTypeServer ||
		event.ResourceID == nil || *event.ResourceID != 3 ||
		event.CorrelationID != reservation.CorrelationID() {
		t.Fatalf("requested event = %+v", event)
	}
	wantKeys := map[string]bool{"job_id": true, "server_id": true, "joined_existing": true, "joined_job_source": true}
	for key := range event.Metadata {
		if !wantKeys[key] {
			t.Fatalf("unexpected metadata key %q", key)
		}
	}
	if event.Metadata["joined_existing"] != false || event.Metadata["joined_job_source"] != "on_demand" {
		t.Fatalf("metadata = %+v", event.Metadata)
	}
}

func TestRequestedAuditJoinOnDemandAndScheduled(t *testing.T) {
	writer := &fakeAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)

	owner, err := svc.ReserveManual(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Accept(); err != nil {
		t.Fatal(err)
	}
	joiner, err := svc.ReserveManual(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if !joiner.Joined() {
		t.Fatal("join reservation reported as owner")
	}
	if err := joiner.WriteRequestedAudit(43); err != nil {
		t.Fatal(err)
	}
	events := writer.Events()
	if len(events) != 1 {
		t.Fatalf("join audit events = %d", len(events))
	}
	if events[0].CorrelationID != owner.CorrelationID() ||
		events[0].Metadata["joined_existing"] != true ||
		events[0].Metadata["joined_job_source"] != "on_demand" {
		t.Fatalf("join audit = %+v", events[0])
	}
	owner.Done()
	joiner.Done()

	svc.mu.Lock()
	scheduled := svc.newScheduledJobLocked(5)
	if scheduled == nil {
		svc.mu.Unlock()
		t.Fatal("scheduled token unavailable")
	}
	if err := svc.enqueueLocked(scheduled); err != nil {
		svc.mu.Unlock()
		t.Fatal(err)
	}
	svc.mu.Unlock()

	scheduledJoiner, err := svc.ReserveManual(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduledJoiner.WriteRequestedAudit(44); err != nil {
		t.Fatal(err)
	}
	events = writer.Events()
	last := events[len(events)-1]
	if last.CorrelationID != scheduled.correlationID ||
		last.Metadata["joined_job_source"] != "scheduled" {
		t.Fatalf("scheduled join audit = %+v", last)
	}
	scheduledJoiner.Done()
}

func TestRequestedAuditFailureIsReturned(t *testing.T) {
	writer := &fakeAuditWriter{err: errors.New("audit down")}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)
	reservation, err := svc.ReserveManual(context.Background(), 6)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	if err := reservation.WriteRequestedAudit(7); !errors.Is(err, ErrRequestedAudit) {
		t.Fatalf("audit failure = %v, want ErrRequestedAudit", err)
	}
}

func TestReservationOutcomeAfterAccept(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	reservation, err := svc.ReserveManual(context.Background(), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	accepted, _, jobID := reservation.Outcome()
	if accepted || jobID != "" {
		t.Fatalf("decision before acceptance = %v %q", accepted, jobID)
	}
	if err := reservation.Accept(); err != nil {
		t.Fatal(err)
	}
	accepted, code, jobID := reservation.Outcome()
	if !accepted || code != "" || jobID == "" || jobID != reservation.job.id {
		t.Fatalf("decision after acceptance = %v %q %q", accepted, code, jobID)
	}
}

func TestRefreshErrorCodesAreStable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{ErrShuttingDown, "shutting_down"},
		{ErrCooldown, "cooldown_active"},
		{ErrQueueFull, "queue_full"},
		{ErrRequestedAudit, "audit_unavailable"},
	} {
		var coder interface{ RefreshCode() string }
		if !errors.As(tc.err, &coder) || coder.RefreshCode() != tc.code {
			t.Fatalf("error %v code mismatch", tc.err)
		}
	}
}

func TestRequestedAuditUsesExistingAuditActions(t *testing.T) {
	if audit.ActionMonitoringRefreshRequested == "" ||
		audit.ActionMonitoringRefreshCompleted == "" ||
		audit.ActionMonitoringRefreshFailed == "" {
		t.Fatal("monitoring audit actions missing")
	}
	if server.ErrNoServer == nil {
		t.Fatal("server sentinel missing")
	}
}

func TestAcceptedJobSurvivesRequestContextCancellation(t *testing.T) {
	writer := &fakeAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)

	requestCtx, cancelRequest := context.WithCancel(context.Background())
	reservation, err := svc.ReserveManual(requestCtx, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	cancelRequest()

	if err := reservation.WriteRequestedAudit(11); err != nil {
		t.Fatalf("audit after client disconnect: %v", err)
	}
	if err := reservation.Accept(); err != nil {
		t.Fatalf("accept after client disconnect: %v", err)
	}

	workers := NewWorkerPool(svc, dynamicResultCollector{}, 1)
	workers.Start()
	view := waitForLastJob(t, svc, 9)
	if view.Status != "completed" {
		t.Fatalf("job status = %s, want completed", view.Status)
	}
	svc.CloseQueue()
	if ok, err := svc.DrainWorkers(context.Background()); !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}

	events := writer.Events()
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want requested + completion", len(events))
	}
	for _, event := range events {
		if event.CorrelationID != reservation.CorrelationID() {
			t.Fatalf("correlation mismatch: %+v", event)
		}
	}
}

// signalAuditWriter exposes a channel so tests can wait for the exact moment
// an audit event is persisted instead of polling or sleeping.
type signalAuditWriter struct {
	inner  *fakeAuditWriter
	writes chan audit.Event
}

func newSignalAuditWriter() *signalAuditWriter {
	return &signalAuditWriter{inner: &fakeAuditWriter{}, writes: make(chan audit.Event, 8)}
}

func (w *signalAuditWriter) Insert(ctx context.Context, e audit.Event) error {
	err := w.inner.Insert(ctx, e)
	w.writes <- e
	return err
}

func (w *signalAuditWriter) Events() []audit.Event { return w.inner.Events() }

func waitForAuditEvents(t *testing.T, w *signalAuditWriter, n int) []audit.Event {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-w.writes:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %d audit events", n)
		}
	}
	return w.Events()
}

// failureRecordingAuditWriter records every attempt and always fails. It lets
// a test prove that a failed requested audit is not followed by any other
// audit attempt.
type failureRecordingAuditWriter struct {
	mu     sync.Mutex
	calls  int
	events []audit.Event
}

func (w *failureRecordingAuditWriter) Insert(_ context.Context, e audit.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	w.events = append(w.events, e)
	return errors.New("audit store unavailable")
}

func (w *failureRecordingAuditWriter) Calls() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.calls
}

func (w *failureRecordingAuditWriter) Events() []audit.Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]audit.Event(nil), w.events...)
}

func assertAuditScope(t *testing.T, event audit.Event, serverID int64, allowedMetadata map[string]bool) {
	t.Helper()
	if event.ResourceType != audit.ResourceTypeServer || event.ResourceID == nil || *event.ResourceID != serverID {
		t.Fatalf("resource = %q/%v, want server/%d", event.ResourceType, event.ResourceID, serverID)
	}
	for key := range event.Metadata {
		if !allowedMetadata[key] {
			t.Fatalf("unexpected metadata key %q", key)
		}
	}
}

// C-1: a real failing collector must yield a failed job and a failed audit
// whose correlation ID matches the requested audit.
func TestRequestedToFailedAuditPairing(t *testing.T) {
	const serverID int64 = 50
	writer := newSignalAuditWriter()
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)

	reservation, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	if err := reservation.WriteRequestedAudit(testAuditActor); err != nil {
		t.Fatal(err)
	}
	if err := reservation.Accept(); err != nil {
		t.Fatal(err)
	}

	collector := &fakeCollector{err: errors.New("collector unavailable")}
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()

	view := waitForLastJob(t, svc, serverID)
	if view.Status != "failed" {
		t.Fatalf("job status = %q, want failed", view.Status)
	}
	if view.ErrorCode == nil || *view.ErrorCode != codeFailed {
		t.Fatalf("error code = %v, want %q", view.ErrorCode, codeFailed)
	}

	events := waitForAuditEvents(t, writer, 2)
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2", len(events))
	}
	requested, failed := events[0], events[1]
	if requested.Action != audit.ActionMonitoringRefreshRequested || requested.Outcome != audit.OutcomeSuccess {
		t.Fatalf("first event = %+v", requested)
	}
	if requested.UserID == nil || *requested.UserID != testAuditActor {
		t.Fatalf("requested actor = %v, want %d", requested.UserID, testAuditActor)
	}
	if failed.Action != audit.ActionMonitoringRefreshFailed || failed.Outcome != audit.OutcomeFailed {
		t.Fatalf("second event = %+v", failed)
	}
	if failed.UserID != nil {
		t.Fatalf("failure audit UserID = %v, want nil", failed.UserID)
	}
	if requested.CorrelationID == "" || requested.CorrelationID != reservation.CorrelationID() ||
		failed.CorrelationID != requested.CorrelationID {
		t.Fatalf("correlation mismatch: requested=%q failed=%q job=%q",
			requested.CorrelationID, failed.CorrelationID, reservation.CorrelationID())
	}
	assertAuditScope(t, requested, serverID, map[string]bool{
		"job_id": true, "server_id": true, "joined_existing": true, "joined_job_source": true,
	})
	assertAuditScope(t, failed, serverID, map[string]bool{
		"job_id": true, "server_id": true, "status": true, "error_code": true,
	})
	for _, event := range events {
		if event.Action == audit.ActionMonitoringRefreshCompleted {
			t.Fatal("unexpected completion audit for a failed job")
		}
	}

	svc.BeginShutdown()
	svc.CloseQueue()
	drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if ok, err := svc.DrainWorkers(drainCtx); !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}
}

// C-2: a failed requested audit must fail closed and leave no residue.
func TestRequestedAuditFailureFailClosedCleansState(t *testing.T) {
	const serverID int64 = 60
	writer := &failureRecordingAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)

	svc.mu.Lock()
	tokensBefore := len(svc.slotsOnDemand)
	svc.mu.Unlock()

	reservation, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	svc.mu.Lock()
	allocated := len(svc.slotsOnDemand)
	svc.mu.Unlock()
	if allocated != tokensBefore-1 {
		t.Fatalf("tokens after reserve = %d, want %d", allocated, tokensBefore-1)
	}

	if err := reservation.WriteRequestedAudit(testAuditActor); !errors.Is(err, ErrRequestedAudit) {
		t.Fatalf("audit failure = %v, want ErrRequestedAudit", err)
	}
	reservation.Abort("audit_failed")

	result := reservation.Result()
	if result.Accepted || result.Code != "audit_failed" {
		t.Fatalf("decision = %+v", result)
	}
	svc.mu.Lock()
	inflight := len(svc.inflight)
	tokens := len(svc.slotsOnDemand)
	queued := len(svc.jobs)
	_, hasCooldown := svc.cooldowns[serverID]
	_, hasLast := svc.lastJob[serverID]
	svc.mu.Unlock()
	if inflight != 0 || tokens != tokensBefore || queued != 0 || hasCooldown || hasLast {
		t.Fatalf("inflight=%d tokens=%d queued=%d cooldown=%v last=%v",
			inflight, tokens, queued, hasCooldown, hasLast)
	}
	if writer.Calls() != 1 {
		t.Fatalf("audit attempts = %d, want 1", writer.Calls())
	}
	events := writer.Events()
	if len(events) != 1 || events[0].Action != audit.ActionMonitoringRefreshRequested {
		t.Fatalf("audit events = %+v, want only the failed requested attempt", events)
	}

	// A fresh request for the same server must be admissible immediately:
	// no cooldown and no leaked token from the aborted reservation.
	retry, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatalf("retry after failed audit: %v", err)
	}
	if retry.Joined() || !retry.owner {
		t.Fatal("retry attached to a stale reservation")
	}
	retry.Done()
}

// B1: a joiner waiting on a reserved job observes the owner's audit-failure
// abort and no additional audit is attempted.
func TestOwnerAuditFailureWhileJoinerWaits(t *testing.T) {
	const serverID int64 = 61
	writer := &failureRecordingAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)

	svc.mu.Lock()
	tokensBefore := len(svc.slotsOnDemand)
	svc.mu.Unlock()

	owner, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Done()
	joiner, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	defer joiner.Done()
	if owner.Joined() || !joiner.Joined() {
		t.Fatal("owner/joiner classification wrong")
	}
	if owner.job.state != stateReserved {
		t.Fatalf("owner state = %v, want reserved", owner.job.state)
	}

	if err := owner.WriteRequestedAudit(testAuditActor); !errors.Is(err, ErrRequestedAudit) {
		t.Fatalf("owner audit = %v", err)
	}
	owner.Abort("audit_failed")

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelWait()
	waited := make(chan error, 1)
	go func() { waited <- joiner.Wait(waitCtx) }()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("joiner wait = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("joiner never observed the abort decision")
	}

	accepted, code, jobID := joiner.Outcome()
	if accepted || code != "audit_failed" || jobID != "" {
		t.Fatalf("joiner decision = accepted=%v code=%q jobID=%q", accepted, code, jobID)
	}
	if writer.Calls() != 1 {
		t.Fatalf("audit attempts = %d, want only owner's failed attempt", writer.Calls())
	}

	svc.mu.Lock()
	inflight := len(svc.inflight)
	tokens := len(svc.slotsOnDemand)
	queued := len(svc.jobs)
	_, hasCooldown := svc.cooldowns[serverID]
	_, hasLast := svc.lastJob[serverID]
	svc.mu.Unlock()
	if inflight != 0 || tokens != tokensBefore || queued != 0 || hasCooldown || hasLast {
		t.Fatalf("inflight=%d tokens=%d queued=%d cooldown=%v last=%v",
			inflight, tokens, queued, hasCooldown, hasLast)
	}
}

// B2: shutdown between a successful requested audit and Accept must reject
// admission while preserving the already-recorded attempt.
func TestShutdownBetweenSuccessfulAuditAndAccept(t *testing.T) {
	const serverID int64 = 62
	writer := &fakeAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = writer }, nil)

	svc.mu.Lock()
	tokensBefore := len(svc.slotsOnDemand)
	svc.mu.Unlock()

	reservation, err := svc.ReserveManual(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Done()
	if err := reservation.WriteRequestedAudit(testAuditActor); err != nil {
		t.Fatal(err)
	}

	svc.BeginShutdown()
	if err := reservation.Accept(); !errors.Is(err, ErrShuttingDown) {
		t.Fatalf("accept after shutdown = %v, want ErrShuttingDown", err)
	}
	result := reservation.Result()
	if result.Accepted || result.Code != codeShuttingDown {
		t.Fatalf("decision = %+v", result)
	}

	svc.mu.Lock()
	inflight := len(svc.inflight)
	tokens := len(svc.slotsOnDemand)
	queued := len(svc.jobs)
	_, hasCooldown := svc.cooldowns[serverID]
	_, hasLast := svc.lastJob[serverID]
	svc.mu.Unlock()
	if inflight != 0 || tokens != tokensBefore || queued != 0 || hasCooldown || hasLast {
		t.Fatalf("inflight=%d tokens=%d queued=%d cooldown=%v last=%v",
			inflight, tokens, queued, hasCooldown, hasLast)
	}
	events := writer.Events()
	if len(events) != 1 || events[0].Action != audit.ActionMonitoringRefreshRequested {
		t.Fatalf("requested audit attempt was not preserved: %+v", events)
	}
}

// B3: Accept and BeginShutdown are serialized by the service mutex. Both
// outcomes are valid; neither leaks capacity or finalizes twice.
func TestAcceptVersusShutdownDeterministic(t *testing.T) {
	for _, tc := range []struct {
		name          string
		shutdownFirst bool
	}{
		{name: "accept_wins", shutdownFirst: false},
		{name: "shutdown_wins", shutdownFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const serverID int64 = 63
			svc, _ := newTestService(t, nil, nil)
			svc.mu.Lock()
			tokensBefore := len(svc.slotsOnDemand)
			svc.mu.Unlock()

			reservation, err := svc.ReserveManual(context.Background(), serverID)
			if err != nil {
				t.Fatal(err)
			}
			defer reservation.Done()

			if tc.shutdownFirst {
				svc.BeginShutdown()
				if err := reservation.Accept(); !errors.Is(err, ErrShuttingDown) {
					t.Fatalf("accept = %v, want ErrShuttingDown", err)
				}
				if reservation.Result().Accepted {
					t.Fatal("job accepted after shutdown won")
				}
			} else {
				if err := reservation.Accept(); err != nil {
					t.Fatalf("accept = %v", err)
				}
				if !reservation.Result().Accepted {
					t.Fatal("job not accepted when accept won")
				}
				svc.BeginShutdown()
				workers := NewWorkerPool(svc, &fakeCollector{}, 1)
				workers.Start()
				svc.CloseQueue()
				drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if ok, err := svc.DrainWorkers(drainCtx); !ok || err != nil {
					t.Fatalf("drain = %v, %v", ok, err)
				}
				if view := waitForLastJob(t, svc, serverID); view.Status != "canceled" {
					t.Fatalf("final state = %q, want canceled", view.Status)
				}
			}

			svc.mu.Lock()
			inflight := len(svc.inflight)
			tokens := len(svc.slotsOnDemand)
			queued := len(svc.jobs)
			svc.mu.Unlock()
			if inflight != 0 || tokens != tokensBefore || queued != 0 {
				t.Fatalf("inflight=%d tokens=%d queued=%d, want 0/%d/0",
					inflight, tokens, queued, tokensBefore)
			}
			if !reservation.job.finalized {
				t.Fatal("reservation was not finalized exactly once")
			}
		})
	}
}

// B4: closing the queue before or after Accept is serialized under the same
// mutex as enqueue. No send on a closed channel and no lost capacity.
func TestAcceptVersusQueueCloseDeterministic(t *testing.T) {
	for _, tc := range []struct {
		name       string
		closeFirst bool
	}{
		{name: "close_then_accept", closeFirst: true},
		{name: "accept_then_close", closeFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const serverID int64 = 64
			svc, _ := newTestService(t, nil, nil)
			svc.mu.Lock()
			tokensBefore := len(svc.slotsOnDemand)
			svc.mu.Unlock()

			reservation, err := svc.ReserveManual(context.Background(), serverID)
			if err != nil {
				t.Fatal(err)
			}
			defer reservation.Done()

			if tc.closeFirst {
				svc.CloseQueue()
				svc.CloseQueue() // idempotent; must not panic
				if err := reservation.Accept(); !errors.Is(err, ErrShuttingDown) {
					t.Fatalf("accept after close = %v, want ErrShuttingDown", err)
				}
				if len(svc.jobs) != 0 {
					t.Fatalf("queued jobs after close = %d, want 0", len(svc.jobs))
				}
			} else {
				if err := reservation.Accept(); err != nil {
					t.Fatalf("accept = %v", err)
				}
				svc.BeginShutdown()
				svc.CloseQueue()
				svc.CloseQueue()
				workers := NewWorkerPool(svc, &fakeCollector{}, 1)
				workers.Start()
				drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if ok, err := svc.DrainWorkers(drainCtx); !ok || err != nil {
					t.Fatalf("drain = %v, %v", ok, err)
				}
				if view := waitForLastJob(t, svc, serverID); view.Status != "canceled" {
					t.Fatalf("final state = %q, want canceled", view.Status)
				}
			}

			svc.mu.Lock()
			inflight := len(svc.inflight)
			tokens := len(svc.slotsOnDemand)
			queued := len(svc.jobs)
			svc.mu.Unlock()
			if inflight != 0 || tokens != tokensBefore || queued != 0 {
				t.Fatalf("inflight=%d tokens=%d queued=%d, want 0/%d/0",
					inflight, tokens, queued, tokensBefore)
			}
		})
	}
}
