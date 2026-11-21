package monitorsvc

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/monitoring"
	"suar/internal/server"
)

type dynamicResultCollector struct{}

func (dynamicResultCollector) Collect(_ context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
	return fullSuccessResult(id), nil
}

type resultCollector struct {
	res monitoring.EvaluationResult
	err error
}

func (c resultCollector) Collect(context.Context, int64, []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
	return c.res, c.err
}

func offlineResult(id int64) monitoring.EvaluationResult {
	res := fullSuccessResult(id)
	res.OperationalStatus = "offline"
	res.ErrorStage = server.ErrorStageSSHFailure
	code := string(server.ReasonSSHError)
	res.ErrorCode = &code
	return res
}

func degradedResult(id int64) monitoring.EvaluationResult {
	res := fullSuccessResult(id)
	res.OperationalStatus = "degraded"
	res.ErrorStage = server.ErrorStageCollectorEvaluation
	summary := monitoring.SummaryFailed
	res.ErrorCode = &summary
	code := "command_failed"
	res.CollectorStatus["disk"] = server.CollectorResult{State: monitoring.StateFailed, Code: &code}
	return res
}

func runOnDemandJob(t *testing.T, svc *Service, collector Collector, serverID int64) (JobView, *Reservation) {
	t.Helper()
	ctx := context.Background()
	reservation, err := svc.ReserveManual(ctx, serverID)
	if err != nil {
		t.Fatal(err)
	}
	if err := reservation.Accept(); err != nil {
		t.Fatal(err)
	}
	reservation.Done()

	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()
	view := waitForLastJob(t, svc, serverID)
	svc.BeginShutdown()
	svc.CloseQueue()
	ok, err := svc.DrainWorkers(ctx)
	if !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}
	return view, reservation
}

func runScheduledJob(t *testing.T, svc *Service, collector Collector, serverID int64) JobView {
	t.Helper()
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()
	enqueueTestJob(t, svc, serverID)
	view := waitForLastJob(t, svc, serverID)
	svc.BeginShutdown()
	svc.CloseQueue()
	if _, err := svc.DrainWorkers(context.Background()); err != nil {
		t.Fatal(err)
	}
	return view
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func TestPersistenceOfflineAndDegradedCompleteJob(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  func(int64) monitoring.EvaluationResult
	}{
		{"offline", offlineResult},
		{"degraded", degradedResult},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeSnapshotStore{}
			auditWriter := &fakeAuditWriter{}
			svc, _ := newTestService(t, func(o *Options) {
				o.SnapshotStore, o.AuditWriter = store, auditWriter
			}, nil)
			view, reservation := runOnDemandJob(t, svc, resultCollector{res: tc.res(20)}, 20)
			if view.Status != "completed" {
				t.Fatalf("job status = %s, want completed", view.Status)
			}
			if store.CallCount() != 1 {
				t.Fatalf("store calls = %d", store.CallCount())
			}
			patches := store.Patches()
			if len(patches) != 1 || patches[0].OperationalStatus != tc.res(20).OperationalStatus {
				t.Fatalf("patches = %+v", patches)
			}
			events := auditWriter.Events()
			if len(events) != 1 || events[0].Action != audit.ActionMonitoringRefreshCompleted {
				t.Fatalf("audit events = %+v", events)
			}
			if events[0].CorrelationID != reservation.CorrelationID() {
				t.Fatal("completion audit did not reuse job correlation ID")
			}
			if events[0].UserID != nil {
				t.Fatalf("audit actor = %v, want nil", events[0].UserID)
			}
			status, _ := events[0].Metadata["operational_status"].(string)
			if status != tc.res(20).OperationalStatus {
				t.Fatalf("audit operational_status = %q", status)
			}
		})
	}
}

func TestMappingFailureSkipsStore(t *testing.T) {
	store := &fakeSnapshotStore{}
	svc, _ := newTestService(t, func(o *Options) { o.SnapshotStore = store }, nil)
	view := runScheduledJob(t, svc, resultCollector{res: monitoring.EvaluationResult{}}, 21)
	if view.Status != "failed" || view.ErrorCode == nil || *view.ErrorCode != jobCodeSnapshotMapping {
		t.Fatalf("job = %+v", view)
	}
	if store.CallCount() != 0 {
		t.Fatalf("store called %d times after mapping failure", store.CallCount())
	}
}

func TestPersistenceFailureSentinels(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
	}{
		{"generic", errors.New("db down"), jobCodeSnapshotPersist},
		{"server deleted", server.ErrNoServer, jobCodeServerGone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeSnapshotStore{err: tc.err}
			svc, _ := newTestService(t, func(o *Options) { o.SnapshotStore = store }, nil)
			view := runScheduledJob(t, svc, resultCollector{res: fullSuccessResult(22)}, 22)
			if view.Status != "failed" || view.ErrorCode == nil || *view.ErrorCode != tc.code {
				t.Fatalf("job = %+v", view)
			}
		})
	}
}

type cancelingStore struct {
	started chan struct{}
	once    sync.Once
}

func (s *cancelingStore) UpsertMonitoringSnapshot(ctx context.Context, _ *sql.Tx, _ server.MonitoringSnapshotPatch) error {
	s.once.Do(func() { close(s.started) })
	<-ctx.Done()
	return ctx.Err()
}

func TestCancellationBeforeCommitCancelsJob(t *testing.T) {
	store := &cancelingStore{started: make(chan struct{})}
	svc, _ := newTestService(t, func(o *Options) { o.SnapshotStore = store }, nil)
	workers := NewWorkerPool(svc, resultCollector{res: fullSuccessResult(23)}, 1)
	workers.Start()
	enqueueTestJob(t, svc, 23)
	waitClosed(t, store.started, "upsert start")
	svc.cancelMonitor()
	view := waitForLastJob(t, svc, 23)
	if view.Status != "canceled" {
		t.Fatalf("job status = %s, want canceled", view.Status)
	}
	svc.CloseQueue()
	if _, err := svc.DrainWorkers(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type commitBarrierStore struct {
	committed chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (s *commitBarrierStore) UpsertMonitoringSnapshot(context.Context, *sql.Tx, server.MonitoringSnapshotPatch) error {
	s.once.Do(func() { close(s.committed) })
	<-s.release
	return nil
}

func TestCommitThenCancellationStillCompletesJob(t *testing.T) {
	store := &commitBarrierStore{committed: make(chan struct{}), release: make(chan struct{})}
	svc, _ := newTestService(t, func(o *Options) { o.SnapshotStore = store }, nil)
	workers := NewWorkerPool(svc, resultCollector{res: fullSuccessResult(24)}, 1)
	workers.Start()
	enqueueTestJob(t, svc, 24)
	waitClosed(t, store.committed, "commit")
	svc.cancelMonitor()
	close(store.release)
	view := waitForLastJob(t, svc, 24)
	if view.Status != "completed" {
		t.Fatalf("job status = %s, want completed", view.Status)
	}
	svc.CloseQueue()
	if _, err := svc.DrainWorkers(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorPanicSkipsSnapshot(t *testing.T) {
	store := &fakeSnapshotStore{}
	svc, _ := newTestService(t, func(o *Options) { o.SnapshotStore = store }, nil)
	collector := &selectivePanicCollector{panicID: 25}
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()
	enqueueTestJob(t, svc, 25)
	enqueueTestJob(t, svc, 26)
	waitForLastJob(t, svc, 25)
	waitForLastJob(t, svc, 26)
	svc.BeginShutdown()
	svc.CloseQueue()
	if _, err := svc.DrainWorkers(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, patch := range store.Patches() {
		if patch.ServerID == 25 {
			t.Fatal("panic produced a snapshot")
		}
	}
	if store.CallCount() != 1 {
		t.Fatalf("store calls = %d, want 1", store.CallCount())
	}
}

func TestCorrelationIDStableAndShared(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	first, err := svc.ReserveManual(context.Background(), 27)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := svc.ReserveManual(context.Background(), 27)
	if err != nil {
		t.Fatal(err)
	}
	corr := first.CorrelationID()
	if len(corr) != 32 {
		t.Fatalf("correlation length = %d", len(corr))
	}
	if _, err := hex.DecodeString(corr); err != nil {
		t.Fatalf("correlation not hex: %v", err)
	}
	if joined.CorrelationID() != corr {
		t.Fatal("joined reservation has a different correlation ID")
	}
	first.Abort("test")
	first.Done()
	joined.Done()
}

func TestAuditFailureDoesNotChangeOutcomeAndMetadataIsSafe(t *testing.T) {
	auditWriter := &fakeAuditWriter{err: errors.New("audit down")}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = auditWriter }, nil)
	view, _ := runOnDemandJob(t, svc, resultCollector{res: fullSuccessResult(28)}, 28)
	if view.Status != "completed" {
		t.Fatalf("audit failure changed job status: %s", view.Status)
	}
	for _, event := range auditWriter.Events() {
		if event.Action != audit.ActionMonitoringRefreshCompleted &&
			event.Action != audit.ActionMonitoringRefreshFailed {
			t.Fatalf("unexpected action %q", event.Action)
		}
		for key := range event.Metadata {
			switch key {
			case "job_id", "server_id", "status", "error_code", "operational_status":
			default:
				t.Fatalf("unsafe audit metadata key %q", key)
			}
		}
		serialized := strings.ToLower(event.Action)
		for _, forbidden := range []string{"credential", "stdout", "stderr", "command", "ciphertext"} {
			if strings.Contains(serialized, forbidden) {
				t.Fatalf("audit contains forbidden token %q", forbidden)
			}
		}
	}
}

func TestScheduledJobProducesNoAudit(t *testing.T) {
	auditWriter := &fakeAuditWriter{}
	svc, _ := newTestService(t, func(o *Options) { o.AuditWriter = auditWriter }, nil)
	runScheduledJob(t, svc, resultCollector{res: fullSuccessResult(29)}, 29)
	if len(auditWriter.Events()) != 0 {
		t.Fatalf("scheduled job wrote %d audit events", len(auditWriter.Events()))
	}
}

func TestDifferentServersPersistConcurrently(t *testing.T) {
	store := &fakeSnapshotStore{}
	svc, _ := newTestService(t, func(o *Options) { o.SnapshotStore = store }, nil)
	workers := NewWorkerPool(svc, dynamicResultCollector{}, 2)
	workers.Start()
	for _, id := range []int64{30, 31} {
		enqueueTestJob(t, svc, id)
		waitForLastJob(t, svc, id)
	}
	svc.BeginShutdown()
	svc.CloseQueue()
	if _, err := svc.DrainWorkers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.CallCount() != 2 {
		t.Fatalf("store calls = %d, want 2", store.CallCount())
	}
}
