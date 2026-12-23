package main

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/config"
	"suar/internal/monitoring"
	"suar/internal/monitorsvc"
	"suar/internal/server"
)

func gate2TestConfig(enabled bool) config.Config {
	return config.Config{
		MonitoringEnabled:         enabled,
		Monitoring:                monitoring.DefaultLimits(),
		MonitoringInterval:        time.Minute,
		MonitoringJitterPercent:   10,
		MonitoringRefreshCooldown: 15 * time.Second,
		MonitoringStaleAfter:      2 * time.Minute,
		MonitoringWorkers:         4,
		MonitoringQueueSize:       64,
	}
}

type enumeratorFunc func(context.Context, int64, int) ([]server.Server, error)

func (f enumeratorFunc) ListAfter(ctx context.Context, afterID int64, limit int) ([]server.Server, error) {
	return f(ctx, afterID, limit)
}

type collectorFunc func(context.Context, int64, []monitoring.CollectorName) (monitoring.EvaluationResult, error)

func (f collectorFunc) Collect(ctx context.Context, id int64, selected []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
	return f(ctx, id, selected)
}

type snapshotStoreFunc func(context.Context, *sql.Tx, server.MonitoringSnapshotPatch) error

func (f snapshotStoreFunc) UpsertMonitoringSnapshot(ctx context.Context, tx *sql.Tx, patch server.MonitoringSnapshotPatch) error {
	return f(ctx, tx, patch)
}

type auditWriterFunc func(context.Context, audit.Event) error

func (f auditWriterFunc) Insert(ctx context.Context, e audit.Event) error { return f(ctx, e) }

// noopOverrides keeps a started scheduler away from nil production collaborators.
func noopOverrides() runtimeOverrides {
	return runtimeOverrides{
		enumerator: enumeratorFunc(func(context.Context, int64, int) ([]server.Server, error) { return nil, nil }),
		collector: collectorFunc(func(context.Context, int64, []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
			return monitoring.EvaluationResult{}, nil
		}),
		snapshotStore: snapshotStoreFunc(func(context.Context, *sql.Tx, server.MonitoringSnapshotPatch) error { return nil }),
		auditWriter:   auditWriterFunc(func(context.Context, audit.Event) error { return nil }),
	}
}

func onlineResult(id int64) monitoring.EvaluationResult {
	return monitoring.EvaluationResult{
		ServerID:          id,
		OperationalStatus: "online",
		CheckedAt:         time.Now().UTC(),
		CollectorStatus:   server.CollectorStatus{},
		ErrorStage:        server.ErrorStageFullSuccess,
	}
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func stopRuntime(t *testing.T, runtime *monitoringRuntime) {
	t.Helper()
	runtime.BeginShutdown()
	runtime.CloseQueue()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ok, err := runtime.Stop(ctx); !ok || err != nil {
		t.Fatalf("Stop = %v, %v", ok, err)
	}
	if !errors.Is(runtime.Context().Err(), context.Canceled) {
		t.Fatalf("Stop must cancel monitoring context, got %v", runtime.Context().Err())
	}
}

func TestMonitoringRuntimeLifecycle(t *testing.T) {
	runtime := newMonitoringRuntimeWith(gate2TestConfig(true), nil, nil, nil, noopOverrides())
	if !runtime.Enabled() || runtime.dialer == nil || runtime.runner == nil {
		t.Fatal("enabled monitoring runtime must construct dialer and runner")
	}
	if runtime.svc == nil || runtime.scheduler == nil || runtime.workers == nil {
		t.Fatal("monitoring infrastructure must be constructed")
	}
	if runtime.HTTPService() == nil {
		t.Fatal("HTTP service must be available")
	}
	if runtime.SchedulerStarted() || runtime.WorkersStarted() {
		t.Fatal("constructor must not start scheduler or workers")
	}
	if runtime.svc.ProducerStarts() != 0 {
		t.Fatalf("constructor registered %d producers, want 0", runtime.svc.ProducerStarts())
	}

	// The explicit startup path starts workers first and the scheduler once.
	runtime.StartMonitoring()
	if !runtime.WorkersStarted() || !runtime.SchedulerStarted() {
		t.Fatal("StartMonitoring must start both workers and scheduler")
	}
	if got := runtime.svc.ProducerStarts(); got != 1 {
		t.Fatalf("producer starts after startup = %d, want 1", got)
	}

	// Repeated startup must not create duplicate scheduler loops.
	runtime.StartMonitoring()
	runtime.StartMonitoring()
	if got := runtime.svc.ProducerStarts(); got != 1 {
		t.Fatalf("producer starts after repeated startup = %d, want 1", got)
	}

	if runtime.Context().Err() != nil {
		t.Fatal("monitoring context must start active")
	}

	// StopScheduler is now a meaningful wait for a started producer.
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelStop()
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		if ok, err := runtime.StopScheduler(stopCtx); !ok || err != nil {
			t.Errorf("StopScheduler = %v, %v", ok, err)
		}
	}()
	runtime.BeginShutdown()
	waitSignal(t, waitDone, "scheduler producer to exit")

	runtime.CloseQueue()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ok, err := runtime.Stop(ctx); !ok || err != nil {
		t.Fatalf("Stop = %v, %v", ok, err)
	}
}

func TestMonitoringRuntimeDisabled(t *testing.T) {
	runtime := newMonitoringRuntime(gate2TestConfig(false), nil, nil, nil)
	if runtime.Enabled() || runtime.dialer != nil || runtime.runner != nil ||
		runtime.svc != nil || runtime.scheduler != nil || runtime.workers != nil {
		t.Fatal("disabled monitoring must not construct any monitoring components")
	}
	runtime.StartMonitoring()
	if runtime.svc != nil || runtime.scheduler != nil || runtime.workers != nil {
		t.Fatal("disabled monitoring must not start a scheduler or workers")
	}
	stopRuntime(t, runtime)
}

func TestMonitoringRuntimeScheduledExecutionPersistsSnapshot(t *testing.T) {
	var started atomic.Int32
	var snapshots atomic.Int32
	var audits atomic.Int32
	var enumerated atomic.Int32
	collected := make(chan int64, 8)
	patched := make(chan server.MonitoringSnapshotPatch, 8)

	overrides := noopOverrides()
	overrides.enumerator = enumeratorFunc(func(_ context.Context, afterID int64, _ int) ([]server.Server, error) {
		enumerated.Add(1)
		if afterID == 0 {
			return []server.Server{{ID: 42}}, nil
		}
		return nil, nil
	})
	overrides.collector = collectorFunc(func(_ context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
		started.Add(1)
		select {
		case collected <- id:
		default:
		}
		return onlineResult(id), nil
	})
	overrides.snapshotStore = snapshotStoreFunc(func(_ context.Context, _ *sql.Tx, patch server.MonitoringSnapshotPatch) error {
		snapshots.Add(1)
		select {
		case patched <- patch:
		default:
		}
		return nil
	})
	overrides.auditWriter = auditWriterFunc(func(context.Context, audit.Event) error {
		audits.Add(1)
		return nil
	})

	cfg := gate2TestConfig(true)
	cfg.MonitoringInterval = 20 * time.Millisecond
	cfg.Monitoring.TotalPoll = 5 * time.Millisecond
	runtime := newMonitoringRuntimeWith(cfg, nil, nil, nil, overrides)
	runtime.StartMonitoring()

	select {
	case id := <-collected:
		if id != 42 {
			t.Fatalf("collected server %d, want 42", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled job did not reach a worker")
	}
	select {
	case patch := <-patched:
		if patch.ServerID != 42 {
			t.Fatalf("snapshot server %d, want 42", patch.ServerID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled job did not persist a snapshot")
	}

	jobDeadline := time.Now().Add(2 * time.Second)
	var view monitorsvc.JobView
	var ok bool
	for time.Now().Before(jobDeadline) {
		view, ok = runtime.svc.LastJob(42)
		if ok && view.Source == "scheduled" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !ok || view.Source != "scheduled" {
		t.Fatalf("last job = %+v, %v; want a scheduled job", view, ok)
	}
	if audits.Load() != 0 {
		t.Fatalf("scheduled execution wrote %d audit events, want 0", audits.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for enumerated.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if enumerated.Load() < 2 {
		t.Fatalf("scheduler enumerated %d times, want repeated scheduled execution", enumerated.Load())
	}

	stopRuntime(t, runtime)
}

func TestMonitoringRuntimeManualRefreshJoinsScheduledJob(t *testing.T) {
	release := make(chan struct{})
	collected := make(chan int64, 4)
	var once sync.Once

	overrides := noopOverrides()
	overrides.enumerator = enumeratorFunc(func(_ context.Context, afterID int64, _ int) ([]server.Server, error) {
		if afterID == 0 {
			var servers []server.Server
			once.Do(func() { servers = []server.Server{{ID: 42}} })
			return servers, nil
		}
		return nil, nil
	})
	overrides.collector = collectorFunc(func(ctx context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
		select {
		case collected <- id:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return monitoring.EvaluationResult{}, ctx.Err()
		}
		return onlineResult(id), nil
	})

	runtime := newMonitoringRuntimeWith(gate2TestConfig(true), nil, nil, nil, overrides)
	runtime.StartMonitoring()
	select {
	case <-collected:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled job did not reach a worker")
	}

	reservation, err := runtime.svc.ReserveManual(context.Background(), 42)
	if err != nil {
		t.Fatalf("ReserveManual during scheduled job = %v", err)
	}
	defer reservation.Done()
	if !reservation.Joined() {
		t.Fatal("manual refresh must join the in-flight scheduled job for the same server")
	}

	close(release)
	stopRuntime(t, runtime)
}

func TestMonitoringRuntimeReservationBucketsRemainIndependent(t *testing.T) {
	release := make(chan struct{})
	collected := make(chan int64, 16)
	var once sync.Once

	overrides := noopOverrides()
	overrides.enumerator = enumeratorFunc(func(_ context.Context, afterID int64, _ int) ([]server.Server, error) {
		if afterID != 0 {
			return nil, nil
		}
		var servers []server.Server
		once.Do(func() {
			for id := int64(1); id <= 6; id++ {
				servers = append(servers, server.Server{ID: id})
			}
		})
		return servers, nil
	})
	overrides.collector = collectorFunc(func(ctx context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
		select {
		case collected <- id:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return monitoring.EvaluationResult{}, ctx.Err()
		}
		return onlineResult(id), nil
	})

	cfg := gate2TestConfig(true)
	cfg.MonitoringQueueSize = 8
	cfg.MonitoringWorkers = 4
	runtime := newMonitoringRuntimeWith(cfg, nil, nil, nil, overrides)
	runtime.StartMonitoring()

	// With four workers and gated collectors, only four jobs can be running;
	// the remaining two stay queued. All six scheduled tokens are occupied.
	for i := 0; i < cfg.MonitoringWorkers; i++ {
		select {
		case <-collected:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of %d scheduled jobs reached workers", i, cfg.MonitoringWorkers)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.svc.InflightCount() < 6 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := runtime.svc.InflightCount(); got != 6 {
		t.Fatalf("inflight jobs = %d, want 6 saturated scheduled slots", got)
	}

	// All six scheduled slots are occupied, but the two on-demand slots are
	// still available and remain bounded independently.
	first, err := runtime.svc.ReserveManual(context.Background(), 900)
	if err != nil {
		t.Fatalf("first manual reservation = %v", err)
	}
	first.Done()
	second, err := runtime.svc.ReserveManual(context.Background(), 901)
	if err != nil {
		t.Fatalf("second manual reservation = %v", err)
	}
	second.Done()
	if _, err := runtime.svc.ReserveManual(context.Background(), 902); !errors.Is(err, monitorsvc.ErrQueueFull) {
		t.Fatalf("third manual reservation = %v, want queue_full", err)
	}

	close(release)
	stopRuntime(t, runtime)
}
