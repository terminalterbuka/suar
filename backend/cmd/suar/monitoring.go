package main

import (
	"context"
	"time"

	"suar/internal/audit"
	"suar/internal/config"
	"suar/internal/httpapi"
	"suar/internal/monitoring"
	"suar/internal/monitorsvc"
	"suar/internal/server"
	"suar/internal/ssh"
)

// monitoringRuntime owns the monitoring lifecycle boundary. It builds the
// scheduler and worker pool; StartMonitoring activates them in dependency
// order (workers first, then the scheduler).
type monitoringRuntime struct {
	ctx       context.Context
	cancel    context.CancelFunc
	dialer    *ssh.Monitor
	runner    *monitoring.Runner
	svc       *monitorsvc.Service
	scheduler *monitorsvc.Scheduler
	workers   *monitorsvc.WorkerPool
}

// runtimeOverrides are optional test seams. Production passes the zero value;
// tests inject deterministic collaborators without changing startup order.
type runtimeOverrides struct {
	enumerator             monitorsvc.ServerEnumerator
	collector              monitorsvc.Collector
	snapshotStore          monitorsvc.SnapshotStore
	auditWriter            monitorsvc.AuditWriter
	onSnapshotPersisted    func(context.Context, int64)
	watchlistStore         monitorsvc.WatchlistStore
	watchlistRunnerFactory func(context.Context, int64) monitorsvc.WatchlistRunner
}

func newMonitoringRuntime(cfg config.Config, svc *server.Service, store *server.Store, auditStore *audit.Store) *monitoringRuntime {
	return newMonitoringRuntimeWith(cfg, svc, store, auditStore, runtimeOverrides{})
}

func newMonitoringRuntimeWith(cfg config.Config, svc *server.Service, store *server.Store, auditStore *audit.Store, overrides runtimeOverrides) *monitoringRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	runtime := &monitoringRuntime{ctx: ctx, cancel: cancel}
	if !cfg.MonitoringEnabled {
		return runtime
	}

	var enumerator monitorsvc.ServerEnumerator
	if store != nil {
		enumerator = store
	}
	if overrides.enumerator != nil {
		enumerator = overrides.enumerator
	}
	var snapshotStore monitorsvc.SnapshotStore
	if store != nil {
		snapshotStore = store
	}
	if overrides.snapshotStore != nil {
		snapshotStore = overrides.snapshotStore
	}
	var auditWriter monitorsvc.AuditWriter
	if auditStore != nil {
		auditWriter = auditStore
	}
	if overrides.auditWriter != nil {
		auditWriter = overrides.auditWriter
	}
	var getter monitorsvc.ServerGetter
	if svc != nil {
		getter = svc
	}
	var samplePruner monitorsvc.SamplePruner
	if store != nil {
		samplePruner = store
	}

	runtime.dialer = ssh.NewMonitor(cfg.Monitoring.Connect, cfg.Monitoring.Collector)
	runtime.runner = monitoring.NewRunner(runtime.dialer, svc, cfg.Monitoring, nil)

	opts := monitorsvc.Options{
		Interval:               cfg.MonitoringInterval,
		JitterPercent:          cfg.MonitoringJitterPercent,
		MinInterval:            cfg.Monitoring.TotalPoll,
		RefreshCooldown:        cfg.MonitoringRefreshCooldown,
		StaleAfter:             cfg.MonitoringStaleAfter,
		TelemetryRetention:     cfg.TelemetryRetention,
		TelemetryPruneInterval: cfg.TelemetryPruneInterval,
		Workers:                cfg.MonitoringWorkers,
		QueueSize:              cfg.MonitoringQueueSize,
		Getter:                 getter,
		SnapshotStore:          snapshotStore,
		SamplePruner:           samplePruner,
		AuditWriter:            auditWriter,
		Clock:                  time.Now,
		OnSnapshotPersisted:    overrides.onSnapshotPersisted,
		WatchlistStore:         overrides.watchlistStore,
		WatchlistRunnerFactory: overrides.watchlistRunnerFactory,
	}
	runtime.svc = monitorsvc.NewService(opts, ctx, cancel)
	runtime.scheduler = monitorsvc.NewScheduler(runtime.svc, enumerator)
	collector := monitorsvc.Collector(runtime.runner)
	if overrides.collector != nil {
		collector = overrides.collector
	}
	runtime.workers = monitorsvc.NewWorkerPool(runtime.svc, collector, cfg.MonitoringWorkers)
	return runtime
}

// StartMonitoring activates the runtime in dependency order: the fixed worker
// pool is started before the scheduler, so no scheduled job can be enqueued
// before a worker is ranging over the jobs channel. Both starts are
// idempotent, and the whole call is a no-op when monitoring is disabled.
// Scheduler.Start has no failure mode: it marks the producer started and
// launches exactly one goroutine, so there is nothing to retry or report.
func (r *monitoringRuntime) StartMonitoring() {
	if r.svc == nil {
		return
	}
	r.StartWorkers()
	r.scheduler.Start()
}

// StartWorkers starts the fixed worker pool exactly once. It is synchronous:
// after it returns, workers are ranging over the jobs channel and ready.
func (r *monitoringRuntime) StartWorkers() {
	if r.workers != nil {
		r.workers.Start()
	}
}

// HTTPService exposes the runtime through httpapi's local interfaces without
// making the HTTP package import the orchestration implementation.
func (r *monitoringRuntime) HTTPService() httpapi.MonitoringService {
	if r.svc == nil {
		return nil
	}
	return monitoringHTTPService{svc: r.svc}
}

type monitoringHTTPService struct{ svc *monitorsvc.Service }

func (a monitoringHTTPService) ReserveManual(ctx context.Context, serverID int64) (httpapi.MonitoringReservation, error) {
	reservation, err := a.svc.ReserveManual(ctx, serverID)
	if err != nil {
		return nil, err
	}
	return monitoringHTTPReservation{reservation: reservation}, nil
}

func (a monitoringHTTPService) CooldownRemaining(serverID int64) time.Duration {
	return a.svc.CooldownRemaining(serverID)
}

type monitoringHTTPReservation struct{ reservation *monitorsvc.Reservation }

func (a monitoringHTTPReservation) Wait(ctx context.Context) error  { return a.reservation.Wait(ctx) }
func (a monitoringHTTPReservation) Outcome() (bool, string, string) { return a.reservation.Outcome() }
func (a monitoringHTTPReservation) Accept() error                   { return a.reservation.Accept() }
func (a monitoringHTTPReservation) Abort(reason string)             { a.reservation.Abort(reason) }
func (a monitoringHTTPReservation) Done()                           { a.reservation.Done() }
func (a monitoringHTTPReservation) Joined() bool                    { return a.reservation.Joined() }
func (a monitoringHTTPReservation) WriteRequestedAudit(actor int64) error {
	return a.reservation.WriteRequestedAudit(actor)
}

func (r *monitoringRuntime) Enabled() bool { return r.runner != nil }

func (r *monitoringRuntime) PollerStatus() httpapi.RadarPollerStatus {
	if r.svc == nil {
		return httpapi.RadarPollerStatus{
			Enabled: false,
			Status:  "disabled",
		}
	}
	st := r.svc.PollerStatus()
	return httpapi.RadarPollerStatus{
		Enabled:           st.Enabled,
		Status:            st.Status,
		IntervalSeconds:   st.IntervalSeconds,
		StaleAfterSeconds: st.StaleAfterSeconds,
		Inflight:          st.Inflight,
	}
}

func (r *monitoringRuntime) Context() context.Context { return r.ctx }

func (r *monitoringRuntime) SchedulerStarted() bool {
	return r.scheduler != nil && r.scheduler.Started()
}

func (r *monitoringRuntime) WorkersStarted() bool {
	return r.workers != nil && r.workers.Started()
}

func (r *monitoringRuntime) BeginShutdown() {
	if r.svc != nil {
		r.svc.BeginShutdown()
	}
}

func (r *monitoringRuntime) StopScheduler(ctx context.Context) (bool, error) {
	if r.svc == nil {
		return true, nil
	}
	return r.svc.WaitProducer(ctx)
}

func (r *monitoringRuntime) WaitReservations(ctx context.Context) error {
	if r.svc == nil {
		return nil
	}
	return r.svc.WaitReservations(ctx)
}

func (r *monitoringRuntime) CloseQueue() {
	if r.svc != nil {
		r.svc.CloseQueue()
	}
}

func (r *monitoringRuntime) Stop(ctx context.Context) (bool, error) {
	if r.svc == nil {
		r.cancel()
		return true, nil
	}
	ok, err := r.svc.DrainWorkers(ctx)
	r.cancel()
	return ok, err
}
