package monitorsvc

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"suar/internal/monitoring"
	"suar/internal/server"
)

type WorkerPool struct {
	svc       *Service
	collector Collector
	workers   int

	mu      sync.Mutex
	started bool
}

func NewWorkerPool(svc *Service, collector Collector, workers int) *WorkerPool {
	return &WorkerPool{svc: svc, collector: collector, workers: workers}
}

func (p *WorkerPool) Started() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.started
}

// Start is the only place that launches worker goroutines. The application
// runtime calls it through monitoringRuntime.StartMonitoring before the
// scheduler is started.
func (p *WorkerPool) Start() {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return
	}
	p.started = true
	p.mu.Unlock()

	for i := 0; i < p.workers; i++ {
		p.svc.beginWorker()
		go p.worker()
	}
}

func (p *WorkerPool) worker() {
	defer p.svc.endWorker()
	for j := range p.svc.jobs {
		p.svc.mu.Lock()
		if p.svc.shuttingDown || p.svc.monitorCtx.Err() != nil || j.state != statePending {
			p.svc.finalizeLocked(j, stateCanceled, codeCanceled)
			p.svc.mu.Unlock()
			continue
		}
		j.state = stateRunning
		jobCtx := p.svc.monitorCtx
		if jobCtx.Err() != nil {
			p.svc.finalizeLocked(j, stateCanceled, codeCanceled)
			p.svc.mu.Unlock()
			continue
		}
		p.svc.mu.Unlock()

		res, state, code := p.collectSafely(jobCtx, j)
		operationalStatus := ""
		persisted := false
		if state == stateCompleted {
			state, code, operationalStatus = p.persist(j, jobCtx, res)
			if state == stateCompleted {
				persisted = true
				p.svc.recordCapabilitiesCollected(j.serverID, res)
				p.collectAndPersistWatchlist(jobCtx, j.serverID)
			}
		}

		p.svc.mu.Lock()
		p.svc.finalizeLocked(j, state, code)
		p.svc.mu.Unlock()

		if persisted && p.svc.opts.OnSnapshotPersisted != nil {
			p.svc.opts.OnSnapshotPersisted(jobCtx, j.serverID)
		}

		// Best-effort, after terminal finalization. Audit failure never
		// changes the job outcome or delays finalization.
		p.svc.writeJobAudit(j, state, code, operationalStatus)
	}
}

// persist maps and upserts one evaluation. The store commit is the
// linearization point: once Upsert returns nil, the job is completed even if
// cancellation arrives before in-memory finalization.
func (p *WorkerPool) persist(j *job, ctx context.Context, res monitoring.EvaluationResult) (jobState, string, string) {
	if p.svc.snapshotStore == nil {
		return stateFailed, jobCodeSnapshotPersist, ""
	}
	patch, err := BuildSnapshotPatch(j.serverID, res)
	if err != nil {
		return stateFailed, jobCodeSnapshotMapping, ""
	}
	if err := p.svc.snapshotStore.UpsertMonitoringSnapshot(ctx, nil, patch); err != nil {
		switch {
		case errors.Is(err, server.ErrNoServer):
			return stateFailed, jobCodeServerGone, ""
		case ctx.Err() != nil:
			return stateCanceled, codeCanceled, ""
		default:
			return stateFailed, jobCodeSnapshotPersist, ""
		}
	}
	return stateCompleted, "", res.OperationalStatus
}

// collectAndPersistWatchlist runs optional read-only service/container checks
// after the primary monitoring snapshot is persisted. Failures are logged and
// never fail the main telemetry poll.
func (p *WorkerPool) collectAndPersistWatchlist(ctx context.Context, serverID int64) {
	store := p.svc.opts.WatchlistStore
	factory := p.svc.opts.WatchlistRunnerFactory
	if store == nil || factory == nil {
		return
	}
	itemsMap, err := store.ResolveEffectiveItemsByServerIDs(ctx, []int64{serverID})
	if err != nil {
		slog.Default().Warn("watchlist resolve failed", "server_id", serverID, "error", err)
		return
	}
	items := itemsMap[serverID]
	if len(items) == 0 {
		return
	}
	run := factory(ctx, serverID)
	if run == nil {
		return
	}
	statuses := CollectWatchlistStatuses(ctx, items, run, p.svc.now().UTC())
	if len(statuses) == 0 {
		return
	}
	if err := store.UpsertStatuses(ctx, serverID, statuses); err != nil {
		slog.Default().Warn("watchlist status persist failed", "server_id", serverID, "error", err)
	}
}

// collectSafely isolates a panic at the per-job boundary. The recovery keeps
// the worker available for later jobs, but the panic is never treated as
// success: the caller finalizes the job as failed. The panic value and any
// collector output are intentionally not logged.
func (p *WorkerPool) collectSafely(ctx context.Context, j *job) (result monitoring.EvaluationResult, state jobState, code string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Default().Warn("monitoring collector panicked", "server_id", j.serverID)
			result = monitoring.EvaluationResult{}
			state = stateFailed
			code = codePanic
		}
	}()

	res, err := p.collector.Collect(ctx, j.serverID, p.svc.collectorsForJob(j))
	switch {
	case err == nil:
		return res, stateCompleted, ""
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil:
		return monitoring.EvaluationResult{}, stateCanceled, codeCanceled
	default:
		return monitoring.EvaluationResult{}, stateFailed, codeFailed
	}
}
