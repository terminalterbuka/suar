package probes

import (
	"context"
	"database/sql"
	"log/slog"
	"sync"
	"time"

	"suar/internal/database"
)

const (
	defaultTickInterval        = 15 * time.Second
	defaultPruneInterval       = 6 * time.Hour
	defaultConcurrency         = 8
	defaultRetentionDays       = 30
	defaultRollupRetentionDays = 90
	defaultDueBatchMultiplier  = 2
)

// ProbeStore is the persistence contract used by Scheduler.
type ProbeStore interface {
	ListDueEndpointProbes(ctx context.Context, now time.Time, limit int) ([]database.EndpointProbe, error)
	RecordEndpointProbeResult(ctx context.Context, r database.EndpointProbeResult) (int64, error)
	PruneEndpointProbeResults(ctx context.Context, retentionDays int) (int64, error)
	PruneEndpointProbeRollups(ctx context.Context, retentionDays int) (int64, error)
}

// SQLProbeStore adapts *sql.DB to ProbeStore using database package helpers.
type SQLProbeStore struct {
	DB *sql.DB
}

// ListDueEndpointProbes delegates to database.ListDueEndpointProbes.
func (s SQLProbeStore) ListDueEndpointProbes(ctx context.Context, now time.Time, limit int) ([]database.EndpointProbe, error) {
	return database.ListDueEndpointProbes(ctx, s.DB, now, limit)
}

// RecordEndpointProbeResult delegates to database.RecordEndpointProbeResult.
func (s SQLProbeStore) RecordEndpointProbeResult(ctx context.Context, r database.EndpointProbeResult) (int64, error) {
	return database.RecordEndpointProbeResult(ctx, s.DB, r)
}

// PruneEndpointProbeResults delegates to database.PruneEndpointProbeResults.
func (s SQLProbeStore) PruneEndpointProbeResults(ctx context.Context, retentionDays int) (int64, error) {
	return database.PruneEndpointProbeResults(ctx, s.DB, retentionDays)
}

// PruneEndpointProbeRollups delegates to database.PruneEndpointProbeRollups.
func (s SQLProbeStore) PruneEndpointProbeRollups(ctx context.Context, retentionDays int) (int64, error) {
	return database.PruneEndpointProbeRollups(ctx, s.DB, retentionDays)
}

// ResultObserver is invoked after a probe result is persisted successfully.
type ResultObserver func(ctx context.Context, probe database.EndpointProbe, result database.EndpointProbeResult)

// SchedulerOptions configures the endpoint probe worker pool scheduler.
type SchedulerOptions struct {
	Store               ProbeStore
	SecurityStore       SecuritySnapshotStore
	LegacyProber        *LegacyTLSProber
	Executor            *Executor
	Log                 *slog.Logger
	Concurrency         int
	RetentionDays       int
	RollupRetentionDays int
	TickInterval        time.Duration
	PruneInterval       time.Duration
	Now                 func() time.Time
	OnResult            ResultObserver
	OnSecurityResult    SecurityResultObserver
}

// Scheduler polls due endpoint probes with bounded concurrency, per-probe
// single-flight protection, and periodic retention pruning.
type Scheduler struct {
	store               ProbeStore
	securityStore       SecuritySnapshotStore
	legacyProber        *LegacyTLSProber
	executor            *Executor
	log                 *slog.Logger
	concurrency         int
	retentionDays       int
	rollupRetentionDays int
	tickInterval        time.Duration
	pruneInterval       time.Duration
	now                 func() time.Time
	onResult            ResultObserver
	onSecurityResult    SecurityResultObserver

	sem chan struct{}

	mu       sync.Mutex
	inFlight map[int64]struct{}
	started  bool
	stopped  bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewScheduler constructs a Scheduler with safe defaults.
func NewScheduler(opts SchedulerOptions) *Scheduler {
	conc := opts.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	retDays := opts.RetentionDays
	if retDays <= 0 {
		retDays = defaultRetentionDays
	}
	rollupRetDays := opts.RollupRetentionDays
	if rollupRetDays <= 0 {
		rollupRetDays = defaultRollupRetentionDays
	}
	tick := opts.TickInterval
	if tick <= 0 {
		tick = defaultTickInterval
	}
	prune := opts.PruneInterval
	if prune <= 0 {
		prune = defaultPruneInterval
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	exec := opts.Executor
	if exec == nil {
		exec = NewExecutor(nil)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Scheduler{
		store:               opts.Store,
		securityStore:       opts.SecurityStore,
		legacyProber:        opts.LegacyProber,
		executor:            exec,
		log:                 log,
		concurrency:         conc,
		retentionDays:       retDays,
		rollupRetentionDays: rollupRetDays,
		tickInterval:        tick,
		pruneInterval:       prune,
		now:                 nowFn,
		onResult:            opts.OnResult,
		onSecurityResult:    opts.OnSecurityResult,
		sem:                 make(chan struct{}, conc),
		inFlight:            make(map[int64]struct{}),
	}
}

// Start launches the background tick and prune loops once.
func (s *Scheduler) Start(parent context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.stopped {
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.started = true

	s.wg.Add(1)
	go s.loop(ctx)
}

// Stop cancels the scheduler loop and waits for all active workers to finish.
func (s *Scheduler) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	cancel := s.cancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Scheduler) loop(ctx context.Context) {
	defer s.wg.Done()
	tickTicker := time.NewTicker(s.tickInterval)
	defer tickTicker.Stop()
	pruneTicker := time.NewTicker(s.pruneInterval)
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tickTicker.C:
			s.RunTickOnce(ctx)
		case <-pruneTicker.C:
			s.RunPruneOnce(ctx)
		}
	}
}

// RunTickOnce fetches due probes and dispatches eligible ones respecting
// concurrency limits and per-probe single-flight protection.
func (s *Scheduler) RunTickOnce(ctx context.Context) {
	if s.store == nil {
		return
	}
	limit := s.concurrency * defaultDueBatchMultiplier
	due, err := s.store.ListDueEndpointProbes(ctx, s.now().UTC(), limit)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("endpoint probe scheduler failed to list due probes", "error", err)
		}
		return
	}

	for _, p := range due {
		if ctx.Err() != nil {
			return
		}
		if !s.tryAcquireInFlight(p.ID) {
			continue
		}
		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			s.releaseInFlight(p.ID)
			return
		default:
			s.releaseInFlight(p.ID)
			continue
		}
		s.wg.Add(1)
		go s.runProbe(ctx, p)
	}
}

func (s *Scheduler) runProbe(ctx context.Context, p database.EndpointProbe) {
	defer s.wg.Done()
	defer func() { <-s.sem }()
	defer s.releaseInFlight(p.ID)

	res, obs := s.executor.ExecuteWithObservation(ctx, p)
	id, err := s.store.RecordEndpointProbeResult(ctx, res)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("endpoint probe failed to persist result", "probe_id", p.ID, "error", err)
		}
		return
	}
	res.ID = id
	if s.onResult != nil {
		s.onResult(ctx, p, res)
	}

	if s.securityStore != nil && isSecurityAuditActive(p.SecurityAuditMode) {
		snap, persisted, secErr := RunSecurityAuditFromObservation(
			ctx, s.securityStore, s.legacyProber, s.log, p, obs, false, res.CheckedAt,
		)
		if secErr != nil {
			if ctx.Err() == nil {
				s.log.Warn("endpoint probe security audit failed", "probe_id", p.ID, "error", secErr)
			}
			return
		}
		if persisted && snap != nil && s.onSecurityResult != nil {
			s.onSecurityResult(ctx, p, *snap, res.InMaintenance)
		}
	}
}

// RunPruneOnce deletes raw probe results older than RetentionDays and hourly
// rollup buckets older than RollupRetentionDays.
func (s *Scheduler) RunPruneOnce(ctx context.Context) {
	if s.store == nil {
		return
	}
	deleted, err := s.store.PruneEndpointProbeResults(ctx, s.retentionDays)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("endpoint probe pruning failed", "error", err)
		}
	} else if deleted > 0 {
		s.log.Info("pruned expired endpoint probe results", "deleted", deleted, "retention_days", s.retentionDays)
	}

	deletedRollups, err := s.store.PruneEndpointProbeRollups(ctx, s.rollupRetentionDays)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("endpoint probe rollup pruning failed", "error", err)
		}
	} else if deletedRollups > 0 {
		s.log.Info("pruned expired endpoint probe rollups", "deleted", deletedRollups, "retention_days", s.rollupRetentionDays)
	}
}

func (s *Scheduler) tryAcquireInFlight(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.inFlight[id]; exists {
		return false
	}
	s.inFlight[id] = struct{}{}
	return true
}

func (s *Scheduler) releaseInFlight(id int64) {
	s.mu.Lock()
	delete(s.inFlight, id)
	s.mu.Unlock()
}
