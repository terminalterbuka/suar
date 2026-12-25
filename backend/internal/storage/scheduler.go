package storage

import (
	"context"
	"database/sql"
	"log/slog"
	"sync"
	"time"

	"suar/internal/database"
)

const (
	defaultPollInterval       = 30 * time.Minute
	defaultTickInterval       = time.Minute
	defaultConcurrency        = 4
	defaultDueBatchMultiplier = 2
	defaultRefreshTimeout     = 45 * time.Second
)

// StorageStore is the persistence contract required by Scheduler.
type StorageStore interface {
	ListServerIDsDueForStoragePoll(ctx context.Context, staleBefore time.Time, limit int) ([]int64, error)
	UpsertServerStorageSnapshot(ctx context.Context, snap database.ServerStorageSnapshot) (database.ServerStorageSnapshot, error)
}

// SQLStorageStore adapts *sql.DB to StorageStore using database package helpers.
type SQLStorageStore struct {
	DB *sql.DB
}

// ListServerIDsDueForStoragePoll delegates to database.ListServerIDsDueForStoragePoll.
func (s SQLStorageStore) ListServerIDsDueForStoragePoll(ctx context.Context, staleBefore time.Time, limit int) ([]int64, error) {
	return database.ListServerIDsDueForStoragePoll(ctx, s.DB, staleBefore, limit)
}

// UpsertServerStorageSnapshot delegates to database.UpsertServerStorageSnapshot.
func (s SQLStorageStore) UpsertServerStorageSnapshot(ctx context.Context, snap database.ServerStorageSnapshot) (database.ServerStorageSnapshot, error) {
	return database.UpsertServerStorageSnapshot(ctx, s.DB, snap)
}

// ResultObserver is invoked only after UpsertServerStorageSnapshot succeeds.
type ResultObserver func(ctx context.Context, snap database.ServerStorageSnapshot)

type inFlightCall struct {
	done chan struct{}
	snap database.ServerStorageSnapshot
	err  error
}

// SchedulerOptions configures the storage health background scheduler.
type SchedulerOptions struct {
	Store          StorageStore
	Collector      *Collector
	Log            *slog.Logger
	PollInterval   time.Duration
	TickInterval   time.Duration
	RefreshTimeout time.Duration
	Concurrency    int
	Now            func() time.Time
	OnResult       ResultObserver
}

// Scheduler polls due servers for storage health snapshots with bounded concurrency
// and per-server single-flight coalescing.
type Scheduler struct {
	store          StorageStore
	collector      *Collector
	log            *slog.Logger
	pollInterval   time.Duration
	tickInterval   time.Duration
	refreshTimeout time.Duration
	concurrency    int
	now            func() time.Time
	onResult       ResultObserver

	// onSingleFlightJoin is an optional unexported test hook invoked (outside s.mu)
	// whenever a concurrent caller joins an in-flight collection for serverID.
	onSingleFlightJoin func(serverID int64)

	sem chan struct{}

	mu       sync.Mutex
	inFlight map[int64]*inFlightCall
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
	pollInt := opts.PollInterval
	if pollInt <= 0 {
		pollInt = defaultPollInterval
	}
	tickInt := opts.TickInterval
	if tickInt <= 0 {
		tickInt = defaultTickInterval
	}
	refreshTO := opts.RefreshTimeout
	if refreshTO <= 0 {
		refreshTO = defaultRefreshTimeout
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Scheduler{
		store:          opts.Store,
		collector:      opts.Collector,
		log:            log,
		pollInterval:   pollInt,
		tickInterval:   tickInt,
		refreshTimeout: refreshTO,
		concurrency:    conc,
		now:            nowFn,
		onResult:       opts.OnResult,
		sem:            make(chan struct{}, conc),
		inFlight:       make(map[int64]*inFlightCall),
	}
}

// Start begins the background tick loop. Calling Start more than once is a no-op.
func (s *Scheduler) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started || s.stopped {
		s.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.started = true
	s.cancel = cancel
	s.mu.Unlock()

	s.wg.Add(1)
	go s.loop(runCtx)
}

// Stop cancels background polling and waits for active workers until ctx expires.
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
	s.RunTickOnce(ctx)
	ticker := time.NewTicker(s.tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.RunTickOnce(ctx)
		}
	}
}

// RunTickOnce queries due server IDs and dispatches bounded concurrent polls
// with per-server single-flight protection.
func (s *Scheduler) RunTickOnce(ctx context.Context) {
	if s.store == nil || s.collector == nil || ctx.Err() != nil {
		return
	}
	staleBefore := s.now().UTC().Add(-s.pollInterval)
	ids, err := s.store.ListServerIDsDueForStoragePoll(ctx, staleBefore, s.concurrency*defaultDueBatchMultiplier)
	if err != nil {
		s.log.WarnContext(ctx, "storage scheduler failed to list due servers", "error", err)
		return
	}
	for _, serverID := range ids {
		if ctx.Err() != nil {
			return
		}
		if s.isInFlight(serverID) {
			continue
		}
		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		s.wg.Add(1)
		go func(id int64) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			if _, err := s.doSingleFlight(ctx, id, true); err != nil && ctx.Err() == nil {
				s.log.WarnContext(ctx, "storage poll failed", "server_id", id, "error", err)
			}
		}(serverID)
	}
}

// CollectAndStoreServer collects and persists storage health for a single server.
// Concurrent calls for the same serverID share one in-flight SSH collection while
// still honoring each caller's own context cancellation.
func (s *Scheduler) CollectAndStoreServer(ctx context.Context, serverID int64) (database.ServerStorageSnapshot, error) {
	if s.store == nil || s.collector == nil {
		return database.ServerStorageSnapshot{}, sql.ErrConnDone
	}
	return s.doSingleFlight(ctx, serverID, false)
}

func (s *Scheduler) doSingleFlight(ctx context.Context, serverID int64, bindToCallerCtx bool) (database.ServerStorageSnapshot, error) {
	s.mu.Lock()
	if existing, ok := s.inFlight[serverID]; ok {
		onJoin := s.onSingleFlightJoin
		s.mu.Unlock()
		if onJoin != nil {
			onJoin(serverID)
		}
		select {
		case <-existing.done:
			return existing.snap, existing.err
		case <-ctx.Done():
			return database.ServerStorageSnapshot{}, ctx.Err()
		}
	}
	call := &inFlightCall{done: make(chan struct{})}
	s.inFlight[serverID] = call
	obs := s.onResult
	s.mu.Unlock()

	baseCtx := ctx
	if !bindToCallerCtx {
		baseCtx = context.WithoutCancel(ctx)
	}
	runCtx, cancel := context.WithTimeout(baseCtx, s.refreshTimeout)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		snap, err := s.collectAndStoreLocked(runCtx, serverID, obs)
		call.snap = snap
		call.err = err
		s.mu.Lock()
		delete(s.inFlight, serverID)
		s.mu.Unlock()
		close(call.done)
	}()

	select {
	case <-call.done:
		return call.snap, call.err
	case <-ctx.Done():
		return database.ServerStorageSnapshot{}, ctx.Err()
	}
}

func (s *Scheduler) collectAndStoreLocked(ctx context.Context, serverID int64, obs ResultObserver) (database.ServerStorageSnapshot, error) {
	snap, err := s.collector.CollectServer(ctx, serverID)
	if err != nil {
		return database.ServerStorageSnapshot{}, err
	}
	saved, err := s.store.UpsertServerStorageSnapshot(ctx, snap)
	if err != nil {
		return database.ServerStorageSnapshot{}, err
	}
	if obs != nil {
		obs(ctx, saved)
	}
	return saved, nil
}

func (s *Scheduler) isInFlight(serverID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, busy := s.inFlight[serverID]
	return busy
}
