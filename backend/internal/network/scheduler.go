package network

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"suar/internal/database"
)

const (
	defaultPollInterval       = 15 * time.Minute
	defaultTickInterval       = time.Minute
	defaultConcurrency        = 4
	defaultDueBatchMultiplier = 2
	defaultRefreshTimeout     = 60 * time.Second
)

// ResultObserver is invoked only after a network exposure snapshot is persisted.
type ResultObserver func(ctx context.Context, res CollectedResult)

// SchedulerOptions configures the network exposure background scheduler.
type SchedulerOptions struct {
	Store          Store
	Collector      *Collector
	Log            *slog.Logger
	PollInterval   time.Duration
	TickInterval   time.Duration
	Concurrency    int
	RefreshTimeout time.Duration
	Now            func() time.Time
	OnResult       ResultObserver
}

type inFlightCall struct {
	done chan struct{}
	res  *CollectedResult
	err  error
}

// Scheduler polls due servers for network exposure & firewall snapshots with
// bounded concurrency and per-server single-flight deduplication.
type Scheduler struct {
	store          Store
	collector      *Collector
	log            *slog.Logger
	pollInterval   time.Duration
	tickInterval   time.Duration
	concurrency    int
	refreshTimeout time.Duration
	now            func() time.Time

	sem chan struct{}

	mu                 sync.Mutex
	onResult           ResultObserver
	onSingleFlightJoin func(serverID int64) // unexported test hook
	inFlight           map[int64]*inFlightCall
	started            bool
	stopped            bool
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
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
	refreshTimeout := opts.RefreshTimeout
	if refreshTimeout <= 0 {
		refreshTimeout = defaultRefreshTimeout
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
		concurrency:    conc,
		refreshTimeout: refreshTimeout,
		now:            nowFn,
		onResult:       opts.OnResult,
		sem:            make(chan struct{}, conc),
		inFlight:       make(map[int64]*inFlightCall),
	}
}

// OnResult registers (or replaces) the observer callback invoked after each
// successful snapshot persist.
func (s *Scheduler) OnResult(obs ResultObserver) {
	s.mu.Lock()
	s.onResult = obs
	s.mu.Unlock()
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
// with per-server single-flight deduplication.
func (s *Scheduler) RunTickOnce(ctx context.Context) {
	if s.store == nil || s.collector == nil || ctx.Err() != nil {
		return
	}
	staleBefore := s.now().UTC().Add(-s.pollInterval)
	ids, err := s.store.ListServerIDsDueForNetworkPoll(ctx, staleBefore, s.concurrency*defaultDueBatchMultiplier)
	if err != nil {
		s.log.WarnContext(ctx, "network scheduler failed to list due servers", "error", err)
		return
	}
	for _, serverID := range ids {
		if ctx.Err() != nil {
			return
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
				s.log.WarnContext(ctx, "network poll failed", "server_id", id, "error", err)
			}
		}(serverID)
	}
}

// RefreshServer collects and persists network exposure for serverID immediately.
// Concurrent calls for the same serverID share one in-flight SSH collection while
// still honoring each caller's own context cancellation.
func (s *Scheduler) RefreshServer(ctx context.Context, serverID int64) (*CollectedResult, error) {
	if s.store == nil || s.collector == nil {
		return nil, errors.New("network scheduler is not configured")
	}
	return s.doSingleFlight(ctx, serverID, false)
}

func (s *Scheduler) doSingleFlight(ctx context.Context, serverID int64, persistErrorOnFail bool) (*CollectedResult, error) {
	s.mu.Lock()
	if existing, ok := s.inFlight[serverID]; ok {
		onJoin := s.onSingleFlightJoin
		s.mu.Unlock()
		if onJoin != nil {
			onJoin(serverID)
		}
		select {
		case <-existing.done:
			return existing.res, existing.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &inFlightCall{done: make(chan struct{})}
	s.inFlight[serverID] = call
	obs := s.onResult
	s.mu.Unlock()

	// For scheduled polls, bind the leader to ctx so Stop() cancels in-flight polls promptly.
	// For on-demand RefreshServer calls, detach from individual caller cancellations so
	// cancelling one waiter never aborts another concurrent waiter.
	baseCtx := ctx
	if !persistErrorOnFail {
		baseCtx = context.WithoutCancel(ctx)
	}
	runCtx, cancel := context.WithTimeout(baseCtx, s.refreshTimeout)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		res, err := s.collector.CollectServer(runCtx, serverID)
		if err != nil && persistErrorOnFail && runCtx.Err() == nil {
			s.persistErrorSnapshot(runCtx, serverID, err)
		}
		if err == nil && obs != nil && res != nil {
			obs(runCtx, *res)
		}
		call.res = res
		call.err = err
		s.mu.Lock()
		delete(s.inFlight, serverID)
		s.mu.Unlock()
		close(call.done)
	}()

	select {
	case <-call.done:
		return call.res, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Scheduler) persistErrorSnapshot(ctx context.Context, serverID int64, collectErr error) {
	payload, err := json.Marshal(SnapshotPayload{
		SchemaVersion:     SchemaVersion,
		SocketsCapability: CapabilityError,
		Sockets:           []ListeningSocket{},
		DriftPorts:        []DriftPort{},
		Firewall: FirewallInfo{
			Capability: CapabilityError,
			Backend:    FirewallBackendNone,
			Status:     FirewallStatusError,
		},
	})
	if err != nil {
		return
	}
	if err := s.store.UpsertServerNetworkSnapshot(ctx, database.ServerNetworkSnapshotRecord{
		ServerID:           serverID,
		OverallStatus:      string(StatusError),
		SocketsCapability:  string(CapabilityError),
		FirewallCapability: string(CapabilityError),
		FirewallBackend:    string(FirewallBackendNone),
		FirewallStatus:     string(FirewallStatusError),
		ErrorSummary:       sanitizeErrorSummary(collectErr.Error()),
		PayloadJSON:        payload,
		CollectedAt:        s.now().UTC(),
	}); err != nil {
		s.log.WarnContext(ctx, "network scheduler failed to persist error snapshot", "server_id", serverID, "error", err)
	}
}
