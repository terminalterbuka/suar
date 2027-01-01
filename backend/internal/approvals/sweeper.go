package approvals

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// DefaultSweepInterval controls how frequently expired pending approval
// requests are transitioned to status='expired'.
const DefaultSweepInterval = 5 * time.Minute

// SweeperOptions configures the background approval expiry sweeper.
type SweeperOptions struct {
	Store    *Store
	Interval time.Duration
	Log      *slog.Logger
}

// Sweeper periodically transitions stale pending approval requests to expired.
type Sweeper struct {
	store    *Store
	interval time.Duration
	log      *slog.Logger

	mu      sync.Mutex
	started bool
	stopped bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewSweeper creates a new background Sweeper with safe defaults.
func NewSweeper(opts SweeperOptions) *Sweeper {
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultSweepInterval
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	return &Sweeper{
		store:    opts.Store,
		interval: interval,
		log:      log,
	}
}

// Start launches the background sweep goroutine. Calling Start twice is a no-op.
func (s *Sweeper) Start(ctx context.Context) {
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

// Stop cancels the sweeper and waits until it exits or ctx expires.
func (s *Sweeper) Stop(ctx context.Context) error {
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

// RunOnce performs a single synchronous sweep of expired pending requests.
func (s *Sweeper) RunOnce(ctx context.Context) (int64, error) {
	if s == nil || s.store == nil || ctx.Err() != nil {
		return 0, ctx.Err()
	}
	n, err := s.store.ExpireStaleRequests(ctx)
	if err != nil && ctx.Err() == nil {
		s.log.WarnContext(ctx, "approval expiry sweep failed", "error", err)
		return 0, err
	}
	if n > 0 {
		s.log.DebugContext(ctx, "expired stale approval requests", "count", n)
	}
	return n, nil
}

func (s *Sweeper) loop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = s.RunOnce(ctx)
		}
	}
}
