package monitorsvc

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"time"

	"suar/internal/server"
)

const maxListAttempts = 3

var retryDelays = []time.Duration{10 * time.Millisecond, 30 * time.Millisecond}

type timerRetrySource struct{}

func (timerRetrySource) After(d time.Duration) <-chan time.Time { return time.After(d) }

type randJitterSource struct{}

func (randJitterSource) IntN(n int) int {
	if n <= 0 {
		return 0
	}
	return rand.Intn(n)
}

type Scheduler struct {
	svc        *Service
	enumerator ServerEnumerator

	mu      sync.Mutex
	started bool
}

func NewScheduler(svc *Service, enumerator ServerEnumerator) *Scheduler {
	return &Scheduler{svc: svc, enumerator: enumerator}
}

func (s *Scheduler) Started() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// Start launches the scheduler loop in its own goroutine and returns once the
// producer is registered, so WaitProducer is meaningful immediately after
// Start returns. It is idempotent: repeated calls never create a second loop.
// The application runtime calls it exactly once through
// monitoringRuntime.StartMonitoring, after the worker pool is ready.
func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	registered := make(chan struct{})
	go s.run(registered)
	<-registered
}

func (s *Scheduler) run(registered chan<- struct{}) {
	s.svc.beginProducer()
	defer s.svc.endProducer()
	close(registered)

	ctx := s.svc.SchedulerContext()
	timer := time.NewTimer(0)
	defer timer.Stop()

	var pruneTicker *time.Ticker
	var pruneC <-chan time.Time
	if s.svc.opts.SamplePruner != nil && s.svc.opts.TelemetryRetention > 0 && s.svc.opts.TelemetryPruneInterval > 0 {
		pruneTicker = time.NewTicker(s.svc.opts.TelemetryPruneInterval)
		defer pruneTicker.Stop()
		pruneC = pruneTicker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.onTick(ctx)
			timer.Reset(s.nextInterval())
		case <-s.svc.wake:
			s.refill(ctx)
		case <-pruneC:
			_, _ = s.svc.PruneTelemetry(ctx)
		}
	}
}

func (s *Scheduler) onTick(ctx context.Context) {
	s.svc.CleanupExpired(ctx)
	s.svc.mu.Lock()
	if !s.svc.scanActive && !s.svc.shuttingDown {
		s.svc.scanActive = true
		s.svc.cursorID = 0
	}
	s.svc.mu.Unlock()
	s.refill(ctx)
}

func (s *Scheduler) nextInterval() time.Duration {
	base := s.svc.opts.Interval
	pct := s.svc.opts.JitterPercent
	if pct <= 0 || s.svc.opts.Jitter == nil {
		return base
	}
	span := int64(base) * int64(pct) / 100
	if span <= 0 {
		return base
	}
	delta := int64(s.svc.opts.Jitter.IntN(2*int(span)+1)) - span
	next := base + time.Duration(delta)
	if next < s.svc.opts.MinInterval {
		next = s.svc.opts.MinInterval
	}
	return next
}

func (s *Scheduler) listWithRetry(ctx context.Context, cursor int64, limit int) ([]server.Server, error) {
	for attempt := 1; attempt <= maxListAttempts; attempt++ {
		rows, err := s.enumerator.ListAfter(ctx, cursor, limit)
		if err == nil {
			return rows, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, server.ErrConcurrentUpdate) || attempt == maxListAttempts {
			return nil, err
		}
		source := s.svc.opts.Retry
		if source == nil {
			source = timerRetrySource{}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-source.After(retryDelays[attempt-1]):
		}
	}
	return nil, nil
}

func (s *Scheduler) refill(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}

		s.svc.mu.Lock()
		if s.svc.shuttingDown || !s.svc.scanActive || s.svc.refilling ||
			s.svc.retryPending || !s.svc.hasScheduledTokenLocked() {
			s.svc.mu.Unlock()
			return
		}
		s.svc.refilling = true
		s.svc.retryPending = true
		cursor := s.svc.cursorID
		limit := s.svc.availableScheduledLocked()
		s.svc.mu.Unlock()

		batch, err := s.listWithRetry(ctx, cursor, limit)

		s.svc.mu.Lock()
		s.svc.retryPending = false
		if err != nil {
			s.svc.refilling = false
			s.svc.scanActive = false
			s.svc.cursorID = 0
			s.svc.mu.Unlock()
			return
		}

		lastProcessed := cursor
		stopped := false
		for _, srv := range batch {
			if ctx.Err() != nil || s.svc.shuttingDown {
				stopped = true
				break
			}
			if _, active := s.svc.inflight[srv.ID]; active {
				lastProcessed = srv.ID
				continue
			}
			if !s.svc.hasScheduledTokenLocked() {
				stopped = true
				break
			}
			job := s.svc.newScheduledJobLocked(srv.ID)
			if job == nil {
				stopped = true
				break
			}
			if err := s.svc.enqueueLocked(job); err != nil {
				stopped = true
				s.svc.scanActive = false
				s.svc.cursorID = 0
				break
			}
			lastProcessed = srv.ID
		}
		s.svc.cursorID = lastProcessed

		if stopped {
			s.svc.refilling = false
			s.svc.mu.Unlock()
			return
		}
		if len(batch) == 0 || len(batch) < limit {
			s.svc.cursorID = 0
			s.svc.scanActive = false
			s.svc.refilling = false
			s.svc.mu.Unlock()
			return
		}
		s.svc.refilling = false
		s.svc.mu.Unlock()
	}
}
