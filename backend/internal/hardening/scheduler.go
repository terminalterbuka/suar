package hardening

import (
	"context"
	"crypto/rand"
	"database/sql"
	"log/slog"
	"math/big"
	"sync"
	"time"
)

const (
	// DefaultAuditInterval is the default cadence between background hardening
	// audits per server.
	DefaultAuditInterval = 6 * time.Hour

	// DefaultSchedulerTickInterval controls how frequently the scheduler scans
	// for servers due for a hardening audit.
	DefaultSchedulerTickInterval = 5 * time.Minute

	// DefaultSchedulerMaxJitter bounds cryptographic random jitter applied to
	// initial startup and between ticks to prevent thundering-herd SSH bursts.
	DefaultSchedulerMaxJitter = 2 * time.Minute

	defaultDueBatchLimit = 32
)

// DueServerLister lists server IDs that are eligible and due for a scheduled
// hardening audit (active/non-offline servers whose security_audited_at is NULL
// or older than cutoff).
type DueServerLister interface {
	ListDueServerIDs(ctx context.Context, cutoff time.Time, limit int) ([]int64, error)
}

const sqlListDueServersForHardeningAudit = `
	SELECT s.id
	FROM servers s
	LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
	WHERE s.status <> 'unreachable'
	  AND COALESCE(m.operational_status, '') <> 'offline'
	  AND s.host_key IS NOT NULL
	  AND s.host_key <> ''
	  AND (s.security_audited_at IS NULL OR s.security_audited_at <= $1)
	ORDER BY s.security_audited_at ASC NULLS FIRST, s.id ASC
	LIMIT $2`

// SQLDueServerLister queries PostgreSQL for servers due for hardening audit.
type SQLDueServerLister struct {
	DB *sql.DB
}

// ListDueServerIDs returns up to limit eligible server IDs due at cutoff.
func (l SQLDueServerLister) ListDueServerIDs(ctx context.Context, cutoff time.Time, limit int) ([]int64, error) {
	if l.DB == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultDueBatchLimit
	}
	rows, err := l.DB.QueryContext(ctx, sqlListDueServersForHardeningAudit, cutoff.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

// SchedulerOptions configures the background hardening audit Scheduler.
type SchedulerOptions struct {
	DueLister     DueServerLister
	Runner        *Runner
	Log           *slog.Logger
	AuditInterval time.Duration
	TickInterval  time.Duration
	MaxJitter     time.Duration
	Concurrency   int
	Now           func() time.Time
}

// Scheduler periodically audits due active Linux servers over SSH with
// cryptographic random jitter and bounded parallelism.
type Scheduler struct {
	dueLister     DueServerLister
	runner        *Runner
	log           *slog.Logger
	auditInterval time.Duration
	tickInterval  time.Duration
	maxJitter     time.Duration
	concurrency   int
	now           func() time.Time

	mu      sync.Mutex
	started bool
	stopped bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewScheduler constructs a Scheduler with safe defaults.
func NewScheduler(opts SchedulerOptions) *Scheduler {
	auditInt := opts.AuditInterval
	if auditInt <= 0 {
		auditInt = DefaultAuditInterval
	}
	tickInt := opts.TickInterval
	if tickInt <= 0 {
		tickInt = DefaultSchedulerTickInterval
	}
	maxJitter := opts.MaxJitter
	if maxJitter < 0 {
		maxJitter = 0
	} else if maxJitter == 0 && opts.TickInterval == 0 {
		maxJitter = DefaultSchedulerMaxJitter
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = MaxConcurrentAudits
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
		dueLister:     opts.DueLister,
		runner:        opts.Runner,
		log:           log,
		auditInterval: auditInt,
		tickInterval:  tickInt,
		maxJitter:     maxJitter,
		concurrency:   conc,
		now:           nowFn,
	}
}

// Start launches the background audit loop. Calling Start more than once is a no-op.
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

// Stop cancels the scheduler loop and waits for active audits until ctx expires.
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

	if s.maxJitter > 0 {
		if !sleepContext(ctx, cryptoJitter(s.maxJitter)) {
			return
		}
	}

	for {
		s.RunOnce(ctx)
		wait := s.tickInterval
		if s.maxJitter > 0 {
			wait += cryptoJitter(s.maxJitter)
		}
		if !sleepContext(ctx, wait) {
			return
		}
	}
}

// RunOnce performs one bounded-concurrency sweep of currently due servers.
func (s *Scheduler) RunOnce(ctx context.Context) {
	if s == nil || s.dueLister == nil || s.runner == nil || ctx.Err() != nil {
		return
	}
	cutoff := s.now().UTC().Add(-s.auditInterval)
	ids, err := s.dueLister.ListDueServerIDs(ctx, cutoff, defaultDueBatchLimit)
	if err != nil {
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "list due servers for hardening audit failed", "error", err)
		}
		return
	}
	if len(ids) == 0 {
		return
	}

	sem := make(chan struct{}, s.concurrency)
	var sweepWG sync.WaitGroup
	for _, id := range ids {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			sweepWG.Wait()
			return
		}
		sweepWG.Add(1)
		go func(serverID int64) {
			defer sweepWG.Done()
			defer func() { <-sem }()
			if _, err := s.runner.AuditServer(ctx, serverID); err != nil && ctx.Err() == nil {
				s.log.DebugContext(ctx, "scheduled hardening audit skipped/failed", "server_id", serverID, "error", err)
			}
		}(id)
	}
	sweepWG.Wait()
}

// cryptoJitter returns a cryptographically random duration in [0, max).
func cryptoJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
