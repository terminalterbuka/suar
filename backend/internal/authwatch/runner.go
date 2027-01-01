package authwatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	// DefaultManualCooldown enforces a per-server minimum interval between
	// operator-triggered manual auth watch scans.
	DefaultManualCooldown = 60 * time.Second

	// MaxConcurrentScans caps simultaneous SSH auth watch scans across
	// scheduled and manual triggers.
	MaxConcurrentScans = 4
)

var (
	// ErrScanCooldown is returned when a manual scan is requested before the
	// 60-second per-server cooldown elapses.
	ErrScanCooldown = errors.New("server auth watch scan cooldown active")

	// ErrSSHExecution wraps SSH connectivity or remote command errors during
	// auth watch collection (preserving any prior valid snapshot untouched).
	ErrSSHExecution = errors.New("auth watch ssh execution failed")
)

// ScanCooldownError carries the remaining retry duration when ErrScanCooldown fires.
type ScanCooldownError struct {
	RetryAfter time.Duration
}

func (e *ScanCooldownError) Error() string {
	secs := int(e.RetryAfter.Seconds())
	if secs < 1 {
		secs = 1
	}
	return fmt.Sprintf("auth watch scan cooldown active; retry after %ds", secs)
}

func (e *ScanCooldownError) Unwrap() error {
	return ErrScanCooldown
}

// CommandRunner executes a read-only command over SSH for serverID, capping
// stdout at maxBytes.
type CommandRunner interface {
	Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error)
}

// ResultObserver is called after a ServerAuthSnapshot is durably persisted.
type ResultObserver func(ctx context.Context, snap ServerAuthSnapshot)

// RunnerOptions configures an auth watch Runner.
type RunnerOptions struct {
	Store          *Store
	Exec           CommandRunner
	OnResult       ResultObserver
	Log            *slog.Logger
	ScanTimeout    time.Duration
	ManualCooldown time.Duration
	MaxConcurrent  int
	Now            func() time.Time
}

// Runner executes read-only SSH auth watch scans with bounded concurrency,
// strict timeout & output caps, manual cooldown enforcement, and atomic
// snapshot persistence.
type Runner struct {
	store          *Store
	exec           CommandRunner
	log            *slog.Logger
	scanTimeout    time.Duration
	manualCooldown time.Duration
	now            func() time.Time

	sem chan struct{}

	mu         sync.Mutex
	onResult   ResultObserver
	manualLast map[int64]time.Time
}

// NewRunner constructs a Runner with safe production defaults.
func NewRunner(opts RunnerOptions) *Runner {
	timeout := opts.ScanTimeout
	if timeout <= 0 {
		timeout = DefaultScanTimeout
	}
	cooldown := opts.ManualCooldown
	if cooldown <= 0 {
		cooldown = DefaultManualCooldown
	}
	maxConc := opts.MaxConcurrent
	if maxConc <= 0 {
		maxConc = MaxConcurrentScans
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Runner{
		store:          opts.Store,
		exec:           opts.Exec,
		log:            log,
		scanTimeout:    timeout,
		manualCooldown: cooldown,
		now:            nowFn,
		sem:            make(chan struct{}, maxConc),
		onResult:       opts.OnResult,
		manualLast:     make(map[int64]time.Time),
	}
}

func (r *Runner) clock() time.Time {
	if r != nil && r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

// SetObserver updates the post-persistence ResultObserver callback.
func (r *Runner) SetObserver(obs ResultObserver) {
	r.mu.Lock()
	r.onResult = obs
	r.mu.Unlock()
}

// PruneServerState removes in-memory cooldown tracking for a deleted server.
func (r *Runner) PruneServerState(serverID int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.manualLast, serverID)
	r.mu.Unlock()
}

// ScanServerManual triggers an on-demand auth watch scan for serverID while
// enforcing the 60-second per-server manual cooldown.
func (r *Runner) ScanServerManual(ctx context.Context, serverID int64) (ServerAuthSnapshot, error) {
	now := r.clock()

	r.mu.Lock()
	if last, ok := r.manualLast[serverID]; ok {
		elapsed := now.Sub(last)
		if elapsed < r.manualCooldown {
			remaining := r.manualCooldown - elapsed
			r.mu.Unlock()
			return ServerAuthSnapshot{}, &ScanCooldownError{RetryAfter: remaining}
		}
	}
	r.manualLast[serverID] = now
	r.mu.Unlock()

	return r.ScanServer(ctx, serverID)
}

// ScanServer runs AuthWatchCollectorScript on serverID, parses the bounded
// stdout, persists the snapshot atomically, and notifies the alert observer.
//
// If SSH execution fails, times out, or produces malformed output without
// SUAR_AUTH_BEGIN..SUAR_AUTH_END, any existing valid snapshot in PostgreSQL
// is preserved untouched.
func (r *Runner) ScanServer(ctx context.Context, serverID int64) (ServerAuthSnapshot, error) {
	if r == nil || r.exec == nil || r.store == nil {
		return ServerAuthSnapshot{}, fmt.Errorf("%w: runner not configured", ErrSSHExecution)
	}

	// Acquire global concurrency slot (max 4 parallel scans by default).
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return ServerAuthSnapshot{}, ctx.Err()
	}

	runCtx, cancel := context.WithTimeout(ctx, r.scanTimeout)
	defer cancel()

	stdout, err := r.exec.Run(runCtx, serverID, AuthWatchCollectorScript, MaxAuthWatchOutputBytes)
	if err != nil {
		r.log.WarnContext(ctx, "auth watch ssh collector failed", "server_id", serverID, "error", err)
		return ServerAuthSnapshot{}, fmt.Errorf("%w: %v", ErrSSHExecution, err)
	}

	raw := []byte(stdout)
	if len(raw) > MaxAuthWatchOutputBytes {
		raw = raw[:MaxAuthWatchOutputBytes]
	}

	snap, err := ParseCollectorOutput(raw, r.clock())
	if err != nil {
		r.log.WarnContext(ctx, "auth watch collector output malformed", "server_id", serverID, "error", err)
		return ServerAuthSnapshot{}, err
	}
	snap.ServerID = serverID

	saved, err := r.store.UpsertServerAuthSnapshot(ctx, snap)
	if err != nil {
		return ServerAuthSnapshot{}, err
	}

	r.mu.Lock()
	obs := r.onResult
	r.mu.Unlock()
	if obs != nil {
		obs(ctx, saved)
	}
	return saved, nil
}
