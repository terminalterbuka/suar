package hardening

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	// DefaultAuditTimeout is the strict per-server SSH execution timeout for
	// the read-only hardening collector script.
	DefaultAuditTimeout = 12 * time.Second

	// DefaultManualCooldown enforces a per-server minimum interval between
	// operator-triggered manual hardening audits.
	DefaultManualCooldown = 60 * time.Second

	// MaxConcurrentAudits caps simultaneous SSH hardening audits across
	// scheduled and manual triggers.
	MaxConcurrentAudits = 4
)

var (
	// ErrAuditCooldown is returned when a manual audit is requested before the
	// 60-second per-server cooldown elapses.
	ErrAuditCooldown = errors.New("server security audit cooldown active")

	// ErrSSHExecution wraps SSH connectivity or remote command errors during
	// hardening collection (preserving any prior valid snapshot untouched).
	ErrSSHExecution = errors.New("hardening ssh execution failed")
)

// AuditCooldownError carries the remaining retry duration when ErrAuditCooldown fires.
type AuditCooldownError struct {
	RetryAfter time.Duration
}

func (e *AuditCooldownError) Error() string {
	secs := int(e.RetryAfter.Seconds())
	if secs < 1 {
		secs = 1
	}
	return fmt.Sprintf("security audit cooldown active; retry after %ds", secs)
}

func (e *AuditCooldownError) Unwrap() error {
	return ErrAuditCooldown
}

// CommandRunner executes a read-only command over SSH for serverID, capping
// stdout at maxBytes.
type CommandRunner interface {
	Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error)
}

// MonitoringFallback holds optional patch/reboot fields from the latest
// server_monitoring_snapshots row (migration 0014) used to enrich collector
// readings when the collector reports unknown values.
type MonitoringFallback struct {
	PendingUpdates  *int
	SecurityUpdates *int
	RebootRequired  *bool
	PackageManager  *string
}

// MonitoringFallbackReader loads optional monitoring update/reboot metadata
// for a server.
type MonitoringFallbackReader interface {
	GetMonitoringFallback(ctx context.Context, serverID int64) (MonitoringFallback, bool, error)
}

const sqlGetMonitoringFallback = `
	SELECT pending_updates, security_updates, reboot_required, package_manager
	FROM server_monitoring_snapshots
	WHERE server_id = $1`

// SQLMonitoringFallbackReader queries server_monitoring_snapshots in PostgreSQL.
type SQLMonitoringFallbackReader struct {
	DB *sql.DB
}

// GetMonitoringFallback reads the latest update/reboot metadata for serverID.
func (r SQLMonitoringFallbackReader) GetMonitoringFallback(ctx context.Context, serverID int64) (MonitoringFallback, bool, error) {
	if r.DB == nil {
		return MonitoringFallback{}, false, nil
	}
	var (
		pending  sql.NullInt32
		secUpd   sql.NullInt32
		reboot   sql.NullBool
		pkgMgr   sql.NullString
		fallback MonitoringFallback
	)
	err := r.DB.QueryRowContext(ctx, sqlGetMonitoringFallback, serverID).Scan(&pending, &secUpd, &reboot, &pkgMgr)
	if errors.Is(err, sql.ErrNoRows) {
		return MonitoringFallback{}, false, nil
	}
	if err != nil {
		return MonitoringFallback{}, false, err
	}
	if pending.Valid && pending.Int32 >= 0 {
		v := int(pending.Int32)
		fallback.PendingUpdates = &v
	}
	if secUpd.Valid && secUpd.Int32 >= 0 {
		v := int(secUpd.Int32)
		fallback.SecurityUpdates = &v
	}
	if reboot.Valid {
		v := reboot.Bool
		fallback.RebootRequired = &v
	}
	if pkgMgr.Valid && pkgMgr.String != "" {
		v := pkgMgr.String
		fallback.PackageManager = &v
	}
	return fallback, true, nil
}

// ResultObserver is called after a ServerSecuritySnapshot is durably persisted.
type ResultObserver func(ctx context.Context, snap ServerSecuritySnapshot)

// RunnerOptions configures a hardening audit Runner.
type RunnerOptions struct {
	Store          *Store
	Exec           CommandRunner
	Fallback       MonitoringFallbackReader
	OnResult       ResultObserver
	Log            *slog.Logger
	AuditTimeout   time.Duration
	ManualCooldown time.Duration
	MaxConcurrent  int
	Now            func() time.Time
}

// Runner executes read-only SSH hardening audits with bounded concurrency,
// strict timeout & output caps, monitoring fallback enrichment, manual
// cooldown enforcement, and atomic snapshot persistence.
type Runner struct {
	store          *Store
	exec           CommandRunner
	fallback       MonitoringFallbackReader
	log            *slog.Logger
	auditTimeout   time.Duration
	manualCooldown time.Duration
	now            func() time.Time

	sem chan struct{}

	mu         sync.Mutex
	onResult   ResultObserver
	manualLast map[int64]time.Time
}

// NewRunner constructs a Runner with safe production defaults.
func NewRunner(opts RunnerOptions) *Runner {
	timeout := opts.AuditTimeout
	if timeout <= 0 {
		timeout = DefaultAuditTimeout
	}
	cooldown := opts.ManualCooldown
	if cooldown <= 0 {
		cooldown = DefaultManualCooldown
	}
	maxConc := opts.MaxConcurrent
	if maxConc <= 0 {
		maxConc = MaxConcurrentAudits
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
		fallback:       opts.Fallback,
		log:            log,
		auditTimeout:   timeout,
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

// AuditServerManual triggers an on-demand hardening audit for serverID while
// enforcing the 60-second per-server manual cooldown.
func (r *Runner) AuditServerManual(ctx context.Context, serverID int64) (ServerSecuritySnapshot, error) {
	now := r.clock()

	r.mu.Lock()
	if last, ok := r.manualLast[serverID]; ok {
		elapsed := now.Sub(last)
		if elapsed < r.manualCooldown {
			remaining := r.manualCooldown - elapsed
			r.mu.Unlock()
			return ServerSecuritySnapshot{}, &AuditCooldownError{RetryAfter: remaining}
		}
	}
	r.manualLast[serverID] = now
	r.mu.Unlock()

	return r.AuditServer(ctx, serverID)
}

// AuditServer runs the static read-only collector on serverID, parses and
// evaluates the 16 hardening checks (with monitoring snapshot fallback),
// persists the snapshot atomically, and notifies the alert observer.
//
// If SSH execution fails, times out, or produces malformed output, any existing
// valid snapshot in PostgreSQL is preserved untouched.
func (r *Runner) AuditServer(ctx context.Context, serverID int64) (ServerSecuritySnapshot, error) {
	if r == nil || r.exec == nil || r.store == nil {
		return ServerSecuritySnapshot{}, fmt.Errorf("%w: runner not configured", ErrSSHExecution)
	}

	// Acquire global concurrency slot (max 4 parallel audits by default).
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return ServerSecuritySnapshot{}, ctx.Err()
	}

	runCtx, cancel := context.WithTimeout(ctx, r.auditTimeout)
	defer cancel()

	stdout, err := r.exec.Run(runCtx, serverID, HardeningCollectorScript, MaxCollectorOutputBytes)
	if err != nil {
		r.log.WarnContext(ctx, "hardening ssh collector failed", "server_id", serverID, "error", err)
		return ServerSecuritySnapshot{}, fmt.Errorf("%w: %v", ErrSSHExecution, err)
	}

	if len(stdout) > MaxCollectorOutputBytes {
		stdout = stdout[:MaxCollectorOutputBytes]
	}

	raw, err := ParseCollectorOutput(stdout)
	if err != nil {
		r.log.WarnContext(ctx, "hardening collector output malformed", "server_id", serverID, "error", err)
		return ServerSecuritySnapshot{}, err
	}

	evalOpts := EvaluateOptions{
		ServerID: serverID,
		Now:      r.clock(),
	}
	if r.fallback != nil {
		fb, found, fbErr := r.fallback.GetMonitoringFallback(ctx, serverID)
		if fbErr != nil {
			r.log.WarnContext(ctx, "hardening monitoring fallback lookup failed", "server_id", serverID, "error", fbErr)
		} else if found {
			evalOpts.FallbackSecurityUpdates = fb.SecurityUpdates
			evalOpts.FallbackTotalUpdates = fb.PendingUpdates
			evalOpts.FallbackRebootRequired = fb.RebootRequired
			evalOpts.FallbackPackageManager = fb.PackageManager
		}
	}

	snap, err := Evaluate(raw, evalOpts)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}

	saved, err := r.store.UpsertServerSecuritySnapshot(ctx, snap)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}

	r.mu.Lock()
	obs := r.onResult
	r.mu.Unlock()
	if obs != nil {
		obs(ctx, saved)
	}
	return saved, nil
}
