// Package config loads Suar runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"suar/internal/monitoring"
	"suar/internal/terminal"
)

// Environment names.
const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

// Cookie security modes for SUAR_COOKIE_SECURE.
const (
	CookieSecureAuto  = "auto"
	CookieSecureTrue  = "true"
	CookieSecureFalse = "false"
)

// Config holds all runtime settings. It must never contain secrets that are
// logged; String/LogValue only expose non-sensitive fields.
type Config struct {
	// Env is "development" or "production".
	Env string
	// HTTPAddr is the listen address, e.g. ":8080".
	HTTPAddr string
	// DatabasePath is the SQLite database file path.
	DatabasePath string
	// WebDir is the directory containing the built frontend. Empty disables
	// static file serving (API-only mode, useful in development).
	WebDir string
	// LogLevel controls log verbosity.
	LogLevel slog.Level
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration
	// SessionTTL is the absolute lifetime of login sessions and their cookie.
	SessionTTL time.Duration
	// CookieSecure sets the Secure flag on the session cookie. Production
	// defaults to true; development (plain HTTP) defaults to false.
	CookieSecure bool
	// SSHConnectTimeout is the single overall budget for one SSH
	// connection attempt: TCP dial, protocol handshake and
	// authentication together (they run as one process in
	// crypto/ssh.NewClientConn).
	SSHConnectTimeout time.Duration
	// SSHCommandTimeout bounds each remote command execution.
	SSHCommandTimeout time.Duration
	// TrustedOrigin is the exact browser origin allowed to open
	// terminal WebSocket connections (SUAR_TRUSTED_ORIGIN). Empty
	// disables the exact-match gate: development then derives the
	// allowed origin from the request Host, and production fails
	// closed (the terminal endpoint is unavailable until configured).
	TrustedOrigin string
	// TerminalLimits are the interactive terminal session limits.
	TerminalLimits terminal.Limits
	// Monitoring holds the Phase 4 collector execution budgets.
	Monitoring monitoring.Limits
	// MonitoringEnabled controls whether the monitoring subsystem starts.
	MonitoringEnabled bool
	// MonitoringInterval is the scheduler poll interval.
	MonitoringInterval time.Duration
	// MonitoringJitterPercent is the ± jitter applied to each poll interval.
	MonitoringJitterPercent int
	// MonitoringRefreshCooldown throttles on-demand refresh per server.
	MonitoringRefreshCooldown time.Duration
	// MonitoringStaleAfter is the freshness threshold for a stored snapshot.
	MonitoringStaleAfter time.Duration
	// MonitoringWorkers bounds the monitoring worker pool.
	MonitoringWorkers int
	// MonitoringQueueSize bounds the monitoring job queue.
	MonitoringQueueSize int
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return FromLookup(os.LookupEnv)
}

// FromLookup builds a Config using the given lookup function. It exists so
// tests can supply an isolated environment.
func FromLookup(lookup func(string) (string, bool)) (Config, error) {
	get := func(key, def string) string {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}

	cfg := Config{
		Env:          strings.ToLower(get("SUAR_ENV", EnvProduction)),
		HTTPAddr:     get("SUAR_HTTP_ADDR", ":8080"),
		DatabasePath: get("SUAR_DATABASE_PATH", filepath.Join("data", "suar.db")),
		WebDir:       get("SUAR_WEB_DIR", ""),
	}

	var errs []error

	switch cfg.Env {
	case EnvDevelopment, EnvProduction:
	default:
		errs = append(errs, fmt.Errorf("SUAR_ENV: must be %q or %q, got %q", EnvDevelopment, EnvProduction, cfg.Env))
	}

	if _, _, err := net.SplitHostPort(cfg.HTTPAddr); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_HTTP_ADDR: %w", err))
	}

	if err := cfg.LogLevel.UnmarshalText([]byte(get("SUAR_LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_LOG_LEVEL: %w", err))
	}

	timeout, err := time.ParseDuration(get("SUAR_SHUTDOWN_TIMEOUT", "15s"))
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_SHUTDOWN_TIMEOUT: %w", err))
	case timeout <= 0:
		errs = append(errs, errors.New("SUAR_SHUTDOWN_TIMEOUT: must be positive"))
	}
	cfg.ShutdownTimeout = timeout

	ttl, err := time.ParseDuration(get("SUAR_SESSION_TTL", "24h"))
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_SESSION_TTL: %w", err))
	case ttl <= 0:
		errs = append(errs, errors.New("SUAR_SESSION_TTL: must be positive"))
	case ttl > 30*24*time.Hour:
		errs = append(errs, errors.New("SUAR_SESSION_TTL: must not exceed 720h (30 days)"))
	}
	cfg.SessionTTL = ttl

	secureMode := get("SUAR_COOKIE_SECURE", CookieSecureAuto)
	switch secureMode {
	case CookieSecureTrue:
		cfg.CookieSecure = true
	case CookieSecureFalse:
		cfg.CookieSecure = false
	case CookieSecureAuto:
		// Production is assumed to be HTTPS (see docs/DEPLOYMENT.md);
		// development is plain HTTP by definition.
		cfg.CookieSecure = cfg.Env != EnvDevelopment
	default:
		errs = append(errs, fmt.Errorf("SUAR_COOKIE_SECURE: must be one of %q, %q, %q, got %q",
			CookieSecureAuto, CookieSecureTrue, CookieSecureFalse, secureMode))
	}

	// SSH timeouts: one overall connect budget (dial + handshake + auth
	// are one process) and one per-command budget. Both are bounded so a
	// misconfiguration cannot pin resources indefinitely.
	connect, err := parseBoundedDuration(get("SUAR_SSH_CONNECT_TIMEOUT", "10s"), 60*time.Second)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_SSH_CONNECT_TIMEOUT: %w", err))
	case connect <= 0:
		errs = append(errs, errors.New("SUAR_SSH_CONNECT_TIMEOUT: must be positive"))
	}
	cfg.SSHConnectTimeout = connect

	command, err := parseBoundedDuration(get("SUAR_SSH_COMMAND_TIMEOUT", "5s"), 30*time.Second)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_SSH_COMMAND_TIMEOUT: %w", err))
	case command <= 0:
		errs = append(errs, errors.New("SUAR_SSH_COMMAND_TIMEOUT: must be positive"))
	}
	cfg.SSHCommandTimeout = command

	// Trusted origin for the terminal WebSocket handshake: the exact
	// Origin value browsers send for the deployment's public URL.
	if raw := get("SUAR_TRUSTED_ORIGIN", ""); raw != "" {
		if err := validateOrigin(raw); err != nil {
			errs = append(errs, fmt.Errorf("SUAR_TRUSTED_ORIGIN: %w", err))
		} else {
			cfg.TrustedOrigin = raw
		}
	}

	// Terminal session limits. Defaults come from
	// terminal.DefaultLimits; every override is bounded so a
	// misconfiguration cannot pin resources indefinitely.
	limits := terminal.DefaultLimits()

	if v, err := parseBoundedInt(get("SUAR_TERMINAL_MAX_SESSIONS_PER_USER", "4"), 1, 64); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_MAX_SESSIONS_PER_USER: %w", err))
	} else {
		limits.MaxSessionsPerUser = v
	}
	if v, err := parseBoundedInt(get("SUAR_TERMINAL_MAX_SESSIONS_PER_SERVER", "8"), 1, 128); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_MAX_SESSIONS_PER_SERVER: %w", err))
	} else {
		limits.MaxSessionsPerServer = v
	}
	if v, err := parseBoundedInt(get("SUAR_TERMINAL_MAX_SESSIONS_TOTAL", "32"), 1, 256); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_MAX_SESSIONS_TOTAL: %w", err))
	} else {
		limits.MaxSessionsTotal = v
	}

	idle, err := parseBoundedDuration(get("SUAR_TERMINAL_IDLE_TIMEOUT", "10m"), time.Hour)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_IDLE_TIMEOUT: %w", err))
	case idle < 30*time.Second:
		errs = append(errs, errors.New("SUAR_TERMINAL_IDLE_TIMEOUT: must be at least 30s"))
	}
	limits.IdleTimeout = idle

	lifetime, err := parseBoundedDuration(get("SUAR_TERMINAL_LIFETIME", "4h"), 24*time.Hour)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_LIFETIME: %w", err))
	case lifetime < 5*time.Minute:
		errs = append(errs, errors.New("SUAR_TERMINAL_LIFETIME: must be at least 5m"))
	}
	limits.SessionLifetime = lifetime

	queue, err := parseBoundedInt(get("SUAR_TERMINAL_OUTPUT_QUEUE", fmt.Sprint(256<<10)), 64<<10, 1<<20)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_OUTPUT_QUEUE: %w", err))
	} else {
		limits.OutputQueueLimit = queue
	}

	reval, err := parseBoundedDuration(get("SUAR_TERMINAL_REVALIDATION_INTERVAL", "60s"), 5*time.Minute)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_REVALIDATION_INTERVAL: %w", err))
	case reval < 5*time.Second:
		errs = append(errs, errors.New("SUAR_TERMINAL_REVALIDATION_INTERVAL: must be at least 5s"))
	}
	limits.RevalidationInterval = reval

	keepalive, err := parseBoundedDuration(get("SUAR_TERMINAL_SSH_KEEPALIVE_INTERVAL", "30s"), 2*time.Minute)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_SSH_KEEPALIVE_INTERVAL: %w", err))
	case keepalive < 5*time.Second:
		errs = append(errs, errors.New("SUAR_TERMINAL_SSH_KEEPALIVE_INTERVAL: must be at least 5s"))
	}
	limits.SSHKeepaliveInterval = keepalive

	ping, err := parseBoundedDuration(get("SUAR_TERMINAL_WS_PING_INTERVAL", "30s"), 2*time.Minute)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TERMINAL_WS_PING_INTERVAL: %w", err))
	case ping < 5*time.Second:
		errs = append(errs, errors.New("SUAR_TERMINAL_WS_PING_INTERVAL: must be at least 5s"))
	}
	limits.WSPingInterval = ping

	cfg.TerminalLimits = limits

	// Monitoring budgets are capped at their agreed maxima: configuration may
	// tighten a budget but never raise it above the contract. Every operation
	// is additionally clamped by the total-poll parent context at runtime.
	mon := monitoring.DefaultLimits()
	var monitorConnect time.Duration
	monitorConnect, err = parseBoundedDuration(get("SUAR_MONITORING_CONNECT_TIMEOUT", "10s"), 10*time.Second)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_CONNECT_TIMEOUT: %w", err))
	case monitorConnect < time.Millisecond:
		errs = append(errs, errors.New("SUAR_MONITORING_CONNECT_TIMEOUT: must be at least 1ms"))
	default:
		mon.Connect = monitorConnect
	}
	poll, err := parseBoundedDuration(get("SUAR_MONITORING_POLL_TIMEOUT", "20s"), 20*time.Second)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_POLL_TIMEOUT: %w", err))
	case poll < time.Millisecond:
		errs = append(errs, errors.New("SUAR_MONITORING_POLL_TIMEOUT: must be at least 1ms"))
	default:
		mon.TotalPoll = poll
	}
	collector, err := parseBoundedDuration(get("SUAR_MONITORING_COLLECTOR_TIMEOUT", "2s"), 2*time.Second)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_COLLECTOR_TIMEOUT: %w", err))
	case collector < time.Millisecond:
		errs = append(errs, errors.New("SUAR_MONITORING_COLLECTOR_TIMEOUT: must be at least 1ms"))
	default:
		mon.Collector = collector
	}
	gap, err := parseNonNegativeDuration(get("SUAR_MONITORING_CPU_SAMPLE_GAP", "300ms"), 300*time.Millisecond)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_CPU_SAMPLE_GAP: %w", err))
	} else {
		mon.CPUSampleGap = gap
	}
	output, err := parseBoundedInt(get("SUAR_MONITORING_OUTPUT_LIMIT", fmt.Sprint(64<<10)), 1, 64<<10)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_OUTPUT_LIMIT: %w", err))
	} else {
		mon.Output = output
	}
	if mon.Connect > mon.TotalPoll {
		errs = append(errs, errors.New("SUAR_MONITORING_CONNECT_TIMEOUT must not exceed SUAR_MONITORING_POLL_TIMEOUT"))
	}
	if mon.Collector > mon.TotalPoll {
		errs = append(errs, errors.New("SUAR_MONITORING_COLLECTOR_TIMEOUT must not exceed SUAR_MONITORING_POLL_TIMEOUT"))
	}
	if mon.CPUSampleGap >= mon.Collector {
		errs = append(errs, errors.New("SUAR_MONITORING_CPU_SAMPLE_GAP must be shorter than SUAR_MONITORING_COLLECTOR_TIMEOUT"))
	}
	cfg.Monitoring = mon

	// Phase 5 monitoring schedule and lifecycle budgets. These are additive
	// to the Phase 4 execution budgets above; none of those maxima are relaxed.
	enabled, err := strconv.ParseBool(get("SUAR_MONITORING_ENABLED", "true"))
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_ENABLED: %w", err))
	}
	monInterval := 60 * time.Second
	if v, err := parseBoundedDuration(get("SUAR_MONITORING_INTERVAL", "60s"), 60*time.Second); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_INTERVAL: %w", err))
	} else {
		monInterval = v
	}
	monJitter := 10
	if v, err := parseBoundedInt(get("SUAR_MONITORING_JITTER_PERCENT", "10"), 0, 25); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_JITTER_PERCENT: %w", err))
	} else {
		monJitter = v
	}
	monCooldown := 15 * time.Second
	if v, err := parseBoundedDuration(get("SUAR_MONITORING_REFRESH_COOLDOWN", "15s"), 60*time.Second); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_REFRESH_COOLDOWN: %w", err))
	} else {
		monCooldown = v
	}
	monStale := 2 * time.Minute
	if v, err := parseBoundedDuration(get("SUAR_MONITORING_STALE_AFTER", "2m"), 10*time.Minute); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_STALE_AFTER: %w", err))
	} else {
		monStale = v
	}
	monWorkers := 4
	if v, err := parseBoundedInt(get("SUAR_MONITORING_WORKERS", "4"), 1, 16); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_WORKERS: %w", err))
	} else {
		monWorkers = v
	}
	monQueue := 64
	if v, err := parseBoundedInt(get("SUAR_MONITORING_QUEUE_SIZE", "64"), 2, 256); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_QUEUE_SIZE: %w", err))
	} else {
		monQueue = v
	}
	switch {
	case monInterval < mon.TotalPoll:
		errs = append(errs, fmt.Errorf("SUAR_MONITORING_INTERVAL must be at least SUAR_MONITORING_POLL_TIMEOUT (%s)", mon.TotalPoll))
	case monCooldown > monInterval:
		errs = append(errs, errors.New("SUAR_MONITORING_REFRESH_COOLDOWN must not exceed SUAR_MONITORING_INTERVAL"))
	case monStale <= monInterval:
		errs = append(errs, errors.New("SUAR_MONITORING_STALE_AFTER must be greater than SUAR_MONITORING_INTERVAL"))
	case monStale%time.Millisecond != 0:
		errs = append(errs, errors.New("SUAR_MONITORING_STALE_AFTER must be millisecond-aligned"))
	case monQueue < monWorkers:
		errs = append(errs, errors.New("SUAR_MONITORING_QUEUE_SIZE must be at least SUAR_MONITORING_WORKERS"))
	}
	cfg.MonitoringEnabled = enabled
	cfg.MonitoringInterval = monInterval
	cfg.MonitoringJitterPercent = monJitter
	cfg.MonitoringRefreshCooldown = monCooldown
	cfg.MonitoringStaleAfter = monStale
	cfg.MonitoringWorkers = monWorkers
	cfg.MonitoringQueueSize = monQueue

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

// validateOrigin accepts only absolute http(s) origins without path,
// query or fragment — the shape browsers send in the Origin header.
func validateOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("not a URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.Host == "" {
		return errors.New("host is required")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be a bare origin (no path, query or fragment)")
	}
	return nil
}

// parseBoundedInt parses a decimal integer in [min, max].
func parseBoundedInt(raw string, min, max int) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("not a number: %w", err)
	}
	if v < min || v > max {
		return 0, fmt.Errorf("must be between %d and %d", min, max)
	}
	return v, nil
}

// parseBoundedDuration parses a duration that must stay under max.
func parseBoundedDuration(raw string, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	switch {
	case err != nil:
		return 0, err
	case d <= 0:
		return 0, errors.New("must be positive")
	case d > max:
		return 0, fmt.Errorf("must not exceed %s", max)
	}
	return d, nil
}

// parseNonNegativeDuration accepts zero, which disables the CPU sample gap.
func parseNonNegativeDuration(raw string, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	switch {
	case err != nil:
		return 0, err
	case d < 0:
		return 0, errors.New("must not be negative")
	case d > max:
		return 0, fmt.Errorf("must not exceed %s", max)
	}
	return d, nil
}

// IsDevelopment reports whether the app runs in development mode.
func (c Config) IsDevelopment() bool { return c.Env == EnvDevelopment }

// LogValue implements slog.LogValuer with non-sensitive fields only.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env),
		slog.String("http_addr", c.HTTPAddr),
		slog.String("database_path", c.DatabasePath),
		slog.String("web_dir", c.WebDir),
		slog.String("log_level", c.LogLevel.String()),
		slog.Duration("ssh_connect_timeout", c.SSHConnectTimeout),
		slog.Duration("ssh_command_timeout", c.SSHCommandTimeout),
		slog.String("trusted_origin", c.TrustedOrigin),
		slog.Int("terminal_max_per_user", c.TerminalLimits.MaxSessionsPerUser),
		slog.Int("terminal_max_per_server", c.TerminalLimits.MaxSessionsPerServer),
		slog.Int("terminal_max_total", c.TerminalLimits.MaxSessionsTotal),
		slog.Duration("terminal_idle_timeout", c.TerminalLimits.IdleTimeout),
		slog.Duration("terminal_lifetime", c.TerminalLimits.SessionLifetime),
		slog.Duration("monitoring_poll_timeout", c.Monitoring.TotalPoll),
		slog.Duration("monitoring_connect_timeout", c.Monitoring.Connect),
		slog.Duration("monitoring_collector_timeout", c.Monitoring.Collector),
		slog.Int("monitoring_output_limit", c.Monitoring.Output),
		slog.Bool("monitoring_enabled", c.MonitoringEnabled),
		slog.Duration("monitoring_interval", c.MonitoringInterval),
		slog.Int("monitoring_jitter_percent", c.MonitoringJitterPercent),
		slog.Duration("monitoring_refresh_cooldown", c.MonitoringRefreshCooldown),
		slog.Duration("monitoring_stale_after", c.MonitoringStaleAfter),
		slog.Int("monitoring_workers", c.MonitoringWorkers),
		slog.Int("monitoring_queue_size", c.MonitoringQueueSize),
	)
}
