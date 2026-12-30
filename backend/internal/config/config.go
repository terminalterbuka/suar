// Package config loads Suar runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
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
	// DatabaseURL is the PostgreSQL connection string (SUAR_DATABASE_URL or
	// SUAR_DATABASE_URL_FILE). Never log or format directly; use
	// RedactDatabaseURL.
	DatabaseURL string
	// DatabaseMaxOpenConns caps open PostgreSQL connections in the pool.
	DatabaseMaxOpenConns int
	// DatabaseMaxIdleConns caps idle PostgreSQL connections in the pool.
	DatabaseMaxIdleConns int
	// DatabaseConnMaxLifetime bounds how long a connection may be reused.
	DatabaseConnMaxLifetime time.Duration
	// DatabaseConnMaxIdleTime bounds how long an idle connection stays open.
	DatabaseConnMaxIdleTime time.Duration
	// WebDir is the directory containing the built frontend. Empty disables
	// static file serving (API-only mode, useful in development).
	WebDir string
	// LogLevel controls log verbosity.
	LogLevel slog.Level
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration
	// SessionTTL is the absolute lifetime of login sessions and their cookie.
	SessionTTL time.Duration
	// SessionIdleTimeout caps how long an interactive session may remain idle
	// before expiring (0 disables idle expiration).
	SessionIdleTimeout time.Duration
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
	// TrustedProxies lists reverse proxy IPs or CIDRs whose X-Forwarded-For
	// header is trusted when resolving the real client IP (SUAR_TRUSTED_PROXIES).
	// Empty by default so direct deployments ignore X-Forwarded-For completely.
	TrustedProxies []netip.Prefix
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
	// TelegramAPIBaseURL is the base URL for Telegram Bot API calls.
	TelegramAPIBaseURL string
	// AlertAllowInsecureHTTP allows plain HTTP or private/loopback targets for
	// alert channels (intended for sandboxes or internal webhooks only).
	AlertAllowInsecureHTTP bool
	// AlertHTTPTimeout bounds outbound alert notification HTTP requests.
	AlertHTTPTimeout time.Duration
	// TelemetryRetention bounds how long historical metric samples are kept.
	TelemetryRetention time.Duration
	// TelemetryPruneInterval controls how often expired metric samples are pruned.
	TelemetryPruneInterval time.Duration
	// CertCheckInterval controls how often SSL/TLS certificates are polled.
	CertCheckInterval time.Duration
	// MCPEnabled controls whether the read-only MCP endpoint and token creation are enabled.
	MCPEnabled bool
	// MCPRateLimitRPM caps requests per minute for each MCP token (clamped to 1..600).
	MCPRateLimitRPM int
	// MCPDisabledTools lists canonical MCP tool names disabled globally.
	MCPDisabledTools []string
	// ProbeAllowedCIDRs lists opt-in private/CGNAT CIDRs permitted for outbound
	// endpoint probes and TLS certificate checks (SUAR_PROBE_ALLOWED_CIDRS).
	// Immutable deny ranges (loopback, link-local, metadata) can never be bypassed.
	ProbeAllowedCIDRs []string
	// ProbeConcurrency bounds concurrent outbound endpoint probe executions.
	ProbeConcurrency int
	// ProbeRetentionDays bounds how long endpoint_probe_results rows are retained.
	ProbeRetentionDays int
	// ProbeRollupRetentionDays bounds how long endpoint_probe_rollups_hourly rows
	// are retained (SUAR_PROBE_ROLLUP_RETENTION_DAYS, default 90, range 30..3650).
	ProbeRollupRetentionDays int
	// StoragePollInterval controls how often storage health snapshots (ZFS, mdadm, SMART/NVMe)
	// are refreshed per server (SUAR_STORAGE_POLL_INTERVAL, default 30m, range 5m..24h).
	StoragePollInterval time.Duration
	// StorageConcurrency bounds concurrent SSH storage health polls (SUAR_STORAGE_CONCURRENCY, default 4, range 1..32).
	StorageConcurrency int
	// NetworkPollInterval controls how often network exposure & firewall snapshots
	// are refreshed per server (SUAR_NETWORK_POLL_INTERVAL, default 15m, range 5m..24h).
	NetworkPollInterval time.Duration
	// NetworkConcurrency bounds concurrent SSH network exposure polls (SUAR_NETWORK_CONCURRENCY, default 4, range 1..32).
	NetworkConcurrency int
	// UpdateCheck enables admin-only cached checks against GitHub Releases (SUAR_UPDATE_CHECK, default true).
	UpdateCheck bool
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return FromLookupWithReadFile(os.LookupEnv, os.ReadFile)
}

// FromLookup builds a Config using the given lookup function. It exists so
// tests can supply an isolated environment.
func FromLookup(lookup func(string) (string, bool)) (Config, error) {
	return FromLookupWithReadFile(lookup, os.ReadFile)
}

// FromLookupWithReadFile builds a Config using injectable environment lookup and
// file reading functions.
func FromLookupWithReadFile(lookup func(string) (string, bool), readFile func(string) ([]byte, error)) (Config, error) {
	get := func(key, def string) string {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}

	cfg := Config{
		Env:      strings.ToLower(get("SUAR_ENV", EnvProduction)),
		HTTPAddr: get("SUAR_HTTP_ADDR", ":8080"),
		WebDir:   get("SUAR_WEB_DIR", ""),
	}

	var errs []error

	dsn, err := loadDatabaseURL(lookup, readFile)
	if err != nil {
		errs = append(errs, err)
	} else {
		cfg.DatabaseURL = dsn
	}

	if v, err := parseBoundedInt(get("SUAR_DATABASE_MAX_OPEN_CONNS", "25"), 1, 200); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_DATABASE_MAX_OPEN_CONNS: %w", err))
	} else {
		cfg.DatabaseMaxOpenConns = v
	}
	if v, err := parseBoundedInt(get("SUAR_DATABASE_MAX_IDLE_CONNS", "5"), 0, 200); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_DATABASE_MAX_IDLE_CONNS: %w", err))
	} else {
		cfg.DatabaseMaxIdleConns = v
	}
	if cfg.DatabaseMaxOpenConns > 0 && cfg.DatabaseMaxIdleConns > cfg.DatabaseMaxOpenConns {
		errs = append(errs, errors.New("SUAR_DATABASE_MAX_IDLE_CONNS must not exceed SUAR_DATABASE_MAX_OPEN_CONNS"))
	}
	if d, err := parseBoundedDuration(get("SUAR_DATABASE_CONN_MAX_LIFETIME", "30m"), 24*time.Hour); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_DATABASE_CONN_MAX_LIFETIME: %w", err))
	} else {
		cfg.DatabaseConnMaxLifetime = d
	}
	if d, err := parseBoundedDuration(get("SUAR_DATABASE_CONN_MAX_IDLE_TIME", "5m"), 24*time.Hour); err != nil {
		errs = append(errs, fmt.Errorf("SUAR_DATABASE_CONN_MAX_IDLE_TIME: %w", err))
	} else {
		cfg.DatabaseConnMaxIdleTime = d
	}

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

	const minSessionIdleTimeout = 5 * time.Minute
	rawIdleTimeout, idleTimeoutSet := lookup("SUAR_SESSION_IDLE_TIMEOUT")
	rawIdleTimeout = strings.TrimSpace(rawIdleTimeout)
	if !idleTimeoutSet || rawIdleTimeout == "" {
		cfg.SessionIdleTimeout = 60 * time.Minute
		if cfg.SessionTTL > 0 && cfg.SessionTTL < cfg.SessionIdleTimeout {
			if cfg.SessionTTL >= minSessionIdleTimeout {
				cfg.SessionIdleTimeout = cfg.SessionTTL
			} else {
				cfg.SessionIdleTimeout = 0
			}
		}
	} else {
		idleTimeout, err := time.ParseDuration(rawIdleTimeout)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("SUAR_SESSION_IDLE_TIMEOUT: %w", err))
		case idleTimeout < 0:
			errs = append(errs, errors.New("SUAR_SESSION_IDLE_TIMEOUT: must not be negative"))
		case idleTimeout > 0 && idleTimeout < minSessionIdleTimeout:
			errs = append(errs, errors.New("SUAR_SESSION_IDLE_TIMEOUT: must be 0 or at least 5m"))
		case idleTimeout > 0 && cfg.SessionTTL > 0 && idleTimeout > cfg.SessionTTL:
			errs = append(errs, errors.New("SUAR_SESSION_IDLE_TIMEOUT: must not exceed SUAR_SESSION_TTL"))
		}
		cfg.SessionIdleTimeout = idleTimeout
	}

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

	rawTrustedProxies := parseCommaList(get("SUAR_TRUSTED_PROXIES", ""))
	if len(rawTrustedProxies) > 0 {
		prefixes, proxyErrs := parseTrustedProxies(rawTrustedProxies)
		errs = append(errs, proxyErrs...)
		cfg.TrustedProxies = prefixes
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

	allowInsecureHTTP, err := strconv.ParseBool(get("SUAR_ALERT_ALLOW_INSECURE_HTTP", "false"))
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_ALERT_ALLOW_INSECURE_HTTP: %w", err))
	}
	cfg.AlertAllowInsecureHTTP = allowInsecureHTTP

	tgBase, err := validateTelegramBaseURL(get("SUAR_TELEGRAM_API_BASE_URL", "https://api.telegram.org"), allowInsecureHTTP)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_TELEGRAM_API_BASE_URL: %w", err))
	} else {
		cfg.TelegramAPIBaseURL = tgBase
	}

	alertTimeout, err := parseBoundedDuration(get("SUAR_ALERT_HTTP_TIMEOUT", "10s"), 60*time.Second)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_ALERT_HTTP_TIMEOUT: %w", err))
	case alertTimeout < time.Second:
		errs = append(errs, errors.New("SUAR_ALERT_HTTP_TIMEOUT: must be at least 1s"))
	}
	cfg.AlertHTTPTimeout = alertTimeout

	telemetryRetention, err := parseBoundedDuration(get("SUAR_TELEMETRY_RETENTION", "720h"), 8760*time.Hour)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TELEMETRY_RETENTION: %w", err))
	case telemetryRetention < time.Hour:
		errs = append(errs, errors.New("SUAR_TELEMETRY_RETENTION: must be at least 1h"))
	}
	cfg.TelemetryRetention = telemetryRetention

	telemetryPruneInterval, err := parseBoundedDuration(get("SUAR_TELEMETRY_PRUNE_INTERVAL", "1h"), 24*time.Hour)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_TELEMETRY_PRUNE_INTERVAL: %w", err))
	case telemetryPruneInterval < time.Minute:
		errs = append(errs, errors.New("SUAR_TELEMETRY_PRUNE_INTERVAL: must be at least 1m"))
	}
	cfg.TelemetryPruneInterval = telemetryPruneInterval

	certCheckInterval, err := parseBoundedDuration(get("SUAR_CERT_CHECK_INTERVAL", "6h"), 168*time.Hour)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("SUAR_CERT_CHECK_INTERVAL: %w", err))
	case certCheckInterval < time.Minute:
		errs = append(errs, errors.New("SUAR_CERT_CHECK_INTERVAL: must be at least 1m"))
	}
	cfg.CertCheckInterval = certCheckInterval

	mcpEnabled, err := strconv.ParseBool(get("SUAR_MCP_ENABLED", "false"))
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MCP_ENABLED: %w", err))
	}
	cfg.MCPEnabled = mcpEnabled

	mcpRPM, err := parseClampedInt(get("SUAR_MCP_RATE_LIMIT_RPM", "60"), 1, 600)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_MCP_RATE_LIMIT_RPM: %w", err))
	} else {
		cfg.MCPRateLimitRPM = mcpRPM
	}

	cfg.MCPDisabledTools = parseCommaList(get("SUAR_MCP_DISABLED_TOOLS", ""))

	rawProbeCIDRs := parseCommaList(get("SUAR_PROBE_ALLOWED_CIDRS", ""))
	if len(rawProbeCIDRs) > 0 {
		validatedCIDRs := make([]string, 0, len(rawProbeCIDRs))
		for _, entry := range rawProbeCIDRs {
			pfx, err := netip.ParsePrefix(entry)
			if err != nil {
				errs = append(errs, fmt.Errorf("SUAR_PROBE_ALLOWED_CIDRS: invalid CIDR %q: %w", entry, err))
				continue
			}
			validatedCIDRs = append(validatedCIDRs, pfx.Masked().String())
		}
		cfg.ProbeAllowedCIDRs = validatedCIDRs
	}

	probeConc, err := parseBoundedInt(get("SUAR_PROBE_CONCURRENCY", "8"), 1, 64)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_PROBE_CONCURRENCY: %w", err))
	} else {
		cfg.ProbeConcurrency = probeConc
	}

	probeRet, err := parseBoundedInt(get("SUAR_PROBE_RETENTION_DAYS", "30"), 1, 365)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_PROBE_RETENTION_DAYS: %w", err))
	} else {
		cfg.ProbeRetentionDays = probeRet
	}

	probeRollupRet, err := parseBoundedInt(get("SUAR_PROBE_ROLLUP_RETENTION_DAYS", "90"), 30, 3650)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_PROBE_ROLLUP_RETENTION_DAYS: %w", err))
	} else {
		cfg.ProbeRollupRetentionDays = probeRollupRet
	}

	storageInterval, err := parseBoundedDuration(get("SUAR_STORAGE_POLL_INTERVAL", "30m"), 24*time.Hour)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_STORAGE_POLL_INTERVAL: %w", err))
	} else if storageInterval < 5*time.Minute {
		errs = append(errs, errors.New("SUAR_STORAGE_POLL_INTERVAL: must be at least 5m"))
	} else {
		cfg.StoragePollInterval = storageInterval
	}

	storageConc, err := parseBoundedInt(get("SUAR_STORAGE_CONCURRENCY", "4"), 1, 32)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_STORAGE_CONCURRENCY: %w", err))
	} else {
		cfg.StorageConcurrency = storageConc
	}

	networkInterval, err := parseBoundedDuration(get("SUAR_NETWORK_POLL_INTERVAL", "15m"), 24*time.Hour)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_NETWORK_POLL_INTERVAL: %w", err))
	} else if networkInterval < 5*time.Minute {
		errs = append(errs, errors.New("SUAR_NETWORK_POLL_INTERVAL: must be at least 5m"))
	} else {
		cfg.NetworkPollInterval = networkInterval
	}

	networkConc, err := parseBoundedInt(get("SUAR_NETWORK_CONCURRENCY", "4"), 1, 32)
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_NETWORK_CONCURRENCY: %w", err))
	} else {
		cfg.NetworkConcurrency = networkConc
	}

	updateCheck, err := parseUpdateCheckBool(get("SUAR_UPDATE_CHECK", "true"))
	if err != nil {
		errs = append(errs, fmt.Errorf("SUAR_UPDATE_CHECK: %w", err))
	} else {
		cfg.UpdateCheck = updateCheck
	}

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func parseUpdateCheckBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("must be a boolean (true/false/1/0/yes/no/on/off), got %q", raw)
	}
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

// validateTelegramBaseURL normalizes and validates SUAR_TELEGRAM_API_BASE_URL.
func validateTelegramBaseURL(raw string, allowInsecureHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("not a URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowInsecureHTTP {
		if scheme != "http" && scheme != "https" {
			return "", errors.New("scheme must be http or https")
		}
	} else if scheme != "https" {
		return "", errors.New("scheme must be https unless SUAR_ALERT_ALLOW_INSECURE_HTTP is true")
	}
	if u.Host == "" {
		return "", errors.New("host is required")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must not include userinfo, query, or fragment")
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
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

// parseClampedInt parses a decimal integer and clamps it into [min, max].
func parseClampedInt(raw string, min, max int) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("not a number: %w", err)
	}
	if v < min {
		return min, nil
	}
	if v > max {
		return max, nil
	}
	return v, nil
}

func parseTrustedProxies(entries []string) ([]netip.Prefix, []error) {
	seen := make(map[netip.Prefix]struct{}, len(entries))
	out := make([]netip.Prefix, 0, len(entries))
	var errs []error
	for _, entry := range entries {
		var pfx netip.Prefix
		if parsed, err := netip.ParsePrefix(entry); err == nil {
			addr := parsed.Addr()
			bits := parsed.Bits()
			if addr.Is4In6() {
				addr = addr.Unmap()
				if bits >= 96 {
					bits -= 96
				} else {
					bits = 0
				}
			}
			pfx = netip.PrefixFrom(addr, bits).Masked()
		} else if addr, addrErr := netip.ParseAddr(entry); addrErr == nil {
			addr = addr.Unmap()
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			errs = append(errs, fmt.Errorf("SUAR_TRUSTED_PROXIES: invalid IP or CIDR %q", entry))
			continue
		}
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}
		out = append(out, pfx)
	}
	if len(out) == 0 {
		return nil, errs
	}
	return out, errs
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		item := strings.ToLower(strings.TrimSpace(part))
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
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

// loadDatabaseURL resolves and validates the PostgreSQL DSN from
// SUAR_DATABASE_URL or SUAR_DATABASE_URL_FILE. File contents and passwords never
// appear in returned errors.
func loadDatabaseURL(lookup func(string) (string, bool), readFile func(string) ([]byte, error)) (string, error) {
	rawEnv, envSet := lookup("SUAR_DATABASE_URL")
	rawFile, fileSet := lookup("SUAR_DATABASE_URL_FILE")

	if envSet && fileSet {
		return "", errors.New("SUAR_DATABASE_URL: set either SUAR_DATABASE_URL or SUAR_DATABASE_URL_FILE, not both")
	}
	if !envSet && !fileSet {
		return "", errors.New("SUAR_DATABASE_URL: required (set SUAR_DATABASE_URL or SUAR_DATABASE_URL_FILE)")
	}

	var dsn string
	if envSet {
		dsn = strings.TrimSpace(rawEnv)
	} else {
		path := strings.TrimSpace(rawFile)
		if path == "" {
			return "", errors.New("SUAR_DATABASE_URL_FILE: file path must not be empty")
		}
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("SUAR_DATABASE_URL_FILE: stat %s: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("SUAR_DATABASE_URL_FILE: %s is not a regular file (mode %s)", path, info.Mode())
		}
		raw, err := readFile(path)
		if err != nil {
			return "", fmt.Errorf("SUAR_DATABASE_URL_FILE: read %s: %w", path, err)
		}
		dsn = strings.TrimSpace(string(raw))
	}

	if err := validateDatabaseURL(dsn); err != nil {
		return "", fmt.Errorf("SUAR_DATABASE_URL: %w", err)
	}
	return dsn, nil
}

// validateDatabaseURL ensures raw is a valid postgres:// or postgresql:// URL
// with a host and database name. It never includes raw (or its password) in
// returned errors.
func validateDatabaseURL(raw string) error {
	if raw == "" {
		return errors.New("must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid PostgreSQL URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "postgres" && scheme != "postgresql" {
		return fmt.Errorf("scheme must be postgres or postgresql, got %q", u.Scheme)
	}
	q := u.Query()
	if u.Host == "" && strings.TrimSpace(q.Get("host")) == "" {
		return errors.New("host is required")
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" && strings.TrimSpace(q.Get("dbname")) == "" {
		return errors.New("database name is required")
	}
	return nil
}

// RedactDatabaseURL returns a log-safe form of raw with any password (userinfo
// or password query parameter) replaced. Unparseable DSNs collapse to a fixed
// placeholder so malformed inputs never leak credentials.
func RedactDatabaseURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<redacted-invalid-dsn>"
	}
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for key := range q {
			if strings.EqualFold(key, "password") {
				q.Set(key, "xxxxx")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.Redacted()
}

// IsDevelopment reports whether the app runs in development mode.
func (c Config) IsDevelopment() bool { return c.Env == EnvDevelopment }

// String formats non-sensitive configuration fields with the database password
// redacted.
func (c Config) String() string {
	return fmt.Sprintf("Config{Env:%s HTTPAddr:%s DatabaseURL:%s MaxOpenConns:%d MaxIdleConns:%d WebDir:%s}",
		c.Env, c.HTTPAddr, RedactDatabaseURL(c.DatabaseURL), c.DatabaseMaxOpenConns, c.DatabaseMaxIdleConns, c.WebDir)
}

// LogValue implements slog.LogValuer with non-sensitive fields only.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env),
		slog.String("http_addr", c.HTTPAddr),
		slog.String("database_url", RedactDatabaseURL(c.DatabaseURL)),
		slog.Int("database_max_open_conns", c.DatabaseMaxOpenConns),
		slog.Int("database_max_idle_conns", c.DatabaseMaxIdleConns),
		slog.Duration("database_conn_max_lifetime", c.DatabaseConnMaxLifetime),
		slog.Duration("database_conn_max_idle_time", c.DatabaseConnMaxIdleTime),
		slog.String("web_dir", c.WebDir),
		slog.String("log_level", c.LogLevel.String()),
		slog.Duration("session_ttl", c.SessionTTL),
		slog.Duration("session_idle_timeout", c.SessionIdleTimeout),
		slog.Duration("ssh_connect_timeout", c.SSHConnectTimeout),
		slog.Duration("ssh_command_timeout", c.SSHCommandTimeout),
		slog.String("trusted_origin", c.TrustedOrigin),
		slog.Int("trusted_proxies_count", len(c.TrustedProxies)),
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
		slog.String("telegram_api_base_url", c.TelegramAPIBaseURL),
		slog.Bool("alert_allow_insecure_http", c.AlertAllowInsecureHTTP),
		slog.Duration("alert_http_timeout", c.AlertHTTPTimeout),
		slog.Duration("telemetry_retention", c.TelemetryRetention),
		slog.Duration("telemetry_prune_interval", c.TelemetryPruneInterval),
		slog.Duration("cert_check_interval", c.CertCheckInterval),
		slog.Bool("mcp_enabled", c.MCPEnabled),
		slog.Int("mcp_rate_limit_rpm", c.MCPRateLimitRPM),
		slog.String("mcp_disabled_tools", strings.Join(c.MCPDisabledTools, ",")),
		slog.Int("probe_retention_days", c.ProbeRetentionDays),
		slog.Int("probe_rollup_retention_days", c.ProbeRollupRetentionDays),
	)
}
