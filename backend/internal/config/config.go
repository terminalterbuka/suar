// Package config loads Suar runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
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

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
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
	)
}
