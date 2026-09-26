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

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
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
	)
}
