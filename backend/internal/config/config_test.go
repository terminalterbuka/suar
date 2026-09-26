package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func lookupFrom(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestDefaults(t *testing.T) {
	cfg, err := FromLookup(lookupFrom(nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Env != EnvProduction {
		t.Errorf("Env = %q, want %q", cfg.Env, EnvProduction)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q", cfg.HTTPAddr)
	}
	if cfg.DatabasePath == "" {
		t.Error("DatabasePath must have a default")
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 15*time.Second {
		t.Errorf("ShutdownTimeout = %v", cfg.ShutdownTimeout)
	}
}

func TestOverrides(t *testing.T) {
	cfg, err := FromLookup(lookupFrom(map[string]string{
		"SUAR_ENV":              "Development",
		"SUAR_HTTP_ADDR":        "127.0.0.1:9000",
		"SUAR_DATABASE_PATH":    "/data/x.db",
		"SUAR_WEB_DIR":          "/app/web",
		"SUAR_LOG_LEVEL":        "debug",
		"SUAR_SHUTDOWN_TIMEOUT": "3s",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsDevelopment() {
		t.Error("expected development env")
	}
	if cfg.HTTPAddr != "127.0.0.1:9000" || cfg.DatabasePath != "/data/x.db" || cfg.WebDir != "/app/web" {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 3*time.Second {
		t.Errorf("ShutdownTimeout = %v", cfg.ShutdownTimeout)
	}
}

func TestInvalidValuesAreReportedTogether(t *testing.T) {
	_, err := FromLookup(lookupFrom(map[string]string{
		"SUAR_ENV":              "staging",
		"SUAR_HTTP_ADDR":        "nope",
		"SUAR_LOG_LEVEL":        "loud",
		"SUAR_SHUTDOWN_TIMEOUT": "-1s",
	}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, key := range []string{"SUAR_ENV", "SUAR_HTTP_ADDR", "SUAR_LOG_LEVEL", "SUAR_SHUTDOWN_TIMEOUT"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error %q does not mention %s", err, key)
		}
	}
}
