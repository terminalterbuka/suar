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

func TestSessionTTL(t *testing.T) {
	cfg, err := FromLookup(lookupFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionTTL != 24*time.Hour {
		t.Errorf("default SessionTTL = %v, want 24h", cfg.SessionTTL)
	}

	cfg, err = FromLookup(lookupFrom(map[string]string{"SUAR_SESSION_TTL": "2h"}))
	if err != nil || cfg.SessionTTL != 2*time.Hour {
		t.Fatalf("SessionTTL = %v, %v", cfg.SessionTTL, err)
	}

	for _, tc := range []struct{ name, value string }{
		{"negative", "-1h"}, {"zero", "0s"}, {"garbage", "soon"}, {"too long", "1000h"},
	} {
		if _, err := FromLookup(lookupFrom(map[string]string{"SUAR_SESSION_TTL": tc.value})); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestCookieSecure(t *testing.T) {
	cases := []struct {
		env   string
		value string
		want  bool
	}{
		{"production", "", true},   // auto: production assumes HTTPS
		{"development", "", false}, // auto: development is plain HTTP
		{"production", "false", false},
		{"development", "true", true},
		{"production", "bogus", true}, // parse error checked below
	}
	for _, tc := range cases {
		lookup := lookupFrom(map[string]string{
			"SUAR_ENV":           tc.env,
			"SUAR_COOKIE_SECURE": tc.value,
		})
		cfg, err := FromLookup(lookup)
		if tc.value == "bogus" {
			if err == nil || !strings.Contains(err.Error(), "SUAR_COOKIE_SECURE") {
				t.Errorf("bogus: err = %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s/%q: %v", tc.env, tc.value, err)
		}
		if cfg.CookieSecure != tc.want {
			t.Errorf("%s/%q: CookieSecure = %v, want %v", tc.env, tc.value, cfg.CookieSecure, tc.want)
		}
	}
}
