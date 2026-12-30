package config

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validTestDSN = "postgres://suar:secret-pass@127.0.0.1:5432/suar?sslmode=disable"

func lookupFrom(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if m != nil {
			v, ok := m[k]
			return v, ok
		}
		if k == "SUAR_DATABASE_URL" {
			return validTestDSN, true
		}
		return "", false
	}
}

func withValidDSN(m map[string]string) func(string) (string, bool) {
	merged := map[string]string{"SUAR_DATABASE_URL": validTestDSN}
	for k, v := range m {
		merged[k] = v
	}
	return lookupFrom(merged)
}

func TestDefaults(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Env != EnvProduction {
		t.Errorf("Env = %q, want %q", cfg.Env, EnvProduction)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q", cfg.HTTPAddr)
	}
	if cfg.DatabaseURL != validTestDSN {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, validTestDSN)
	}
	if cfg.DatabaseMaxOpenConns != 25 || cfg.DatabaseMaxIdleConns != 5 ||
		cfg.DatabaseConnMaxLifetime != 30*time.Minute || cfg.DatabaseConnMaxIdleTime != 5*time.Minute {
		t.Errorf("unexpected pool defaults: %+v", cfg)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 15*time.Second {
		t.Errorf("ShutdownTimeout = %v", cfg.ShutdownTimeout)
	}
}

func TestOverrides(t *testing.T) {
	customDSN := "postgresql://app:pw@db.internal:5433/suar_prod?sslmode=require"
	cfg, err := FromLookup(lookupFrom(map[string]string{
		"SUAR_ENV":                         "Development",
		"SUAR_HTTP_ADDR":                   "127.0.0.1:9000",
		"SUAR_DATABASE_URL":                customDSN,
		"SUAR_DATABASE_MAX_OPEN_CONNS":     "50",
		"SUAR_DATABASE_MAX_IDLE_CONNS":     "10",
		"SUAR_DATABASE_CONN_MAX_LIFETIME":  "1h",
		"SUAR_DATABASE_CONN_MAX_IDLE_TIME": "10m",
		"SUAR_WEB_DIR":                     "/app/web",
		"SUAR_LOG_LEVEL":                   "debug",
		"SUAR_SHUTDOWN_TIMEOUT":            "3s",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsDevelopment() {
		t.Error("expected development env")
	}
	if cfg.HTTPAddr != "127.0.0.1:9000" || cfg.DatabaseURL != customDSN || cfg.WebDir != "/app/web" {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.DatabaseMaxOpenConns != 50 || cfg.DatabaseMaxIdleConns != 10 ||
		cfg.DatabaseConnMaxLifetime != time.Hour || cfg.DatabaseConnMaxIdleTime != 10*time.Minute {
		t.Errorf("unexpected pool overrides: %+v", cfg)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 3*time.Second {
		t.Errorf("ShutdownTimeout = %v", cfg.ShutdownTimeout)
	}
}

func TestDatabaseURLValidationAndFileSecret(t *testing.T) {
	t.Run("missing dsn fails fast", func(t *testing.T) {
		_, err := FromLookup(lookupFrom(map[string]string{}))
		if err == nil || !strings.Contains(err.Error(), "SUAR_DATABASE_URL") {
			t.Fatalf("err = %v, want SUAR_DATABASE_URL error", err)
		}
	})

	t.Run("both env and file fails fast", func(t *testing.T) {
		_, err := FromLookup(lookupFrom(map[string]string{
			"SUAR_DATABASE_URL":      validTestDSN,
			"SUAR_DATABASE_URL_FILE": "/run/secrets/db",
		}))
		if err == nil || !strings.Contains(err.Error(), "not both") {
			t.Fatalf("err = %v, want mutual exclusion error", err)
		}
	})

	t.Run("valid secret file", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "db_url")
		if err := os.WriteFile(p, []byte("  "+validTestDSN+"\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		cfg, err := FromLookup(lookupFrom(map[string]string{"SUAR_DATABASE_URL_FILE": p}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.DatabaseURL != validTestDSN {
			t.Fatalf("DatabaseURL = %q, want %q", cfg.DatabaseURL, validTestDSN)
		}
	})

	t.Run("rejects symlink secret file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real")
		link := filepath.Join(dir, "link")
		if err := os.WriteFile(target, []byte(validTestDSN), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := FromLookup(lookupFrom(map[string]string{"SUAR_DATABASE_URL_FILE": link}))
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v, want symlink rejection", err)
		}
	})

	t.Run("rejects directory secret file", func(t *testing.T) {
		dir := t.TempDir()
		_, err := FromLookup(lookupFrom(map[string]string{"SUAR_DATABASE_URL_FILE": dir}))
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v, want directory rejection", err)
		}
	})

	t.Run("rejects sqlite or invalid schemes without leaking password", func(t *testing.T) {
		badDSNs := []string{
			"",
			"sqlite:///data/suar.db",
			"mysql://user:supersecret@db:3306/suar",
			"postgres://:supersecret@/suar",
			"postgres://user:supersecret@db:5432/",
			"://user:supersecret@bad",
		}
		for _, bad := range badDSNs {
			_, err := FromLookup(lookupFrom(map[string]string{"SUAR_DATABASE_URL": bad}))
			if err == nil {
				t.Fatalf("bad DSN %q accepted", bad)
			}
			if strings.Contains(err.Error(), "supersecret") {
				t.Fatalf("error leaked password for %q: %v", bad, err)
			}
		}
	})

	t.Run("pool bounds and cross validation", func(t *testing.T) {
		_, err := FromLookup(withValidDSN(map[string]string{
			"SUAR_DATABASE_MAX_OPEN_CONNS": "5",
			"SUAR_DATABASE_MAX_IDLE_CONNS": "10",
		}))
		if err == nil || !strings.Contains(err.Error(), "SUAR_DATABASE_MAX_IDLE_CONNS") {
			t.Fatalf("err = %v, want idle > open error", err)
		}
	})
}

func TestDatabaseURLRedaction(t *testing.T) {
	secret := "S3cr3t!Passw0rd"
	dsn := "postgres://suar:" + secret + "@db.internal:5432/suar?sslmode=require&password=" + secret
	cfg, err := FromLookup(lookupFrom(map[string]string{"SUAR_DATABASE_URL": dsn}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if s := cfg.String(); strings.Contains(s, secret) {
		t.Fatalf("Config.String leaked password: %s", s)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("boot", "config", cfg)
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("LogValue leaked password: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "db.internal:5432/suar") {
		t.Fatalf("LogValue omitted redacted host/db: %s", buf.String())
	}
	if got := RedactDatabaseURL("://bad:secret@host"); got != "<redacted-invalid-dsn>" {
		t.Fatalf("invalid dsn redaction = %q", got)
	}
}

func TestInvalidValuesAreReportedTogether(t *testing.T) {
	_, err := FromLookup(withValidDSN(map[string]string{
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
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionTTL != 24*time.Hour {
		t.Errorf("default SessionTTL = %v, want 24h", cfg.SessionTTL)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{"SUAR_SESSION_TTL": "2h"}))
	if err != nil || cfg.SessionTTL != 2*time.Hour {
		t.Fatalf("SessionTTL = %v, %v", cfg.SessionTTL, err)
	}

	for _, tc := range []struct{ name, value string }{
		{"negative", "-1h"}, {"zero", "0s"}, {"garbage", "soon"}, {"too long", "1000h"},
	} {
		if _, err := FromLookup(withValidDSN(map[string]string{"SUAR_SESSION_TTL": tc.value})); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestSessionIdleTimeout(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionIdleTimeout != 60*time.Minute {
		t.Errorf("default SessionIdleTimeout = %v, want 60m", cfg.SessionIdleTimeout)
	}

	// Zero disables idle expiration.
	for _, zeroVal := range []string{"0", "0s"} {
		cfg, err = FromLookup(withValidDSN(map[string]string{"SUAR_SESSION_IDLE_TIMEOUT": zeroVal}))
		if err != nil || cfg.SessionIdleTimeout != 0 {
			t.Fatalf("SessionIdleTimeout(%q) = %v, %v", zeroVal, cfg.SessionIdleTimeout, err)
		}
	}

	// Custom valid timeout.
	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_SESSION_TTL":          "24h",
		"SUAR_SESSION_IDLE_TIMEOUT": "15m",
	}))
	if err != nil || cfg.SessionIdleTimeout != 15*time.Minute {
		t.Fatalf("SessionIdleTimeout = %v, %v", cfg.SessionIdleTimeout, err)
	}

	// Short SUAR_SESSION_TTL clamps default idle timeout automatically.
	cfg, err = FromLookup(withValidDSN(map[string]string{"SUAR_SESSION_TTL": "30m"}))
	if err != nil || cfg.SessionIdleTimeout != 30*time.Minute {
		t.Fatalf("clamped default SessionIdleTimeout = %v, %v", cfg.SessionIdleTimeout, err)
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"negative", map[string]string{"SUAR_SESSION_IDLE_TIMEOUT": "-5m"}},
		{"below minimum", map[string]string{"SUAR_SESSION_IDLE_TIMEOUT": "4m"}},
		{"garbage", map[string]string{"SUAR_SESSION_IDLE_TIMEOUT": "soon"}},
		{"exceeds session ttl", map[string]string{"SUAR_SESSION_TTL": "1h", "SUAR_SESSION_IDLE_TIMEOUT": "2h"}},
	} {
		if _, err := FromLookup(withValidDSN(tc.env)); err == nil {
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
		lookup := withValidDSN(map[string]string{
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

func TestAlertingConfigDefaultsAndOverrides(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if cfg.TelegramAPIBaseURL != "https://api.telegram.org" {
		t.Errorf("TelegramAPIBaseURL = %q, want https://api.telegram.org", cfg.TelegramAPIBaseURL)
	}
	if cfg.AlertAllowInsecureHTTP {
		t.Error("AlertAllowInsecureHTTP default = true, want false")
	}
	if cfg.AlertHTTPTimeout != 10*time.Second {
		t.Errorf("AlertHTTPTimeout = %v, want 10s", cfg.AlertHTTPTimeout)
	}

	if _, err := FromLookup(withValidDSN(map[string]string{
		"SUAR_TELEGRAM_API_BASE_URL": "http://127.0.0.1:9999",
	})); err == nil || !strings.Contains(err.Error(), "SUAR_TELEGRAM_API_BASE_URL") {
		t.Fatalf("expected https enforcement error, got %v", err)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_ALERT_ALLOW_INSECURE_HTTP": "true",
		"SUAR_TELEGRAM_API_BASE_URL":     "http://127.0.0.1:9999/",
		"SUAR_ALERT_HTTP_TIMEOUT":        "5s",
	}))
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if !cfg.AlertAllowInsecureHTTP || cfg.TelegramAPIBaseURL != "http://127.0.0.1:9999" || cfg.AlertHTTPTimeout != 5*time.Second {
		t.Errorf("unexpected alert config overrides: %+v", cfg)
	}

	if _, err := FromLookup(withValidDSN(map[string]string{
		"SUAR_ALERT_HTTP_TIMEOUT": "500ms",
	})); err == nil || !strings.Contains(err.Error(), "SUAR_ALERT_HTTP_TIMEOUT") {
		t.Fatalf("expected min timeout error, got %v", err)
	}
}

func TestTelemetryRetentionConfig(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if cfg.TelemetryRetention != 720*time.Hour {
		t.Errorf("TelemetryRetention = %v, want 720h", cfg.TelemetryRetention)
	}
	if cfg.TelemetryPruneInterval != time.Hour {
		t.Errorf("TelemetryPruneInterval = %v, want 1h", cfg.TelemetryPruneInterval)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_TELEMETRY_RETENTION":      "168h",
		"SUAR_TELEMETRY_PRUNE_INTERVAL": "15m",
	}))
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if cfg.TelemetryRetention != 168*time.Hour || cfg.TelemetryPruneInterval != 15*time.Minute {
		t.Errorf("unexpected telemetry config overrides: %+v", cfg)
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"SUAR_TELEMETRY_RETENTION", "30m"},
		{"SUAR_TELEMETRY_RETENTION", "9000h"},
		{"SUAR_TELEMETRY_PRUNE_INTERVAL", "30s"},
		{"SUAR_TELEMETRY_PRUNE_INTERVAL", "48h"},
	} {
		if _, err := FromLookup(withValidDSN(map[string]string{tc.key: tc.val})); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s=%q expected validation error, got %v", tc.key, tc.val, err)
		}
	}
}

func TestMCPConfigDefaultsClampAndOverrides(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if cfg.MCPEnabled {
		t.Error("MCPEnabled default = true, want false")
	}
	if cfg.MCPRateLimitRPM != 60 {
		t.Errorf("MCPRateLimitRPM default = %d, want 60", cfg.MCPRateLimitRPM)
	}
	if len(cfg.MCPDisabledTools) != 0 {
		t.Errorf("MCPDisabledTools default = %v, want empty", cfg.MCPDisabledTools)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_MCP_ENABLED":        "true",
		"SUAR_MCP_RATE_LIMIT_RPM": "0",
		"SUAR_MCP_DISABLED_TOOLS": " list_audit_events, , GET_OS_UPDATES , list_audit_events ",
	}))
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if !cfg.MCPEnabled || cfg.MCPRateLimitRPM != 1 {
		t.Errorf("unexpected clamped/override values: enabled=%v rpm=%d", cfg.MCPEnabled, cfg.MCPRateLimitRPM)
	}
	if len(cfg.MCPDisabledTools) != 2 || cfg.MCPDisabledTools[0] != "list_audit_events" || cfg.MCPDisabledTools[1] != "get_os_updates" {
		t.Errorf("MCPDisabledTools = %v, want [list_audit_events get_os_updates]", cfg.MCPDisabledTools)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_MCP_RATE_LIMIT_RPM": "999",
	}))
	if err != nil {
		t.Fatalf("unexpected high clamp error: %v", err)
	}
	if cfg.MCPRateLimitRPM != 600 {
		t.Errorf("MCPRateLimitRPM = %d, want 600", cfg.MCPRateLimitRPM)
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"SUAR_MCP_ENABLED", "maybe"},
		{"SUAR_MCP_RATE_LIMIT_RPM", "abc"},
	} {
		if _, err := FromLookup(withValidDSN(map[string]string{tc.key: tc.val})); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s=%q expected validation error, got %v", tc.key, tc.val, err)
		}
	}
}

func TestProbeConfigDefaultsOverridesAndValidation(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if len(cfg.ProbeAllowedCIDRs) != 0 {
		t.Errorf("ProbeAllowedCIDRs default = %v, want empty", cfg.ProbeAllowedCIDRs)
	}
	if cfg.ProbeConcurrency != 8 {
		t.Errorf("ProbeConcurrency default = %d, want 8", cfg.ProbeConcurrency)
	}
	if cfg.ProbeRetentionDays != 30 {
		t.Errorf("ProbeRetentionDays default = %d, want 30", cfg.ProbeRetentionDays)
	}
	if cfg.ProbeRollupRetentionDays != 90 {
		t.Errorf("ProbeRollupRetentionDays default = %d, want 90", cfg.ProbeRollupRetentionDays)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_PROBE_ALLOWED_CIDRS":         " 10.20.0.0/16 , 100.64.0.0/10 , fd00::/8 , ",
		"SUAR_PROBE_CONCURRENCY":           "16",
		"SUAR_PROBE_RETENTION_DAYS":        "90",
		"SUAR_PROBE_ROLLUP_RETENTION_DAYS": "180",
	}))
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if len(cfg.ProbeAllowedCIDRs) != 3 || cfg.ProbeAllowedCIDRs[0] != "10.20.0.0/16" || cfg.ProbeAllowedCIDRs[1] != "100.64.0.0/10" || cfg.ProbeAllowedCIDRs[2] != "fd00::/8" {
		t.Errorf("unexpected ProbeAllowedCIDRs: %v", cfg.ProbeAllowedCIDRs)
	}
	if cfg.ProbeConcurrency != 16 || cfg.ProbeRetentionDays != 90 || cfg.ProbeRollupRetentionDays != 180 {
		t.Errorf("unexpected probe numeric overrides: conc=%d ret=%d rollupRet=%d", cfg.ProbeConcurrency, cfg.ProbeRetentionDays, cfg.ProbeRollupRetentionDays)
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"SUAR_PROBE_ALLOWED_CIDRS", "not-a-cidr"},
		{"SUAR_PROBE_ALLOWED_CIDRS", "10.0.0.1"},
		{"SUAR_PROBE_CONCURRENCY", "0"},
		{"SUAR_PROBE_CONCURRENCY", "65"},
		{"SUAR_PROBE_RETENTION_DAYS", "0"},
		{"SUAR_PROBE_RETENTION_DAYS", "366"},
		{"SUAR_PROBE_ROLLUP_RETENTION_DAYS", "29"},
		{"SUAR_PROBE_ROLLUP_RETENTION_DAYS", "3651"},
		{"SUAR_PROBE_ROLLUP_RETENTION_DAYS", "abc"},
	} {
		if _, err := FromLookup(withValidDSN(map[string]string{tc.key: tc.val})); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s=%q expected validation error, got %v", tc.key, tc.val, err)
		}
	}
}

func TestStorageHealthConfig(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if cfg.StoragePollInterval != 30*time.Minute {
		t.Errorf("StoragePollInterval default = %v, want 30m", cfg.StoragePollInterval)
	}
	if cfg.StorageConcurrency != 4 {
		t.Errorf("StorageConcurrency default = %d, want 4", cfg.StorageConcurrency)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_STORAGE_POLL_INTERVAL": "15m",
		"SUAR_STORAGE_CONCURRENCY":   "8",
	}))
	if err != nil {
		t.Fatalf("unexpected override error: %v", err)
	}
	if cfg.StoragePollInterval != 15*time.Minute || cfg.StorageConcurrency != 8 {
		t.Errorf("unexpected storage overrides: interval=%v conc=%d", cfg.StoragePollInterval, cfg.StorageConcurrency)
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"SUAR_STORAGE_POLL_INTERVAL", "4m"},
		{"SUAR_STORAGE_POLL_INTERVAL", "25h"},
		{"SUAR_STORAGE_POLL_INTERVAL", "not-a-duration"},
		{"SUAR_STORAGE_CONCURRENCY", "0"},
		{"SUAR_STORAGE_CONCURRENCY", "33"},
	} {
		if _, err := FromLookup(withValidDSN(map[string]string{tc.key: tc.val})); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s=%q expected validation error, got %v", tc.key, tc.val, err)
		}
	}
}

func TestNetworkConfigDefaultsOverridesAndValidation(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if cfg.NetworkPollInterval != 15*time.Minute {
		t.Errorf("NetworkPollInterval default = %v, want 15m", cfg.NetworkPollInterval)
	}
	if cfg.NetworkConcurrency != 4 {
		t.Errorf("NetworkConcurrency default = %d, want 4", cfg.NetworkConcurrency)
	}

	for _, tc := range []struct {
		interval string
		conc     string
		wantInt  time.Duration
		wantConc int
	}{
		{"5m", "1", 5 * time.Minute, 1},
		{"24h", "32", 24 * time.Hour, 32},
	} {
		cfg, err = FromLookup(withValidDSN(map[string]string{
			"SUAR_NETWORK_POLL_INTERVAL": tc.interval,
			"SUAR_NETWORK_CONCURRENCY":   tc.conc,
		}))
		if err != nil {
			t.Fatalf("unexpected boundary override error (%s, %s): %v", tc.interval, tc.conc, err)
		}
		if cfg.NetworkPollInterval != tc.wantInt || cfg.NetworkConcurrency != tc.wantConc {
			t.Errorf("unexpected network overrides: interval=%v conc=%d", cfg.NetworkPollInterval, cfg.NetworkConcurrency)
		}
	}

	for _, tc := range []struct {
		key string
		val string
	}{
		{"SUAR_NETWORK_POLL_INTERVAL", "4m"},
		{"SUAR_NETWORK_POLL_INTERVAL", "25h"},
		{"SUAR_NETWORK_POLL_INTERVAL", "not-a-duration"},
		{"SUAR_NETWORK_CONCURRENCY", "0"},
		{"SUAR_NETWORK_CONCURRENCY", "33"},
	} {
		if _, err := FromLookup(withValidDSN(map[string]string{tc.key: tc.val})); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s=%q expected validation error, got %v", tc.key, tc.val, err)
		}
	}
}

func TestUpdateCheckConfig(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("unexpected defaults error: %v", err)
	}
	if !cfg.UpdateCheck {
		t.Fatal("UpdateCheck default = false, want true")
	}

	for _, raw := range []string{"false", "FALSE", "0", "no", "off"} {
		cfg, err := FromLookup(withValidDSN(map[string]string{"SUAR_UPDATE_CHECK": raw}))
		if err != nil {
			t.Fatalf("SUAR_UPDATE_CHECK=%q unexpected error: %v", raw, err)
		}
		if cfg.UpdateCheck {
			t.Fatalf("SUAR_UPDATE_CHECK=%q got true, want false", raw)
		}
	}

	for _, raw := range []string{"true", "1", "yes", "on"} {
		cfg, err := FromLookup(withValidDSN(map[string]string{"SUAR_UPDATE_CHECK": raw}))
		if err != nil {
			t.Fatalf("SUAR_UPDATE_CHECK=%q unexpected error: %v", raw, err)
		}
		if !cfg.UpdateCheck {
			t.Fatalf("SUAR_UPDATE_CHECK=%q got false, want true", raw)
		}
	}

	if _, err := FromLookup(withValidDSN(map[string]string{"SUAR_UPDATE_CHECK": "maybe"})); err == nil || !strings.Contains(err.Error(), "SUAR_UPDATE_CHECK") {
		t.Fatalf("expected SUAR_UPDATE_CHECK validation error, got %v", err)
	}
}

func TestTrustedProxiesConfig(t *testing.T) {
	cfg, err := FromLookup(withValidDSN(nil))
	if err != nil {
		t.Fatalf("defaults error: %v", err)
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Fatalf("default TrustedProxies = %v, want empty", cfg.TrustedProxies)
	}

	cfg, err = FromLookup(withValidDSN(map[string]string{
		"SUAR_TRUSTED_PROXIES": "127.0.0.1, 10.0.0.0/8, ::1, 2001:db8::/32, 127.0.0.1",
	}))
	if err != nil {
		t.Fatalf("valid TrustedProxies error: %v", err)
	}
	if len(cfg.TrustedProxies) != 4 {
		t.Fatalf("deduped TrustedProxies len = %d (%v), want 4", len(cfg.TrustedProxies), cfg.TrustedProxies)
	}
	want := []string{"127.0.0.1/32", "10.0.0.0/8", "::1/128", "2001:db8::/32"}
	for i, w := range want {
		if got := cfg.TrustedProxies[i].String(); got != w {
			t.Fatalf("TrustedProxies[%d] = %q, want %q", i, got, w)
		}
	}

	for _, bad := range []string{"not-an-ip", "10.0.0.1/99", "proxy.internal"} {
		if _, err := FromLookup(withValidDSN(map[string]string{"SUAR_TRUSTED_PROXIES": bad})); err == nil || !strings.Contains(err.Error(), "SUAR_TRUSTED_PROXIES") {
			t.Fatalf("SUAR_TRUSTED_PROXIES=%q expected validation error, got %v", bad, err)
		}
	}
}
