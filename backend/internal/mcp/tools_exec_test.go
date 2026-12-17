package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
)

type mcpSeedData struct {
	admin        auth.User
	restrictedOp auth.User
	viewer       auth.User
	srvProdID    int64
	srvOtherID   int64
	groupProdID  int64
	now          time.Time
}

func seedMCPWorld(t *testing.T, db *sql.DB) mcpSeedData {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	admin := seedTestUser(t, db, "mcp-admin", auth.RoleAdmin)
	restrictedOp := seedTestUser(t, db, "mcp-op", auth.RoleOperator)
	viewer := seedTestUser(t, db, "mcp-viewer", auth.RoleViewer)

	var groupProdID, groupOtherID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, description, created_at, updated_at) VALUES ('prod', 'prod', 'Production', $1, $1) RETURNING id`, now).Scan(&groupProdID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, description, created_at, updated_at) VALUES ('staging', 'staging', 'Staging', $1, $1) RETURNING id`, now).Scan(&groupOtherID); err != nil {
		t.Fatal(err)
	}
	var tagID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key, created_at) VALUES ('critical', 'critical', $1) RETURNING id`, now).Scan(&tagID); err != nil {
		t.Fatal(err)
	}

	if _, err := db.ExecContext(ctx, `UPDATE users SET access_scope = 'restricted' WHERE id = $1`, restrictedOp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_server_groups (user_id, group_id) VALUES ($1, $2)`, restrictedOp.ID, groupProdID); err != nil {
		t.Fatal(err)
	}

	var srvProdID, srvOtherID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, power_mode, idle_watts, max_watts, os, architecture, created_at, updated_at)
		VALUES ('prod-web-01', '10.0.1.10', 22, 'suar-mon', 'ssh_key', 'reachable', 'auto', 40, 120, 'Debian 12', 'x86_64', $1, $1)
		RETURNING id`, now).Scan(&srvProdID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, power_mode, idle_watts, max_watts, os, architecture, created_at, updated_at)
		VALUES ('stg-db-01', '10.0.2.20', 22, 'suar-mon', 'ssh_key', 'reachable', 'manual_estimate', 30, 100, 'Ubuntu 24.04', 'arm64', $1, $1)
		RETURNING id`, now).Scan(&srvOtherID); err != nil {
		t.Fatal(err)
	}

	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2), ($3, $4)`,
		srvProdID, groupProdID, srvOtherID, groupOtherID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1, $2)`, srvProdID, tagID); err != nil {
		t.Fatal(err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots
			(server_id, operational_status, checked_at, last_success_at, latency_ms, cpu_percent, memory_used_percent, load_1, uptime_seconds,
			 pending_updates, security_updates, reboot_required, package_manager, power_watts, power_source, updated_at)
		VALUES
			($1, 'online', $3, $3, 12, 25.5, 48.0, 0.42, 86400, 5, 2, TRUE, 'apt', 85.0, 'rapl', $3),
			($2, 'degraded', $3, $3, 45, 65.0, 72.0, 1.80, 43200, 0, 0, FALSE, 'apt', 62.5, 'estimated', $3)`,
		srvProdID, srvOtherID, now); err != nil {
		t.Fatal(err)
	}

	// Seed metric samples: 150 samples in last 24h for prod-web-01 (every 5 minutes = 12.5h)
	for i := 0; i < 150; i++ {
		ts := now.Add(-time.Duration(i*5) * time.Minute)
		if _, err := db.ExecContext(ctx, `
			INSERT INTO server_metric_samples (server_id, sampled_at, status, cpu_percent, memory_percent, disk_percent, load_1, latency_ms, power_watts, power_source)
			VALUES ($1, $2, 'online', 20.0, 45.0, 35.0, 0.4, 10.0, 80.0, 'rapl')`,
			srvProdID, ts); err != nil {
			t.Fatal(err)
		}
	}
	// Seed 4 samples for stg-db-01
	for i := 0; i < 4; i++ {
		ts := now.Add(-time.Duration(i*5) * time.Minute)
		if _, err := db.ExecContext(ctx, `
			INSERT INTO server_metric_samples (server_id, sampled_at, status, cpu_percent, memory_percent, disk_percent, load_1, latency_ms, power_watts, power_source)
			VALUES ($1, $2, 'degraded', 65.0, 72.0, 50.0, 1.8, 45.0, 62.5, 'estimated')`,
			srvOtherID, ts); err != nil {
			t.Fatal(err)
		}
	}

	// Seed SSL certificates: one linked to prod-web-01 (expiring in 10d), one linked to stg-db-01 (expiring in 5d), one unlinked (valid 90d).
	if _, err := db.ExecContext(ctx, `
		INSERT INTO ssl_certificates (name, host, port, server_id, enabled, status, days_remaining, not_after, chain_valid, last_checked_at, created_at, updated_at)
		VALUES
			('prod-tls', 'prod.example.com', 443, $1, TRUE, 'expiring', 10, $3, TRUE, $4, $4, $4),
			('stg-tls', 'stg.example.com', 443, $2, TRUE, 'expiring', 5, $3, TRUE, $4, $4, $4),
			('global-tls', 'global.example.com', 443, NULL, TRUE, 'valid', 90, $3, TRUE, $4, $4, $4)`,
		srvProdID, srvOtherID, now.Add(10*24*time.Hour), now); err != nil {
		t.Fatal(err)
	}

	return mcpSeedData{
		admin:        admin,
		restrictedOp: restrictedOp,
		viewer:       viewer,
		srvProdID:    srvProdID,
		srvOtherID:   srvOtherID,
		groupProdID:  groupProdID,
		now:          now,
	}
}

func TestRateLimiterWindowAndReset(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 10, 0, time.UTC)
	lim := NewLimiter(2, func() time.Time { return now })

	if ok, _ := lim.Allow(1); !ok {
		t.Fatal("1st call should pass")
	}
	if ok, _ := lim.Allow(1); !ok {
		t.Fatal("2nd call should pass")
	}
	if ok, retry := lim.Allow(1); ok || retry <= 0 {
		t.Fatalf("3rd call should be throttled, ok=%v retry=%d", ok, retry)
	}
	// Separate token ID has independent bucket.
	if ok, _ := lim.Allow(2); !ok {
		t.Fatal("token 2 should not be affected by token 1")
	}
	// Next minute resets bucket.
	now = now.Add(time.Minute)
	if ok, _ := lim.Allow(1); !ok {
		t.Fatal("token 1 should reset in new minute window")
	}
}

func TestAllSevenToolsScopedAndValidated(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	seed := seedMCPWorld(t, db)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Clock:        func() time.Time { return seed.now },
	})

	adminRes, err := svc.CreateToken(ctx, seed.admin.ToIdentity(), CreateTokenInput{Name: "admin-tok", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := svc.AuthenticateToken(ctx, adminRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	opRes, err := svc.CreateToken(ctx, seed.restrictedOp.ToIdentity(), CreateTokenInput{Name: "op-tok", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	opTok, err := svc.AuthenticateToken(ctx, opRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 1. list_servers (restricted operator sees only prod-web-01)
	res, err := svc.CallTool(ctx, opTok, "list_servers", json.RawMessage(`{"group":"prod"}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("list_servers: %v", err)
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), "prod-web-01") || strings.Contains(string(b), "stg-db-01") {
		t.Fatalf("unexpected list_servers scoped output: %s", string(b))
	}

	// 2. get_server_overview (allowed succeeds, cross-scope fails with ErrForbidden)
	ovArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvProdID})
	if _, err := svc.CallTool(ctx, opTok, "get_server_overview", ovArgs, "127.0.0.1"); err != nil {
		t.Fatalf("get_server_overview allowed: %v", err)
	}
	crossArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvOtherID})
	if _, err := svc.CallTool(ctx, opTok, "get_server_overview", crossArgs, "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("get_server_overview cross-scope err = %v, want ErrForbidden", err)
	}

	// 3. get_server_metrics_history (capped <= 120 points)
	histArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvProdID, "range": "24h"})
	histRes, err := svc.CallTool(ctx, opTok, "get_server_metrics_history", histArgs, "127.0.0.1")
	if err != nil {
		t.Fatalf("get_server_metrics_history: %v", err)
	}
	histMap := histRes.(map[string]any)
	pts := histMap["points"].([]metricsPointDTO)
	if len(pts) == 0 || len(pts) > 120 {
		t.Fatalf("metrics points = %d, want 1..120", len(pts))
	}

	// 4. get_power_telemetry (Watt & kWh ONLY, zero tariff/cost)
	pwrArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvOtherID, "range": "24h"})
	pwrRes, err := svc.CallTool(ctx, adminTok, "get_power_telemetry", pwrArgs, "127.0.0.1")
	if err != nil {
		t.Fatalf("get_power_telemetry: %v", err)
	}
	pwrJSONBytes, _ := json.Marshal(pwrRes)
	pwrJSON := strings.ToLower(string(pwrJSONBytes))
	if !strings.Contains(pwrJSON, `"is_estimated":true`) || !strings.Contains(pwrJSON, `"energy_kwh"`) || !strings.Contains(pwrJSON, `"unit_power":"watt"`) {
		t.Fatalf("unexpected power telemetry payload: %s", pwrJSON)
	}
	for _, forbiddenWord := range []string{"cost", "tariff", "price", "currency", "usd", "idr", "eur"} {
		if strings.Contains(pwrJSON, forbiddenWord) {
			t.Fatalf("power telemetry must not contain %q: %s", forbiddenWord, pwrJSON)
		}
	}

	// 5. get_os_updates (only_actionable filters out stg-db-01)
	updRes, err := svc.CallTool(ctx, adminTok, "get_os_updates", json.RawMessage(`{"only_actionable":true}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("get_os_updates: %v", err)
	}
	updJSON, _ := json.Marshal(updRes)
	if !strings.Contains(string(updJSON), "prod-web-01") || strings.Contains(string(updJSON), "stg-db-01") {
		t.Fatalf("unexpected get_os_updates actionable output: %s", string(updJSON))
	}

	// 6. list_tls_certificates (restricted operator sees prod-tls + global-tls, NOT stg-tls)
	certRes, err := svc.CallTool(ctx, opTok, "list_tls_certificates", json.RawMessage(`{"expiring_within_days":30}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("list_tls_certificates: %v", err)
	}
	certJSON, _ := json.Marshal(certRes)
	if !strings.Contains(string(certJSON), "prod-tls") || strings.Contains(string(certJSON), "stg-tls") {
		t.Fatalf("unexpected list_tls_certificates output: %s", string(certJSON))
	}

	// 7. list_audit_events (operator denied, admin succeeds with source=mcp)
	if _, err := svc.CallTool(ctx, opTok, "list_audit_events", json.RawMessage(`{"source":"mcp"}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator list_audit_events err = %v, want ErrForbidden", err)
	}
	auditRes, err := svc.CallTool(ctx, adminTok, "list_audit_events", json.RawMessage(`{"source":"mcp","limit":10}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("admin list_audit_events: %v", err)
	}
	auditJSON, _ := json.Marshal(auditRes)
	if !strings.Contains(string(auditJSON), `"source":"mcp"`) {
		t.Fatalf("expected source=mcp events: %s", string(auditJSON))
	}

	// Strict validation rejections: unknown fields & path-like server_id.
	for _, badArgs := range []string{
		`{"unknown_field":1}`,
		`{"server_id":"../1"}`,
		`{"server_id":"1/2"}`,
		`{"server_id":"1..2"}`,
		`{"server_id":0}`,
	} {
		if _, err := svc.CallTool(ctx, adminTok, "get_server_overview", json.RawMessage(badArgs), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad args %s: err = %v, want ErrInvalidInput", badArgs, err)
		}
	}
}

func TestMCPObservabilityFieldsAndLegacyNullCompat(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	seed := seedMCPWorld(t, db)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Clock:        func() time.Time { return seed.now },
	})
	adminRes, err := svc.CreateToken(ctx, seed.admin.ToIdentity(), CreateTokenInput{Name: "obs-admin", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := svc.AuthenticateToken(ctx, adminRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	// Legacy null row (srvProdID from seedMCPWorld) omits new observability keys cleanly.
	legacyOvRaw, err := svc.CallTool(ctx, adminTok, "get_server_overview", json.RawMessage(`{"server_id":`+jsonNum(seed.srvProdID)+`}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("legacy get_server_overview: %v", err)
	}
	legacyBytes, _ := json.Marshal(legacyOvRaw)
	var legacyMap map[string]any
	if err := json.Unmarshal(legacyBytes, &legacyMap); err != nil {
		t.Fatal(err)
	}
	for _, omitted := range []string{"cpu_breakdown", "network", "cpu_cores", "runq_size", "load_5", "temperature"} {
		if _, exists := legacyMap[omitted]; exists {
			t.Fatalf("legacy overview should omit null %q, got %s", omitted, string(legacyBytes))
		}
	}

	// Populate new observability columns on srvOtherID and verify both overview and metrics history.
	if _, err := db.ExecContext(ctx, `
		UPDATE server_monitoring_snapshots
		SET cpu_user_pct = 30.0, cpu_system_pct = 10.0, cpu_iowait_pct = 2.0, cpu_irq_pct = 1.0,
		    cpu_other_pct = 0.5, cpu_idle_pct = 56.5, load_5 = 1.5, load_15 = 1.2,
		    runq_size = 3, procs_total = 160, procs_blocked = 1, cpu_cores = 8,
		    net_interface = 'eth0', net_rx_bps = 2048.0, net_tx_bps = 1024.0,
		    net_rx_errors = 0, net_tx_errors = 2, net_sampled_at = $2,
		    temp_cpu_c = 59.5, temp_max_c = 66.0,
		    temp_sensors = '[{"id":"hwmon0:temp1","name":"coretemp","label":"Package id 0","source":"hwmon","tempC":59.5}]'::jsonb
		WHERE server_id = $1`, seed.srvOtherID, seed.now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_metric_samples (
			server_id, sampled_at, status, cpu_percent, memory_percent, disk_percent, load_1, latency_ms,
			cpu_user_pct, cpu_system_pct, cpu_iowait_pct, cpu_irq_pct, cpu_other_pct, cpu_idle_pct,
			load_5, load_15, runq_size, procs_total, procs_blocked, cpu_cores,
			net_interface, net_rx_bps, net_tx_bps, net_rx_errors, net_tx_errors,
			temp_cpu_c, temp_max_c
		) VALUES ($1, $2, 'online', 43.5, 60.0, 40.0, 1.4, 20.0, 30.0, 10.0, 2.0, 1.0, 0.5, 56.5, 1.5, 1.2, 3, 160, 1, 8, 'eth0', 2048.0, 1024.0, 0, 2, 59.5, 66.0)`,
		seed.srvOtherID, seed.now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}

	ovRes, err := svc.CallTool(ctx, adminTok, "get_server_overview", json.RawMessage(`{"server_id":`+jsonNum(seed.srvOtherID)+`}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("observability get_server_overview: %v", err)
	}
	ovBytes, _ := json.Marshal(ovRes)
	var ovMap map[string]any
	if err := json.Unmarshal(ovBytes, &ovMap); err != nil {
		t.Fatal(err)
	}
	if ovMap["cpu_cores"] != float64(8) || ovMap["runq_size"] != float64(3) || ovMap["load_5"] != float64(1.5) {
		t.Fatalf("overview missing new fields: %s", string(ovBytes))
	}
	bd, ok := ovMap["cpu_breakdown"].(map[string]any)
	if !ok || bd["user_pct"] != float64(30) || bd["idle_pct"] != float64(56.5) {
		t.Fatalf("overview cpu_breakdown = %#v", ovMap["cpu_breakdown"])
	}
	netMap, ok := ovMap["network"].(map[string]any)
	if !ok || netMap["interface"] != "eth0" || netMap["rx_bps"] != float64(2048) || netMap["tx_errors"] != float64(2) {
		t.Fatalf("overview network = %#v", ovMap["network"])
	}
	tempMap, ok := ovMap["temperature"].(map[string]any)
	if !ok || tempMap["cpu_c"] != float64(59.5) || tempMap["max_c"] != float64(66) {
		t.Fatalf("overview temperature = %#v", ovMap["temperature"])
	}

	histRes, err := svc.CallTool(ctx, adminTok, "get_server_metrics_history", json.RawMessage(`{"server_id":`+jsonNum(seed.srvOtherID)+`,"range":"1h"}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("observability get_server_metrics_history: %v", err)
	}
	histBytes, _ := json.Marshal(histRes)
	histStr := string(histBytes)
	for _, wantKey := range []string{`"cpu_cores":8`, `"net_interface":"eth0"`, `"cpu_user_pct_avg":30`, `"net_rx_bps_avg":2048`, `"net_tx_errors_sum":2`, `"temp_cpu_c_avg":59.5`, `"temp_max_c_max":66`} {
		if !strings.Contains(histStr, wantKey) {
			t.Fatalf("metrics history missing %s: %s", wantKey, histStr)
		}
	}
}

func jsonNum(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
