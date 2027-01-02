package database

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func TestOpenRejectsInvalidDSNWithoutLeakingPassword(t *testing.T) {
	secret := "TopSecretDBPass123!"
	cases := []string{
		"",
		"sqlite:///tmp/suar.db",
		"postgres://user:" + secret + "@127.0.0.1:1/unreachable?sslmode=disable&connect_timeout=1",
	}
	for _, dsn := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := Open(ctx, dsn)
		cancel()
		if err == nil {
			t.Fatalf("Open(%q) succeeded, want error", RedactDSN(dsn))
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Open error leaked password: %v", err)
		}
	}
}

func TestOpenSetsPoolAndEnforcesForeignKeys(t *testing.T) {
	db := OpenTestDB(t)
	if _, err := db.Exec(`INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, NOW(), NOW())`,
		"missing-user-tok", 999999); err == nil {
		t.Fatal("expected foreign key violation on sessions.user_id")
	}
}

func TestBuiltinMigrationsApplyAndAreIdempotent(t *testing.T) {
	ctx := context.Background()
	db := OpenBareTestDB(t)

	applied, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 46 || applied[0] != 1 || applied[45] != 46 {
		t.Fatalf("applied = %v, want [1..46]", applied)
	}

	// Verify 0046 performance indexes exist and the 3 redundant indexes were dropped.
	var perfIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN (
			'idx_alert_deliveries_server_id',
			'idx_alert_deliveries_rule_id',
			'idx_alert_deliveries_channel_id',
			'idx_alert_deliveries_rule_server_created',
			'idx_alert_states_server_id',
			'idx_runbook_run_targets_server_id',
			'idx_runbook_runs_status_started',
			'idx_alert_events_fired_id',
			'idx_alert_events_rule_id',
			'idx_approval_requests_created_id',
			'idx_approval_requests_mcp_token_id',
			'idx_in_app_notifications_rule_id',
			'idx_auth_challenges_user_id',
			'idx_audit_events_created_id'
		  )`).Scan(&perfIdxCount); err != nil || perfIdxCount != 14 {
		t.Fatalf("0046 performance index count = %d, err = %v, want 14", perfIdxCount, err)
	}
	var redundantIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN (
			'capabilities_server_id',
			'idx_server_network_baselines_server_id',
			'sessions_user_id'
		  )`).Scan(&redundantIdxCount); err != nil || redundantIdxCount != 0 {
		t.Fatalf("0046 redundant index count = %d, err = %v, want 0", redundantIdxCount, err)
	}

	var roleIdx int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'users'
		  AND indexname = 'users_role_active'`).Scan(&roleIdx); err != nil || roleIdx != 1 {
		t.Fatalf("users_role_active index count = %d, err = %v, want 1", roleIdx, err)
	}
	var lifecycleCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'users'
		  AND column_name IN ('disabled_at', 'last_login_at', 'updated_at')`).Scan(&lifecycleCols); err != nil || lifecycleCols != 3 {
		t.Fatalf("users lifecycle columns = %d, err = %v, want 3", lifecycleCols, err)
	}

	if _, err := db.Exec(`INSERT INTO app_settings (key, value, updated_at) VALUES ('k', 'v', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("baseline table missing: %v", err)
	}

	again, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("second run applied %v, want none", again)
	}

	// Verify JSONB + GIN + source indexes exist on audit_events.
	var idxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'audit_events'
		  AND indexname IN (
			'audit_events_correlation',
			'audit_events_user_action',
			'audit_events_created_at_desc',
			'audit_events_action_created_at_desc',
			'audit_events_user_created_at_desc',
			'audit_events_metadata_gin',
			'audit_events_source_created_at_desc'
		  )`).Scan(&idxCount); err != nil || idxCount != 7 {
		t.Fatalf("audit_events index count = %d, err = %v, want 7", idxCount, err)
	}

	// Verify mcp_tokens table, indexes, and audit_events.source column exist.
	var mcpTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'mcp_tokens'`).Scan(&mcpTableCount); err != nil || mcpTableCount != 1 {
		t.Fatalf("mcp_tokens table count = %d, err = %v, want 1", mcpTableCount, err)
	}
	var mcpIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'mcp_tokens'
		  AND indexname IN ('mcp_tokens_user_id', 'mcp_tokens_active_hash')`).Scan(&mcpIdxCount); err != nil || mcpIdxCount != 2 {
		t.Fatalf("mcp_tokens index count = %d, err = %v, want 2", mcpIdxCount, err)
	}
	var auditSourceCol int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'audit_events'
		  AND column_name = 'source'`).Scan(&auditSourceCol); err != nil || auditSourceCol != 1 {
		t.Fatalf("audit_events.source column count = %d, err = %v, want 1", auditSourceCol, err)
	}

	// Verify alerting tables and indexes exist.
	var alertTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('alert_channels', 'alert_rules', 'alert_rule_channels', 'alert_states', 'alert_deliveries')`).Scan(&alertTableCount); err != nil || alertTableCount != 5 {
		t.Fatalf("alerting table count = %d, err = %v, want 5", alertTableCount, err)
	}
	var alertIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN ('alert_rule_channels_channel_id', 'alert_states_firing', 'alert_deliveries_created_at_desc', 'alert_deliveries_status_created_at')`).Scan(&alertIdxCount); err != nil || alertIdxCount != 4 {
		t.Fatalf("alerting index count = %d, err = %v, want 4", alertIdxCount, err)
	}

	// Verify telemetry samples table and indexes exist.
	var telemetryTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'server_metric_samples'`).Scan(&telemetryTableCount); err != nil || telemetryTableCount != 1 {
		t.Fatalf("telemetry table count = %d, err = %v, want 1", telemetryTableCount, err)
	}
	var telemetryIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'server_metric_samples'
		  AND indexname IN ('server_metric_samples_server_sampled_at', 'server_metric_samples_sampled_at')`).Scan(&telemetryIdxCount); err != nil || telemetryIdxCount != 2 {
		t.Fatalf("telemetry index count = %d, err = %v, want 2", telemetryIdxCount, err)
	}

	// Verify runbooks tables and indexes exist.
	var runbookTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('runbooks', 'runbook_runs', 'runbook_run_targets')`).Scan(&runbookTableCount); err != nil || runbookTableCount != 3 {
		t.Fatalf("runbook table count = %d, err = %v, want 3", runbookTableCount, err)
	}
	var runbookIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN ('runbook_runs_started_at_desc', 'runbook_runs_runbook_id_started_at', 'runbook_run_targets_run_id_id')`).Scan(&runbookIdxCount); err != nil || runbookIdxCount != 3 {
		t.Fatalf("runbook index count = %d, err = %v, want 3", runbookIdxCount, err)
	}

	// Verify 2FA TOTP tables and indexes exist.
	var twofaTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('user_totp', 'user_recovery_codes', 'auth_challenges')`).Scan(&twofaTableCount); err != nil || twofaTableCount != 3 {
		t.Fatalf("2FA table count = %d, err = %v, want 3", twofaTableCount, err)
	}
	var twofaIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN ('user_recovery_codes_user_unused', 'auth_challenges_expires_at')`).Scan(&twofaIdxCount); err != nil || twofaIdxCount != 2 {
		t.Fatalf("2FA index count = %d, err = %v, want 2", twofaIdxCount, err)
	}

	// Verify ssh_keys table, index, and servers.ssh_key_id column exist.
	var sshKeyTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'ssh_keys'`).Scan(&sshKeyTableCount); err != nil || sshKeyTableCount != 1 {
		t.Fatalf("ssh_keys table count = %d, err = %v, want 1", sshKeyTableCount, err)
	}
	var sshKeyIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN ('ssh_keys_name_lower', 'servers_ssh_key_id')`).Scan(&sshKeyIdxCount); err != nil || sshKeyIdxCount != 2 {
		t.Fatalf("ssh_keys index count = %d, err = %v, want 2", sshKeyIdxCount, err)
	}

	// Verify scoped RBAC column, tables, and indexes exist.
	var scopeColCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'users'
		  AND column_name = 'access_scope'`).Scan(&scopeColCount); err != nil || scopeColCount != 1 {
		t.Fatalf("users.access_scope column count = %d, err = %v, want 1", scopeColCount, err)
	}
	var scopeTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('user_server_groups', 'user_server_tags')`).Scan(&scopeTableCount); err != nil || scopeTableCount != 2 {
		t.Fatalf("scoped RBAC table count = %d, err = %v, want 2", scopeTableCount, err)
	}
	var scopeIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN ('user_server_groups_group_id', 'user_server_tags_tag_id')`).Scan(&scopeIdxCount); err != nil || scopeIdxCount != 2 {
		t.Fatalf("scoped RBAC index count = %d, err = %v, want 2", scopeIdxCount, err)
	}

	// Verify ssl_certificates table and indexes exist.
	var certTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'ssl_certificates'`).Scan(&certTableCount); err != nil || certTableCount != 1 {
		t.Fatalf("ssl_certificates table count = %d, err = %v, want 1", certTableCount, err)
	}
	var certIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'ssl_certificates'
		  AND indexname IN ('ssl_certificates_server_id', 'ssl_certificates_status', 'ssl_certificates_not_after')`).Scan(&certIdxCount); err != nil || certIdxCount != 3 {
		t.Fatalf("ssl_certificates index count = %d, err = %v, want 3", certIdxCount, err)
	}

	// Verify monitoring updates columns exist on server_monitoring_snapshots.
	var updatesColCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'server_monitoring_snapshots'
		  AND column_name IN ('pending_updates', 'security_updates', 'reboot_required', 'package_manager')`).Scan(&updatesColCount); err != nil || updatesColCount != 4 {
		t.Fatalf("monitoring updates column count = %d, err = %v, want 4", updatesColCount, err)
	}

	// Verify 0021 temperature columns exist on server_monitoring_snapshots and server_metric_samples.
	var tempSnapCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'server_monitoring_snapshots'
		  AND column_name IN ('temp_cpu_c', 'temp_max_c', 'temp_sensors')`).Scan(&tempSnapCols); err != nil || tempSnapCols != 3 {
		t.Fatalf("temperature snapshot column count = %d, err = %v, want 3", tempSnapCols, err)
	}
	var tempSampleCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'server_metric_samples'
		  AND column_name IN ('temp_cpu_c', 'temp_max_c')`).Scan(&tempSampleCols); err != nil || tempSampleCols != 2 {
		t.Fatalf("temperature sample column count = %d, err = %v, want 2", tempSampleCols, err)
	}

	// Verify 0022 diagnostics triage tables and indexes exist.
	var triageTableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('triage_schedules', 'triage_runs')`).Scan(&triageTableCount); err != nil || triageTableCount != 2 {
		t.Fatalf("triage table count = %d, err = %v, want 2", triageTableCount, err)
	}
	var triageIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND indexname IN (
			'triage_schedules_name_lower',
			'triage_schedules_enabled_next_run',
			'triage_runs_server_completed_at_desc',
			'triage_runs_schedule_completed_at_desc',
			'triage_runs_completed_at'
		  )`).Scan(&triageIdxCount); err != nil || triageIdxCount != 5 {
		t.Fatalf("triage index count = %d, err = %v, want 5", triageIdxCount, err)
	}

	// Verify 0027 v2.4.0 columns and tables exist.
	var v240ServerCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'servers'
		  AND column_name IN ('hidden_from_fleet', 'watchlist_mode')`).Scan(&v240ServerCols); err != nil || v240ServerCols != 2 {
		t.Fatalf("v240 servers column count = %d, err = %v, want 2", v240ServerCols, err)
	}
	var v240Tables int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('alert_snoozes', 'service_watchlist_items', 'server_service_statuses')`).Scan(&v240Tables); err != nil || v240Tables != 3 {
		t.Fatalf("v240 table count = %d, err = %v, want 3", v240Tables, err)
	}
	// alert_snoozes allows expires_at IS NULL (manual snooze) and rejects expires_at <= starts_at.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at)
		VALUES ('server', 1, 'maintenance', '2026-12-23T00:00:00Z', NULL)`); err != nil {
		t.Fatalf("alert_snoozes NULL expires_at rejected: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at)
		VALUES ('server', 1, 'bad window', '2026-12-23T01:00:00Z', '2026-12-23T00:00:00Z')`); err == nil {
		t.Fatal("alert_snoozes accepted expires_at <= starts_at")
	}

	// Verify 0028 endpoint_probes and endpoint_probe_results tables exist.
	var probeTables int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('endpoint_probes', 'endpoint_probe_results')`).Scan(&probeTables); err != nil || probeTables != 2 {
		t.Fatalf("v260 probe table count = %d, err = %v, want 2", probeTables, err)
	}

	// Verify 0029 server_storage_snapshots table and indexes exist.
	var storageTable int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'server_storage_snapshots'`).Scan(&storageTable); err != nil || storageTable != 1 {
		t.Fatalf("v270 server_storage_snapshots table count = %d, err = %v, want 1", storageTable, err)
	}
	var storageIdxCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pg_indexes
		WHERE schemaname = current_schema()
		  AND tablename = 'server_storage_snapshots'
		  AND indexname IN ('idx_server_storage_snapshots_status', 'idx_server_storage_snapshots_collected_at')`).Scan(&storageIdxCount); err != nil || storageIdxCount != 2 {
		t.Fatalf("v270 server_storage_snapshots index count = %d, err = %v, want 2", storageIdxCount, err)
	}

	// Verify 0040 probe security audit columns and snapshot table exist.
	var secCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'endpoint_probes'
		  AND column_name IN (
			'security_audit_mode',
			'security_grade',
			'security_score',
			'security_drift_detected',
			'security_audited_at',
			'security_legacy_tls_checked_at'
		  )`).Scan(&secCols); err != nil || secCols != 6 {
		t.Fatalf("v320 endpoint_probes security column count = %d, err = %v, want 6", secCols, err)
	}
	var secSnapTable int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'probe_security_snapshots'`).Scan(&secSnapTable); err != nil || secSnapTable != 1 {
		t.Fatalf("v320 probe_security_snapshots table count = %d, err = %v, want 1", secSnapTable, err)
	}

	// Verify 0041 server security posture columns and tables exist.
	var srvSecCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'servers'
		  AND column_name IN (
			'security_grade',
			'security_score',
			'security_open_critical',
			'security_open_high',
			'security_restricted_checks',
			'security_updates_pending',
			'reboot_required_since',
			'security_audited_at'
		  )`).Scan(&srvSecCols); err != nil || srvSecCols != 8 {
		t.Fatalf("v330 servers security column count = %d, err = %v, want 8", srvSecCols, err)
	}
	var srvSecTables int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('server_security_snapshots', 'server_security_waivers')`).Scan(&srvSecTables); err != nil || srvSecTables != 2 {
		t.Fatalf("v330 server security table count = %d, err = %v, want 2", srvSecTables, err)
	}

	// Verify 0042 security drift, authorized_keys, and persistence columns & tables exist.
	var v340SrvCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'servers'
		  AND column_name IN (
			'security_drift_detected',
			'security_persistence_drift',
			'authorized_keys_count'
		  )`).Scan(&v340SrvCols); err != nil || v340SrvCols != 3 {
		t.Fatalf("v340 servers drift/keys column count = %d, err = %v, want 3", v340SrvCols, err)
	}
	var v340Tables int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('server_authorized_keys', 'ssh_known_keys')`).Scan(&v340Tables); err != nil || v340Tables != 2 {
		t.Fatalf("v340 drift/keys table count = %d, err = %v, want 2", v340Tables, err)
	}

	// Verify 0043 auth watch columns & tables exist.
	var v350SrvCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'servers'
		  AND column_name IN (
			'auth_anomaly_detected',
			'auth_failed_logins_1h',
			'auth_guard_engine',
			'auth_audited_at'
		  )`).Scan(&v350SrvCols); err != nil || v350SrvCols != 4 {
		t.Fatalf("v350 servers auth watch column count = %d, err = %v, want 4", v350SrvCols, err)
	}
	var v350Tables int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name IN ('server_auth_snapshots', 'server_known_login_ips', 'auth_trusted_cidrs')`).Scan(&v350Tables); err != nil || v350Tables != 3 {
		t.Fatalf("v350 auth watch table count = %d, err = %v, want 3", v350Tables, err)
	}

	// Verify 0044 JIT access, HITL approvals, and MCP guardrail columns & table exist.
	var v360SrvCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'servers'
		  AND column_name IN (
			'jit_approval_required',
			'jit_max_duration_minutes',
			'jit_enforce_for_admins'
		  )`).Scan(&v360SrvCols); err != nil || v360SrvCols != 3 {
		t.Fatalf("v360 servers JIT column count = %d, err = %v, want 3", v360SrvCols, err)
	}
	var v360MCPCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'mcp_tokens'
		  AND column_name IN ('approval_mode', 'max_blast_radius')`).Scan(&v360MCPCols); err != nil || v360MCPCols != 2 {
		t.Fatalf("v360 mcp_tokens guardrail column count = %d, err = %v, want 2", v360MCPCols, err)
	}
	var v360RunbookCols int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'runbooks'
		  AND column_name = 'require_approval'`).Scan(&v360RunbookCols); err != nil || v360RunbookCols != 1 {
		t.Fatalf("v360 runbooks require_approval column count = %d, err = %v, want 1", v360RunbookCols, err)
	}
	var v360Table int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = current_schema()
		  AND table_name = 'approval_requests'`).Scan(&v360Table); err != nil || v360Table != 1 {
		t.Fatalf("v360 approval_requests table count = %d, err = %v, want 1", v360Table, err)
	}
	var v361PayloadEncCol int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'approval_requests'
		  AND column_name = 'payload_enc'`).Scan(&v361PayloadEncCol); err != nil || v361PayloadEncCol != 1 {
		t.Fatalf("v361 approval_requests.payload_enc column count = %d, err = %v, want 1", v361PayloadEncCol, err)
	}
}

func TestMigrateAppliesInOrderAndRollsBackFailures(t *testing.T) {
	ctx := context.Background()
	db := OpenBareTestDB(t)

	fsys := fstest.MapFS{
		"0002_second.sql": {Data: []byte(`CREATE TABLE b (id BIGINT PRIMARY KEY, a_id BIGINT REFERENCES a(id));`)},
		"0001_first.sql":  {Data: []byte(`CREATE TABLE a (id BIGINT PRIMARY KEY);`)},
		"README.md":       {Data: []byte(`ignored`)},
	}
	applied, err := Migrate(ctx, db, fsys)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 2 || applied[0] != 1 || applied[1] != 2 {
		t.Fatalf("applied = %v", applied)
	}

	fsys["0003_broken.sql"] = &fstest.MapFile{Data: []byte(`CREATE TABLE c (id BIGINT); THIS IS NOT SQL;`)}
	if _, err := Migrate(ctx, db, fsys); err == nil {
		t.Fatal("expected failure for broken migration")
	}
	if v, _ := CurrentVersion(ctx, db); v != 2 {
		t.Fatalf("version after failure = %d, want 2", v)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'c'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("failed migration was not rolled back")
	}
}

func TestMigrateConcurrentAdvisoryLock(t *testing.T) {
	ctx := context.Background()
	adminDSN := requireTestDSN(t)
	schema := createIsolatedSchema(t, adminDSN)
	schemaDSN, err := withSearchPath(adminDSN, schema)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 6
	dbs := make([]*sql.DB, workers)
	for i := 0; i < workers; i++ {
		db, err := Open(ctx, schemaDSN, PoolConfig{MaxOpenConns: 2, MaxIdleConns: 1, ConnMaxLifetime: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		dbs[i] = db
		defer db.Close()
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	appliedCounts := make(chan int, workers)
	for _, db := range dbs {
		wg.Add(1)
		go func(connPool *sql.DB) {
			defer wg.Done()
			<-start
			applied, err := Migrate(ctx, connPool, Migrations())
			errs <- err
			appliedCounts <- len(applied)
		}(db)
	}
	close(start)
	wg.Wait()
	close(errs)
	close(appliedCounts)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Migrate failed: %v", err)
		}
	}
	totalApplied := 0
	for n := range appliedCounts {
		totalApplied += n
	}
	if totalApplied != 46 {
		t.Fatalf("total applied across concurrent runners = %d, want 46", totalApplied)
	}
}

func TestUpgradeFromV012Database(t *testing.T) {
	ctx := context.Background()
	db := OpenBareTestDB(t)

	if _, err := db.Exec(`
		CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL);
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'baseline', '2026-09-26T00:00:00Z');
	`); err != nil {
		t.Fatal(err)
	}

	applied, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 45 || applied[0] != 2 || applied[44] != 46 {
		t.Fatalf("applied = %v, want [2..46]", applied)
	}

	if _, err := db.Exec(`INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('admin', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA', 'admin', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("users table missing after upgrade: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO app_settings (key, value, updated_at) VALUES ('k', 'v', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("baseline table broken after upgrade: %v", err)
	}

	if _, err := db.Exec(`INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('bad', 'x', 'superuser', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err == nil {
		t.Fatal("invalid role accepted by users.role CHECK")
	}
}

func TestUpgradeFromV021Database(t *testing.T) {
	ctx := context.Background()
	db := OpenBareTestDB(t)

	if _, err := db.Exec(`
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'baseline', '2026-09-26T00:00:00Z'),
			(2, 'authentication', '2026-10-01T00:00:00Z');
		CREATE TABLE users (
			id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
			username TEXT NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		);
		CREATE UNIQUE INDEX users_username_lower ON users (LOWER(username));
		CREATE TABLE sessions (
			token_hash TEXT PRIMARY KEY,
			user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			expires_at TIMESTAMPTZ NOT NULL
		);
		CREATE INDEX sessions_user_id ON sessions (user_id);
		CREATE INDEX sessions_expires_at ON sessions (expires_at);
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
			VALUES ('admin', 'x', 'admin', '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z');
	`); err != nil {
		t.Fatal(err)
	}

	applied, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 44 || applied[0] != 3 || applied[43] != 46 {
		t.Fatalf("applied = %v, want [3..46]", applied)
	}
	if v, _ := CurrentVersion(ctx, db); v != 46 {
		t.Fatalf("current version = %d, want 46", v)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("users survived: count = %d err = %v", n, err)
	}
	var serverID int64
	if err := db.QueryRow(`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv', 'srv.internal', 22, 'root', 'ssh_key', 'unknown', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
		RETURNING id`).Scan(&serverID); err != nil {
		t.Fatalf("servers table missing after upgrade: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO capabilities (server_id, capability, available, version, detected_at)
		VALUES ($1, 'sftp', true, NULL, '2026-01-01T00:00:00Z')`, serverID); err != nil {
		t.Fatalf("capabilities with NULL version rejected: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO audit_events (user_id, action, resource_type, resource_id,
		outcome, correlation_id, created_at)
		VALUES (1, 'terminal.session.open', 'server', $1, 'connected', 'corr-upg', '2026-01-01T00:00:00Z')`, serverID); err != nil {
		t.Fatalf("audit_events missing after upgrade: %v", err)
	}
}

func TestMigrateRejectsNewerDatabase(t *testing.T) {
	ctx := context.Background()
	db := OpenBareTestDB(t)

	two := fstest.MapFS{
		"0001_a.sql": {Data: []byte(`CREATE TABLE a (id BIGINT);`)},
		"0002_b.sql": {Data: []byte(`CREATE TABLE b (id BIGINT);`)},
	}
	if _, err := Migrate(ctx, db, two); err != nil {
		t.Fatal(err)
	}
	delete(two, "0002_b.sql")
	if _, err := Migrate(ctx, db, two); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("expected newer-schema error, got %v", err)
	}
}

func TestLoadMigrationsValidatesNames(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"bad name":  {"init.sql": {Data: []byte(``)}},
		"zero":      {"0000_zero.sql": {Data: []byte(``)}},
		"duplicate": {"0001_a.sql": {Data: []byte(``)}, "0001_b.sql": {Data: []byte(``)}},
	}
	for name, fsys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadMigrations(fsys); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestReadOnlyTransactionDoesNotBlockWriter(t *testing.T) {
	ctx := context.Background()
	reader, writer := OpenTestDBPair(t)

	_, err := reader.ExecContext(ctx,
		`INSERT INTO app_settings (key, value, updated_at) VALUES ('k', 'v', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var value string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = 'k'`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "v" {
		t.Fatalf("read value = %q, want v", value)
	}

	_, err = writer.ExecContext(ctx,
		`INSERT INTO app_settings (key, value, updated_at) VALUES ('k2', 'v2', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatalf("writer blocked by reader transaction: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
