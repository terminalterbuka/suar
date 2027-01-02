package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/forensics"
	"suar/internal/logs"
	"suar/internal/maintenance"
	"suar/internal/runbooks"
	"suar/internal/server"
	"suar/internal/triage"
)

type stubLogsProvider struct {
	res logs.SnapshotResult
	err error
}

func (s *stubLogsProvider) GetSnapshot(_ context.Context, _, _ int64, _ logs.SnapshotRequest) (logs.SnapshotResult, error) {
	return s.res, s.err
}

type stubTriageProvider struct {
	run triage.TriageRun
	err error
}

func (s *stubTriageProvider) RunServerTriage(_ context.Context, _ *int64, serverID int64, _ string, _ *int64, _ triage.RunServerRequest) (triage.TriageRun, error) {
	if s.err != nil {
		return triage.TriageRun{}, s.err
	}
	out := s.run
	out.ServerID = serverID
	return out, nil
}

type stubRunbooksProvider struct {
	byID     map[int64]runbooks.Runbook
	executed []int64
}

func (s *stubRunbooksProvider) Get(_ context.Context, id int64) (runbooks.Runbook, error) {
	rb, ok := s.byID[id]
	if !ok {
		return runbooks.Runbook{}, runbooks.ErrNotFound
	}
	return rb, nil
}

func (s *stubRunbooksProvider) Execute(_ context.Context, actor runbooks.Actor, runbookID int64, req runbooks.ExecuteRequest) (runbooks.RunDetail, error) {
	s.executed = append(s.executed, runbookID)
	return runbooks.RunDetail{
		Run: runbooks.RunbookRun{
			ID:                  99,
			RunbookID:           &runbookID,
			RunbookName:         s.byID[runbookID].Name,
			ScopeType:           req.ScopeType,
			ScopeID:             req.ScopeID,
			Status:              runbooks.RunStatusRunning,
			TriggeredByUsername: actor.Username,
		},
	}, nil
}

func TestMCPv2CatalogRedLinesAndScopes(t *testing.T) {
	tools := CanonicalTools()
	if len(tools) != 28 {
		t.Fatalf("CanonicalTools len = %d, want 28", len(tools))
	}

	forbiddenFragments := []string{
		"ssh", "shell", "terminal", "vault", "secret",
		"backup", "suarbak", "restore", "user", "rbac",
		"oidc", "settings", "delete_server", "remove_server",
	}
	for _, tl := range tools {
		if !IsValidScope(tl.RequiredScope) {
			t.Errorf("tool %q has invalid RequiredScope %q", tl.Name, tl.RequiredScope)
		}
		lower := strings.ToLower(tl.Name)
		for _, bad := range forbiddenFragments {
			if strings.Contains(lower, bad) {
				t.Errorf("red-line violation: forbidden tool name %q matches %q", tl.Name, bad)
			}
		}
	}

	// Verify role-to-scope catalog matrix.
	viewerScopes := AvailableScopesForRole(auth.RoleViewer)
	if len(viewerScopes) != 1 || viewerScopes[0].Scope != ScopeObservabilityRead {
		t.Fatalf("viewer scopes = %+v", viewerScopes)
	}
	opScopes := AvailableScopesForRole(auth.RoleOperator)
	if len(opScopes) != 4 {
		t.Fatalf("operator scopes len = %d, want 4", len(opScopes))
	}
	adminScopes := AvailableScopesForRole(auth.RoleAdmin)
	if len(adminScopes) != 6 {
		t.Fatalf("admin scopes len = %d, want 6", len(adminScopes))
	}

	// ValidateRequestedScopes edge cases.
	if _, err := ValidateRequestedScopes(auth.RoleAdmin, []string{"invalid:scope"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown scope err = %v, want ErrInvalidInput", err)
	}
	if _, err := ValidateRequestedScopes(auth.RoleViewer, []string{ScopeAlertsManage}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer alerts:manage err = %v, want ErrForbidden", err)
	}
	if _, err := ValidateRequestedScopes(auth.RoleAdmin, []string{""}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty scope err = %v, want ErrInvalidInput", err)
	}
}

func TestMCPv2Migration0036DefaultsAndConstraints(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	admin := seedTestUser(t, db, "migadmin", auth.RoleAdmin)

	// Legacy token insert without explicit scopes defaults to ['observability:read'].
	var scopes []string
	if err := db.QueryRowContext(ctx, `
		INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, expires_at)
		VALUES ($1, 'legacy', 'suar_mcp_legacy1', 'hash_legacy_0036', NOW() + INTERVAL '7 days')
		RETURNING scopes`, admin.ID,
	).Scan(&scopes); err != nil {
		t.Fatalf("insert legacy mcp_token: %v", err)
	}
	if len(scopes) != 1 || scopes[0] != ScopeObservabilityRead {
		t.Fatalf("legacy scopes = %v, want [observability:read]", scopes)
	}

	// CHECK constraint rejects unknown scope and empty array.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, scopes, expires_at)
		VALUES ($1, 'bad1', 'suar_mcp_bad1', 'hash_bad1_0036', ARRAY['admin:root']::text[], NOW() + INTERVAL '7 days')`, admin.ID,
	); err == nil {
		t.Fatal("expected CHECK constraint failure for unknown scope")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, scopes, expires_at)
		VALUES ($1, 'bad2', 'suar_mcp_bad2', 'hash_bad2_0036', ARRAY[]::text[], NOW() + INTERVAL '7 days')`, admin.ID,
	); err == nil {
		t.Fatal("expected CHECK constraint failure for empty scopes")
	}

	// Legacy runbook insert defaults mcp_allowed to FALSE.
	var mcpAllowed bool
	if err := db.QueryRowContext(ctx, `
		INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, parameters)
		VALUES ('legacy-rb', '', 'echo ok', 'sh', 60, 5, 'all', '[]'::jsonb)
		RETURNING mcp_allowed`,
	).Scan(&mcpAllowed); err != nil {
		t.Fatalf("insert legacy runbook: %v", err)
	}
	if mcpAllowed {
		t.Fatal("legacy runbook mcp_allowed defaulted to true, want false")
	}
}

func TestMCPv2ReadToolsAndOptInScopesAndDoubleLock(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }

	admin := seedTestUser(t, db, "v2admin", auth.RoleAdmin)
	scopedOp := seedTestUser(t, db, "v2op", auth.RoleOperator)

	// Seed two groups and two servers.
	var g1, g2 int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('GroupA', 'groupa', $1, $1) RETURNING id`, now).Scan(&g1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('GroupB', 'groupb', $1, $1) RETURNING id`, now).Scan(&g2); err != nil {
		t.Fatal(err)
	}
	var s1, s2 int64
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('srv-a', '10.0.0.1', 22, 'ubuntu', 'password', 'reachable', $1, $1) RETURNING id`, now).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('srv-b', '10.0.0.2', 22, 'ubuntu', 'password', 'reachable', $1, $1) RETURNING id`, now).Scan(&s2); err != nil {
		t.Fatal(err)
	}
	_, _ = db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2), ($3, $4)`, s1, g1, s2, g2)
	_, _ = db.ExecContext(ctx, `UPDATE users SET access_scope = 'restricted' WHERE id = $1`, scopedOp.ID)
	_, _ = db.ExecContext(ctx, `INSERT INTO user_server_groups (user_id, group_id) VALUES ($1, $2)`, scopedOp.ID, g1)

	// Reload scoped operator with AllowedGroups populated.
	scopedOpReloaded, err := authStore.UserByID(ctx, scopedOp.ID)
	if err != nil {
		t.Fatal(err)
	}
	scopedOpID := scopedOpReloaded.ToIdentity()
	adminID := admin.ToIdentity()

	// Seed storage, network, probe, watchlist, alert_event, forensics, maintenance, runbooks.
	_, _ = db.ExecContext(ctx, `INSERT INTO server_storage_snapshots (server_id, overall_status, zfs_capability, zfs_pool_count, payload, collected_at, updated_at) VALUES ($1, 'healthy', 'available', 1, '{"pools":[]}'::jsonb, $2, $2)`, s1, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO server_network_snapshots (server_id, overall_status, sockets_capability, firewall_capability, firewall_backend, firewall_status, total_listening_count, payload_json, collected_at, updated_at) VALUES ($1, 'healthy', 'available', 'available', 'ufw', 'active', 3, '{"ports":[]}'::jsonb, $2, $2)`, s1, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO endpoint_probes (name, probe_type, target, server_id, last_status, last_checked_at, created_at, updated_at) VALUES ('api-health', 'https', 'https://example.com', $1, 'up', $2, $2, $2)`, s1, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO server_service_statuses (server_id, runtime, unit_name, status, detail, checked_at, changed_at) VALUES ($1, 'systemd', 'nginx.service', 'active', 'running', $2, $2)`, s1, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO in_app_notifications (kind, severity, title, body, server_id, created_at) VALUES ('alert', 'warning', 'CPU High', '92%', $1, $2)`, s1, now)

	forensicsCol := forensics.NewCollector(forensics.CollectorOptions{DB: db, Audit: auditStore, Clock: clock})
	eventID, err := forensicsCol.Store().CreateEvent(ctx, nil, "CPU High", "cpu_high", "critical", s1, "srv-a", "CPU 95%", now)
	if err != nil {
		t.Fatalf("seed alert_event: %v", err)
	}
	_, _ = forensicsCol.Store().SaveSnapshot(ctx, forensics.Snapshot{
		EventID: eventID, ServerID: s1, RuleName: "CPU High", Severity: "critical", Status: forensics.StatusCaptured, CapturedAt: now,
	})

	maintSvc := maintenance.NewService(db, auditStore, clock)
	srvStore := server.NewStore(db)
	srvStore.SetMaintenanceProvider(maintSvc)
	alertsSvc := alerts.NewService(alerts.ServiceOptions{DB: db, Audit: auditStore, Clock: clock})

	var rbBlockedID, rbAllowedID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed)
		VALUES ('rb-blocked', 'disallowed', 'echo no', 'sh', 60, 5, 'server', $1, '[]'::jsonb, FALSE) RETURNING id`, s1,
	).Scan(&rbBlockedID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed)
		VALUES ('rb-allowed', 'allowed', 'echo yes', 'sh', 60, 5, 'server', $1, '[]'::jsonb, TRUE) RETURNING id`, s1,
	).Scan(&rbAllowedID); err != nil {
		t.Fatal(err)
	}
	_, _ = db.ExecContext(ctx, `
		INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at)
		VALUES ($1, 'rb-allowed', 'echo yes', 'sh', 60, 5, 'server', $2, 1, 'completed', 'v2admin', $3)`, rbAllowedID, s1, now)

	rbStub := &stubRunbooksProvider{
		byID: map[int64]runbooks.Runbook{
			rbBlockedID: {ID: rbBlockedID, Name: "rb-blocked", DefaultScopeType: runbooks.ScopeServer, DefaultScopeID: &s1, MCPAllowed: false},
			rbAllowedID: {ID: rbAllowedID, Name: "rb-allowed", DefaultScopeType: runbooks.ScopeServer, DefaultScopeID: &s1, MCPAllowed: true},
		},
	}
	bigLine := strings.Repeat("A", 40000)
	logsStub := &stubLogsProvider{
		res: logs.SnapshotResult{
			Source:    logs.SourceJournald,
			Available: true,
			Lines: []logs.LogLine{
				{Timestamp: now.Format(time.RFC3339), Stream: "stdout", Text: bigLine},
				{Timestamp: now.Format(time.RFC3339), Stream: "stdout", Text: bigLine},
			},
		},
	}
	triageStub := &stubTriageProvider{
		run: triage.TriageRun{ID: 77, OverallStatus: "ok", SummaryText: "all checks healthy"},
	}

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 300,
		Clock:        clock,
		Logs:         logsStub,
		Triage:       triageStub,
		Snoozes:      alertsSvc,
		Maintenance:  maintSvc,
		Forensics:    forensicsCol,
		Runbooks:     rbStub,
		Uptime:       srvStore,
	})

	// 1. Default read-only token (backward-compatible ['observability:read']).
	roRes, err := svc.CreateToken(ctx, adminID, CreateTokenInput{Name: "ro-default", ExpiresInDays: 7})
	if err != nil {
		t.Fatalf("CreateToken ro: %v", err)
	}
	roAuth, err := svc.AuthenticateToken(ctx, roRes.Token)
	if err != nil {
		t.Fatalf("AuthenticateToken ro: %v", err)
	}
	if !slices.Equal(roAuth.Token.Scopes, []string{ScopeObservabilityRead}) {
		t.Fatalf("default scopes = %v", roAuth.Token.Scopes)
	}

	// Verify tools/list hides opt-in tools from default read-only token.
	roTools := svc.AvailableToolsForToken(roAuth)
	for _, tl := range roTools {
		if tl.RequiredScope != ScopeObservabilityRead {
			t.Fatalf("read-only token exposed non-observability tool %q (%s)", tl.Name, tl.RequiredScope)
		}
	}

	// Exercise all 10 new observability:read tools on in-scope server s1.
	readCalls := []struct {
		tool string
		args map[string]any
	}{
		{"get_storage_health", map[string]any{"server_id": s1}},
		{"get_network_exposure", map[string]any{"server_id": s1}},
		{"list_probes", map[string]any{"server_id": s1}},
		{"get_watchlist", map[string]any{"server_id": s1}},
		{"get_uptime_sla", map[string]any{"server_id": s1, "days": 30}},
		{"list_alerts_and_incidents", map[string]any{"server_id": s1}},
		{"list_maintenance_windows", map[string]any{}},
		{"get_incident_forensics", map[string]any{"event_id": eventID}},
		{"list_runbooks", map[string]any{}},
		{"list_runbook_executions", map[string]any{"runbook_id": rbAllowedID}},
	}
	for _, tc := range readCalls {
		raw, _ := json.Marshal(tc.args)
		if _, err := svc.CallTool(ctx, roAuth, tc.tool, raw, "127.0.0.1"); err != nil {
			t.Fatalf("read tool %s failed: %v", tc.tool, err)
		}
	}

	// Default read-only token MUST be denied on ALL 5 opt-in scopes.
	deniedCalls := []struct {
		tool string
		args map[string]any
	}{
		{"get_runtime_logs", map[string]any{"server_id": s1, "source": "journald"}},
		{"run_server_triage", map[string]any{"server_id": s1}},
		{"snooze_alert", map[string]any{"scope_type": "server", "target_id": s1, "duration_minutes": 30}},
		{"create_maintenance_window", map[string]any{"name": "m", "schedule_type": "one_time", "target_type": "server", "target_id": s1}},
		{"execute_runbook", map[string]any{"runbook_id": rbAllowedID}},
	}
	for _, dc := range deniedCalls {
		raw, _ := json.Marshal(dc.args)
		if _, err := svc.CallTool(ctx, roAuth, dc.tool, raw, "127.0.0.1"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("expected ErrForbidden for ro token calling %s, got %v", dc.tool, err)
		}
	}

	// 2. Full-scope admin token exercises all 5 opt-in scopes + double-lock runbook test.
	fullRes, err := svc.CreateToken(ctx, adminID, CreateTokenInput{
		Name:          "full-admin",
		ExpiresInDays: 7,
		ApprovalMode:  approvals.ApprovalModeNone,
		Scopes: []string{
			ScopeObservabilityRead, ScopeLogsRead, ScopeTriageRun,
			ScopeAlertsManage, ScopeMaintenanceManage, ScopeRunbooksExecute,
		},
	})
	if err != nil {
		t.Fatalf("CreateToken full: %v", err)
	}
	fullAuth, err := svc.AuthenticateToken(ctx, fullRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	// logs:read -> bounded to 64 KiB (second 40KB line truncated!)
	logResAny, err := svc.CallTool(ctx, fullAuth, "get_runtime_logs", json.RawMessage(`{"server_id":`+intStr(s1)+`,"source":"journald","lines":50}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("get_runtime_logs: %v", err)
	}
	logSnap := logResAny.(map[string]any)["snapshot"].(logs.SnapshotResult)
	if !logSnap.Truncated || len(logSnap.Lines) != 1 {
		t.Fatalf("expected 64 KiB cap truncation to 1 line, got truncated=%v lines=%d", logSnap.Truncated, len(logSnap.Lines))
	}

	// triage:run
	if _, err := svc.CallTool(ctx, fullAuth, "run_server_triage", json.RawMessage(`{"server_id":`+intStr(s1)+`,"window_hours":24}`), "127.0.0.1"); err != nil {
		t.Fatalf("run_server_triage: %v", err)
	}

	// alerts:manage -> snooze, unsnooze, update_incident_postmortem
	snzAny, err := svc.CallTool(ctx, fullAuth, "snooze_alert", json.RawMessage(`{"scope_type":"server","target_id":`+intStr(s1)+`,"duration_minutes":30,"reason":"deploy"}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("snooze_alert: %v", err)
	}
	snz := snzAny.(map[string]any)["snooze"].(alerts.AlertSnooze)
	if _, err := svc.CallTool(ctx, fullAuth, "unsnooze_alert", json.RawMessage(`{"snooze_id":`+intStr(snz.ID)+`}`), "127.0.0.1"); err != nil {
		t.Fatalf("unsnooze_alert: %v", err)
	}
	if _, err := svc.CallTool(ctx, fullAuth, "update_incident_postmortem", json.RawMessage(`{"event_id":`+intStr(eventID)+`,"status":"draft","summary":"CPU spike","root_cause":"Batch job"}`), "127.0.0.1"); err != nil {
		t.Fatalf("update_incident_postmortem: %v", err)
	}

	// maintenance:manage -> create, update, delete
	startStr := now.Add(time.Hour).Format(time.RFC3339)
	endStr := now.Add(2 * time.Hour).Format(time.RFC3339)
	createMaintRaw, _ := json.Marshal(map[string]any{
		"name": "Nightly Patch", "schedule_type": "one_time",
		"starts_at": startStr, "ends_at": endStr,
		"target_type": "server", "target_id": s1,
	})
	mwAny, err := svc.CallTool(ctx, fullAuth, "create_maintenance_window", createMaintRaw, "127.0.0.1")
	if err != nil {
		t.Fatalf("create_maintenance_window: %v", err)
	}
	mw := mwAny.(map[string]any)["window"].(maintenance.WindowView)
	updMaintRaw, _ := json.Marshal(map[string]any{
		"window_id": mw.ID, "name": "Nightly Patch v2", "schedule_type": "one_time",
		"starts_at": startStr, "ends_at": endStr,
		"target_type": "server", "target_id": s1,
	})
	if _, err := svc.CallTool(ctx, fullAuth, "update_maintenance_window", updMaintRaw, "127.0.0.1"); err != nil {
		t.Fatalf("update_maintenance_window: %v", err)
	}
	if _, err := svc.CallTool(ctx, fullAuth, "delete_maintenance_window", json.RawMessage(`{"window_id":`+intStr(mw.ID)+`}`), "127.0.0.1"); err != nil {
		t.Fatalf("delete_maintenance_window: %v", err)
	}

	// runbooks:execute DOUBLE-LOCK:
	// (a) mcp_allowed = false -> DENIED with mcp_not_allowed!
	if _, err := svc.CallTool(ctx, fullAuth, "execute_runbook", json.RawMessage(`{"runbook_id":`+intStr(rbBlockedID)+`}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "mcp_not_allowed") {
		t.Fatalf("expected mcp_not_allowed ErrForbidden, got %v", err)
	}
	// (b) mcp_allowed = true -> ALLOWED!
	if _, err := svc.CallTool(ctx, fullAuth, "execute_runbook", json.RawMessage(`{"runbook_id":`+intStr(rbAllowedID)+`}`), "127.0.0.1"); err != nil {
		t.Fatalf("execute_runbook allowed failed: %v", err)
	}
	if !slices.Equal(rbStub.executed, []int64{rbAllowedID}) {
		t.Fatalf("executed runbooks = %v, want [%d]", rbStub.executed, rbAllowedID)
	}

	// 3. Scoped operator cross-server isolation on v2 tools.
	opRes, err := svc.CreateToken(ctx, scopedOpID, CreateTokenInput{
		Name: "scoped-op", ExpiresInDays: 7,
		Scopes: []string{ScopeObservabilityRead, ScopeLogsRead, ScopeTriageRun, ScopeRunbooksExecute},
	})
	if err != nil {
		t.Fatalf("CreateToken scoped op: %v", err)
	}
	opAuth, err := svc.AuthenticateToken(ctx, opRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	// Out-of-scope server s2 denied on storage, logs, triage, execute_runbook.
	if _, err := svc.CallTool(ctx, opAuth, "get_storage_health", json.RawMessage(`{"server_id":`+intStr(s2)+`}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped op s2 storage err = %v, want ErrForbidden", err)
	}
	if _, err := svc.CallTool(ctx, opAuth, "get_runtime_logs", json.RawMessage(`{"server_id":`+intStr(s2)+`,"source":"journald"}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped op s2 logs err = %v, want ErrForbidden", err)
	}
	if _, err := svc.CallTool(ctx, opAuth, "execute_runbook", json.RawMessage(`{"runbook_id":`+intStr(rbAllowedID)+`,"scope_type":"all"}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped op execute_runbook all err = %v, want ErrForbidden", err)
	}

	// 4. Verify audit_events recorded source='mcp' for both allowed and denied calls.
	var mcpAuditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE source = 'mcp' AND action = 'mcp.tool.call'`).Scan(&mcpAuditCount); err != nil {
		t.Fatal(err)
	}
	if mcpAuditCount < 20 {
		t.Fatalf("expected >= 20 source='mcp' audit rows, got %d", mcpAuditCount)
	}

	// 5. Fail-closed audit when Audit == nil.
	noAuditSvc := NewService(Options{DB: db, AuthStore: authStore, Audit: nil, Enabled: true, RateLimitRPM: 60, Clock: clock})
	if _, err := noAuditSvc.CallTool(ctx, roAuth, "list_runbooks", json.RawMessage(`{}`), "127.0.0.1"); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable when audit nil, got %v", err)
	}
}

func TestMCPv2EdgeCasesValidationAndScopedFiltering(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }

	// Scope helper unit coverage
	if len(CanonicalScopes()) != 6 {
		t.Fatalf("CanonicalScopes len = %d, want 6", len(CanonicalScopes()))
	}
	if got := NormalizeTokenScopes([]string{"", "logs:read", "LOGS:READ"}); !slices.Equal(got, []string{ScopeLogsRead}) {
		t.Fatalf("NormalizeTokenScopes = %v", got)
	}
	if got := NormalizeTokenScopes([]string{"  "}); !slices.Equal(got, []string{ScopeObservabilityRead}) {
		t.Fatalf("NormalizeTokenScopes blank = %v", got)
	}
	if TokenHasScope([]string{ScopeObservabilityRead}, "") {
		t.Fatal("empty required scope should be false")
	}
	if !errors.Is(mapMaintenanceErr(maintenance.ErrInvalidInput), ErrInvalidInput) ||
		!errors.Is(mapMaintenanceErr(maintenance.ErrNotFound), ErrNotFound) ||
		!errors.Is(mapMaintenanceErr(maintenance.ErrAuditUnavailable), ErrAuditUnavailable) {
		t.Fatal("mapMaintenanceErr mapping mismatch")
	}

	admin := seedTestUser(t, db, "edgeadmin", auth.RoleAdmin)
	scopedOp := seedTestUser(t, db, "edgeop", auth.RoleOperator)

	var g1, g2, t1, t2, s1, s2 int64
	_ = db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('G1', 'g1', $1, $1) RETURNING id`, now).Scan(&g1)
	_ = db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('G2', 'g2', $1, $1) RETURNING id`, now).Scan(&g2)
	_ = db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key, created_at) VALUES ('T1', 't1', $1) RETURNING id`, now).Scan(&t1)
	_ = db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key, created_at) VALUES ('T2', 't2', $1) RETURNING id`, now).Scan(&t2)
	_ = db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('s-one', '10.1.0.1', 22, 'u', 'password', 'reachable', $1, $1) RETURNING id`, now).Scan(&s1)
	_ = db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('s-two', '10.1.0.2', 22, 'u', 'password', 'reachable', $1, $1) RETURNING id`, now).Scan(&s2)
	_, _ = db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2), ($3, $4)`, s1, g1, s2, g2)
	_, _ = db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1, $2), ($3, $4)`, s1, t1, s2, t2)
	_, _ = db.ExecContext(ctx, `UPDATE users SET access_scope = 'restricted' WHERE id = $1`, scopedOp.ID)
	_, _ = db.ExecContext(ctx, `INSERT INTO user_server_groups (user_id, group_id) VALUES ($1, $2)`, scopedOp.ID, g1)
	_, _ = db.ExecContext(ctx, `INSERT INTO user_server_tags (user_id, tag_id) VALUES ($1, $2)`, scopedOp.ID, t1)

	// Seed probes (global, group g1, group g2, server s2), firing alert, maintenance windows, and runbooks.
	_, _ = db.ExecContext(ctx, `INSERT INTO endpoint_probes (name, probe_type, target, last_status, created_at, updated_at) VALUES ('global-p', 'https', 'https://a.example', 'up', $1, $1)`, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO endpoint_probes (name, probe_type, target, group_id, last_status, created_at, updated_at) VALUES ('g1-p', 'https', 'https://b.example', $1, 'up', $2, $2)`, g1, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO endpoint_probes (name, probe_type, target, group_id, last_status, created_at, updated_at) VALUES ('g2-p', 'https', 'https://c.example', $1, 'down', $2, $2)`, g2, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO endpoint_probes (name, probe_type, target, server_id, last_status, created_at, updated_at) VALUES ('s2-p', 'https', 'https://d.example', $1, 'up', $2, $2)`, s2, now)

	var ruleID int64
	_ = db.QueryRowContext(ctx, `
		INSERT INTO alert_rules (name, enabled, severity, condition, threshold, consecutive_samples, cooldown_minutes, scope_type, created_at, updated_at)
		VALUES ('HighCPU', TRUE, 'critical', 'cpu_high', 90, 1, 5, 'all', $1, $1) RETURNING id`, now).Scan(&ruleID)
	_, _ = db.ExecContext(ctx, `
		INSERT INTO alert_states (rule_id, server_id, status, breach_count, summary, fired_at, updated_at)
		VALUES ($1, $2, 'firing', 1, 'cpu 95%', $4, $4), ($1, $3, 'firing', 1, 'cpu 96%', $4, $4)`, ruleID, s1, s2, now)
	_, _ = db.ExecContext(ctx, `INSERT INTO in_app_notifications (kind, severity, title, body, server_id, created_at) VALUES ('alert', 'critical', 'Global', 'x', NULL, $1), ('alert', 'critical', 'S2', 'x', $2, $1)`, now, s2)

	forensicsCol := forensics.NewCollector(forensics.CollectorOptions{DB: db, Audit: auditStore, Clock: clock})
	evS2, _ := forensicsCol.Store().CreateEvent(ctx, &ruleID, "HighCPU", "cpu_high", "critical", s2, "s-two", "96%", now)

	maintSvc := maintenance.NewService(db, auditStore, clock)
	adminUID := admin.ID
	stTime := now.Add(-10 * time.Minute)
	enTime := now.Add(50 * time.Minute)
	_, _ = maintSvc.Create(ctx, &adminUID, maintenance.UpsertInput{Name: "All", Enabled: true, ScheduleType: maintenance.ScheduleTypeOneTime, StartsAt: &stTime, EndsAt: &enTime, TargetType: maintenance.TargetTypeAll})
	_, _ = maintSvc.Create(ctx, &adminUID, maintenance.UpsertInput{Name: "G1", Enabled: true, ScheduleType: maintenance.ScheduleTypeOneTime, StartsAt: &stTime, EndsAt: &enTime, TargetType: maintenance.TargetTypeGroup, TargetID: &g1})
	_, _ = maintSvc.Create(ctx, &adminUID, maintenance.UpsertInput{Name: "T1", Enabled: true, ScheduleType: maintenance.ScheduleTypeOneTime, StartsAt: &stTime, EndsAt: &enTime, TargetType: maintenance.TargetTypeTag, TargetID: &t1})
	mwS2, _ := maintSvc.Create(ctx, &adminUID, maintenance.UpsertInput{Name: "S2", Enabled: true, ScheduleType: maintenance.ScheduleTypeOneTime, StartsAt: &stTime, EndsAt: &enTime, TargetType: maintenance.TargetTypeServer, TargetID: &s2})

	var rbG1, rbT2, rbS2 int64
	var rbAll, rbS1, rbCustomIn, rbCustomOut int64
	_ = db.QueryRowContext(ctx, `INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed) VALUES ('rb-g1', '', 'echo 1', 'sh', 60, 5, 'group', $1, '[]'::jsonb, TRUE) RETURNING id`, g1).Scan(&rbG1)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed) VALUES ('rb-t2', '', 'echo 2', 'sh', 60, 5, 'tag', $1, '[]'::jsonb, TRUE) RETURNING id`, t2).Scan(&rbT2)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed) VALUES ('rb-s2', '', 'echo 3', 'sh', 60, 5, 'server', $1, '[]'::jsonb, TRUE) RETURNING id`, s2).Scan(&rbS2)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed) VALUES ('rb-all', '', 'echo all', 'sh', 60, 5, 'all', NULL, '[]'::jsonb, TRUE) RETURNING id`).Scan(&rbAll)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbooks (name, description, script, interpreter, timeout_seconds, max_concurrency, default_scope_type, default_scope_id, parameters, mcp_allowed) VALUES ('rb-s1', '', 'echo s1', 'sh', 60, 5, 'server', $1, '[]'::jsonb, TRUE) RETURNING id`, s1).Scan(&rbS1)
	var runAll, runG2, runT2, runS1, runS2, runCustIn, runCustOut int64
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-g1', 'echo 1', 'sh', 60, 5, 'all', NULL, 2, 'completed', 'admin', $2) RETURNING id`, rbG1, now).Scan(&runAll)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-g1', 'echo 1', 'sh', 60, 5, 'group', $3, 1, 'completed', 'admin', $2) RETURNING id`, rbG1, now, g2).Scan(&runG2)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-g1', 'echo 1', 'sh', 60, 5, 'tag', $3, 1, 'completed', 'admin', $2) RETURNING id`, rbG1, now, t2).Scan(&runT2)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-s1', 'echo s1', 'sh', 60, 5, 'server', $3, 1, 'completed', 'admin', $2) RETURNING id`, rbS1, now, s1).Scan(&runS1)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-s2', 'echo 3', 'sh', 60, 5, 'server', $3, 1, 'completed', 'admin', $2) RETURNING id`, rbS2, now, s2).Scan(&runS2)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-cust-in', 'echo ci', 'sh', 60, 5, 'custom', NULL, 1, 'completed', 'admin', $2) RETURNING id`, rbG1, now).Scan(&runCustIn)
	_ = db.QueryRowContext(ctx, `INSERT INTO runbook_runs (runbook_id, runbook_name, script_snapshot, interpreter, timeout_seconds, max_concurrency, scope_type, scope_id, target_count, status, triggered_by_username, started_at) VALUES ($1, 'rb-cust-out', 'echo co', 'sh', 60, 5, 'custom', NULL, 2, 'completed', 'admin', $2) RETURNING id`, rbG1, now).Scan(&runCustOut)
	_, _ = db.ExecContext(ctx, `INSERT INTO runbook_run_targets (run_id, server_id, server_name, status) VALUES ($1, $2, 's1', 'succeeded'), ($3, $2, 's1', 'succeeded'), ($3, $4, 's2', 'succeeded')`, runCustIn, s1, runCustOut, s2)
	_, _, _, _, _, _ = rbAll, rbCustomIn, rbCustomOut, runAll, runG2, runT2

	alertsSvc := alerts.NewService(alerts.ServiceOptions{DB: db, Audit: auditStore, Clock: clock})
	rbStub := &stubRunbooksProvider{
		byID: map[int64]runbooks.Runbook{
			rbG1: {ID: rbG1, Name: "rb-g1", DefaultScopeType: runbooks.ScopeGroup, DefaultScopeID: &g1, MCPAllowed: true},
		},
	}
	logsStub := &stubLogsProvider{err: logs.ErrTargetNotFound}
	triageStub := &stubTriageProvider{err: triage.ErrInvalidInput}

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 300,
		Clock:        clock,
		Logs:         logsStub,
		Triage:       triageStub,
		Snoozes:      alertsSvc,
		Maintenance:  maintSvc,
		Forensics:    forensicsCol,
		Runbooks:     rbStub,
	})

	scopedUser, _ := authStore.UserByID(ctx, scopedOp.ID)
	// HIGH-02 / T1: scoped operator cannot self-assign approval_mode=none on exec token.
	if _, err := svc.CreateToken(ctx, scopedUser.ToIdentity(), CreateTokenInput{
		Name: "op-illegal-none", ExpiresInDays: 7, ApprovalMode: approvals.ApprovalModeNone,
		Scopes: []string{ScopeRunbooksExecute},
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped operator CreateToken(none) err = %v, want ErrForbidden", err)
	}
	opRes, err := svc.CreateToken(ctx, scopedUser.ToIdentity(), CreateTokenInput{
		Name: "op-all", ExpiresInDays: 7,
		Scopes: []string{ScopeObservabilityRead, ScopeLogsRead, ScopeTriageRun, ScopeRunbooksExecute},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unrestricted admin explicitly grants approval_mode=none for edge-case testing.
	nonePolicy := approvals.ApprovalModeNone
	if _, err := svc.UpdateTokenPolicy(ctx, admin.ToIdentity(), opRes.TokenInfo.ID, UpdateTokenPolicyInput{
		ApprovalMode: &nonePolicy,
	}); err != nil {
		t.Fatal(err)
	}
	opAuth, _ := svc.AuthenticateToken(ctx, opRes.Token)

	adminRes, _ := svc.CreateToken(ctx, admin.ToIdentity(), CreateTokenInput{
		Name: "adm-all", ExpiresInDays: 7, ApprovalMode: approvals.ApprovalModeNone,
		Scopes: []string{ScopeObservabilityRead, ScopeLogsRead, ScopeTriageRun, ScopeAlertsManage, ScopeMaintenanceManage, ScopeRunbooksExecute},
	})
	adminAuth, _ := svc.AuthenticateToken(ctx, adminRes.Token)

	// Missing storage/network snapshots return available:false cleanly.
	if res, err := svc.CallTool(ctx, opAuth, "get_storage_health", json.RawMessage(`{"server_id":`+intStr(s1)+`}`), "127.0.0.1"); err != nil || res.(map[string]any)["available"] != false {
		t.Fatalf("missing storage snapshot = %v, %v", res, err)
	}
	if res, err := svc.CallTool(ctx, opAuth, "get_network_exposure", json.RawMessage(`{"server_id":`+intStr(s1)+`}`), "127.0.0.1"); err != nil || res.(map[string]any)["available"] != false {
		t.Fatalf("missing network snapshot = %v, %v", res, err)
	}
	// Uptime without UptimeProvider returns uptime:nil cleanly.
	if _, err := svc.CallTool(ctx, opAuth, "get_uptime_sla", json.RawMessage(`{"server_id":`+intStr(s1)+`}`), "127.0.0.1"); err != nil {
		t.Fatalf("get_uptime_sla nil provider: %v", err)
	}

	// Scoped list filtering across probes, alerts, maintenance, runbooks, executions.
	if _, err := svc.CallTool(ctx, opAuth, "list_probes", json.RawMessage(`{"status":"up","limit":10}`), "127.0.0.1"); err != nil {
		t.Fatalf("scoped list_probes: %v", err)
	}
	if _, err := svc.CallTool(ctx, opAuth, "list_alerts_and_incidents", json.RawMessage(`{"limit":10}`), "127.0.0.1"); err != nil {
		t.Fatalf("scoped list_alerts_and_incidents: %v", err)
	}
	mwList, err := svc.CallTool(ctx, opAuth, "list_maintenance_windows", json.RawMessage(`{"active_only":true}`), "127.0.0.1")
	if err != nil || mwList.(map[string]any)["total_returned"].(int) != 2 {
		t.Fatalf("scoped active maintenance windows = %v, err=%v (want 2: G1 & T1)", mwList, err)
	}
	if _, err := svc.CallTool(ctx, opAuth, "get_incident_forensics", json.RawMessage(`{"event_id":`+intStr(evS2)+`}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("out-of-scope forensics err = %v, want ErrNotFound", err)
	}
	// HIGH-08: Scoped list_runbooks and list_runbook_executions MUST hide all/out-of-scope server/custom rows.
	rbListRes, err := svc.CallTool(ctx, opAuth, "list_runbooks", json.RawMessage(`{"mcp_allowed_only":true}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("scoped list_runbooks: %v", err)
	}
	rbListItems := rbListRes.(map[string]any)["runbooks"].([]map[string]any)
	visibleRBs := map[int64]bool{}
	for _, it := range rbListItems {
		visibleRBs[it["id"].(int64)] = true
	}
	if !visibleRBs[rbG1] || !visibleRBs[rbS1] || visibleRBs[rbT2] || visibleRBs[rbS2] || visibleRBs[rbAll] {
		t.Fatalf("HIGH-08 scoped list_runbooks visible=%v, want only rbG1(%d) & rbS1(%d)", visibleRBs, rbG1, rbS1)
	}

	execListRes, err := svc.CallTool(ctx, opAuth, "list_runbook_executions", json.RawMessage(`{"limit":20}`), "127.0.0.1")
	if err != nil {
		t.Fatalf("scoped list_runbook_executions: %v", err)
	}
	execItems := execListRes.(map[string]any)["executions"].([]map[string]any)
	visibleExecs := map[int64]bool{}
	for _, it := range execItems {
		visibleExecs[it["id"].(int64)] = true
	}
	if !visibleExecs[runS1] || !visibleExecs[runCustIn] || visibleExecs[runS2] || visibleExecs[runCustOut] || visibleExecs[runAll] || visibleExecs[runG2] || visibleExecs[runT2] {
		t.Fatalf("HIGH-08 scoped list_runbook_executions visible=%v, want only runS1(%d) & runCustIn(%d)", visibleExecs, runS1, runCustIn)
	}

	// Input validation & error mapping branches on read and action tools.
	invalidCalls := []struct {
		tok  AuthenticatedToken
		tool string
		args string
		want error
	}{
		{adminAuth, "get_storage_health", `{}`, ErrInvalidInput},
		{adminAuth, "get_network_exposure", `{}`, ErrInvalidInput},
		{adminAuth, "list_probes", `{"status":"bad"}`, ErrInvalidInput},
		{adminAuth, "list_probes", `{"limit":999}`, ErrInvalidInput},
		{adminAuth, "get_watchlist", `{}`, ErrInvalidInput},
		{adminAuth, "get_uptime_sla", `{"server_id":1,"days":999}`, ErrInvalidInput},
		{adminAuth, "list_alerts_and_incidents", `{"limit":999}`, ErrInvalidInput},
		{adminAuth, "get_incident_forensics", `{"event_id":0}`, ErrInvalidInput},
		{adminAuth, "get_incident_forensics", `{"event_id":999999}`, ErrNotFound},
		{adminAuth, "list_runbook_executions", `{"limit":999}`, ErrInvalidInput},
		{adminAuth, "get_runtime_logs", `{"server_id":` + intStr(s1) + `,"source":"journald","lines":500}`, ErrInvalidInput},
		{adminAuth, "get_runtime_logs", `{"server_id":` + intStr(s1) + `,"source":"journald","lines":10}`, ErrNotFound},
		{adminAuth, "run_server_triage", `{"server_id":` + intStr(s1) + `,"window_hours":999}`, ErrInvalidInput},
		{adminAuth, "run_server_triage", `{"server_id":` + intStr(s1) + `,"window_hours":24}`, ErrInvalidInput},
		{adminAuth, "snooze_alert", `{"scope_type":"bad","target_id":1,"duration_minutes":10}`, ErrInvalidInput},
		{adminAuth, "snooze_alert", `{"scope_type":"group","target_id":` + intStr(g1) + `,"duration_minutes":0}`, ErrInvalidInput},
		{adminAuth, "unsnooze_alert", `{"snooze_id":0}`, ErrInvalidInput},
		{adminAuth, "unsnooze_alert", `{"snooze_id":999999}`, ErrNotFound},
		{adminAuth, "update_incident_postmortem", `{"event_id":0}`, ErrInvalidInput},
		{adminAuth, "update_incident_postmortem", `{"event_id":999999}`, ErrNotFound},
		{adminAuth, "create_maintenance_window", `{"name":"x","schedule_type":"one_time","starts_at":"bad","target_type":"all"}`, ErrInvalidInput},
		{adminAuth, "update_maintenance_window", `{"window_id":0,"name":"x","schedule_type":"one_time","target_type":"all"}`, ErrInvalidInput},
		{adminAuth, "delete_maintenance_window", `{"window_id":0}`, ErrInvalidInput},
		{adminAuth, "delete_maintenance_window", `{"window_id":999999}`, ErrNotFound},
		{opAuth, "execute_runbook", `{"runbook_id":0}`, ErrInvalidInput},
		{opAuth, "execute_runbook", `{"runbook_id":999999}`, ErrNotFound},
		{opAuth, "execute_runbook", `{"runbook_id":` + intStr(rbG1) + `,"scope_type":"group","scope_id":` + intStr(g2) + `}`, ErrForbidden},
		{opAuth, "execute_runbook", `{"runbook_id":` + intStr(rbG1) + `,"scope_type":"tag","scope_id":` + intStr(t2) + `}`, ErrForbidden},
		{opAuth, "execute_runbook", `{"runbook_id":` + intStr(rbG1) + `,"scope_type":"server","scope_id":` + intStr(s2) + `}`, ErrForbidden},
		{opAuth, "execute_runbook", `{"runbook_id":` + intStr(rbG1) + `,"scope_type":"custom","server_ids":[]}`, ErrInvalidInput},
		{opAuth, "execute_runbook", `{"runbook_id":` + intStr(rbG1) + `,"scope_type":"custom","server_ids":[` + intStr(s2) + `]}`, ErrForbidden},
	}
	for _, ic := range invalidCalls {
		if _, err := svc.CallTool(ctx, ic.tok, ic.tool, json.RawMessage(ic.args), "127.0.0.1"); !errors.Is(err, ic.want) {
			t.Errorf("CallTool(%s, %s) err = %v, want %v", ic.tool, ic.args, err, ic.want)
		}
	}

	// Group snooze + unsnooze happy path, and delete maintenance window happy path.
	if snzRes, err := svc.CallTool(ctx, adminAuth, "snooze_alert", json.RawMessage(`{"scope_type":"group","target_id":`+intStr(g1)+`,"duration_minutes":15}`), "127.0.0.1"); err != nil {
		t.Fatalf("group snooze failed: %v", err)
	} else {
		snz := snzRes.(map[string]any)["snooze"].(alerts.AlertSnooze)
		if _, err := svc.CallTool(ctx, adminAuth, "unsnooze_alert", json.RawMessage(`{"snooze_id":`+intStr(snz.ID)+`}`), "127.0.0.1"); err != nil {
			t.Fatalf("group unsnooze failed: %v", err)
		}
	}
	if _, err := svc.CallTool(ctx, adminAuth, "delete_maintenance_window", json.RawMessage(`{"window_id":`+intStr(mwS2.ID)+`}`), "127.0.0.1"); err != nil {
		t.Fatalf("delete mwS2 failed: %v", err)
	}
	// Scoped custom runbook execution on allowed server s1 succeeds.
	if _, err := svc.CallTool(ctx, opAuth, "execute_runbook", json.RawMessage(`{"runbook_id":`+intStr(rbG1)+`,"scope_type":"custom","server_ids":[`+intStr(s1)+`]}`), "127.0.0.1"); err != nil {
		t.Fatalf("scoped custom execute_runbook s1 failed: %v", err)
	}

	// Nil-provider graceful handling and helper branch coverage.
	nilSvc := NewService(Options{DB: db, AuthStore: authStore, Audit: auditStore, Enabled: true, RateLimitRPM: 300, Clock: clock})
	if res, err := nilSvc.CallTool(ctx, adminAuth, "list_maintenance_windows", json.RawMessage(`{}`), "127.0.0.1"); err != nil || res.(map[string]any)["total_returned"].(int) != 0 {
		t.Fatalf("nil maintenance list = %v, %v", res, err)
	}
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"get_incident_forensics", `{"event_id":1}`},
		{"get_runtime_logs", `{"server_id":` + intStr(s1) + `,"source":"journald"}`},
		{"run_server_triage", `{"server_id":` + intStr(s1) + `}`},
		{"snooze_alert", `{"scope_type":"server","target_id":` + intStr(s1) + `,"duration_minutes":10}`},
		{"unsnooze_alert", `{"snooze_id":1}`},
		{"update_incident_postmortem", `{"event_id":1,"status":"draft"}`},
		{"create_maintenance_window", `{"name":"x","schedule_type":"one_time","target_type":"all"}`},
		{"update_maintenance_window", `{"window_id":1,"name":"x","schedule_type":"one_time","target_type":"all"}`},
		{"delete_maintenance_window", `{"window_id":1}`},
		{"execute_runbook", `{"runbook_id":1}`},
	} {
		if _, err := nilSvc.CallTool(ctx, adminAuth, tc.tool, json.RawMessage(tc.args), "127.0.0.1"); err == nil {
			t.Errorf("nilSvc CallTool(%s) expected error", tc.tool)
		}
	}
	// canAccessMaintenanceTarget edge branches.
	emptyFilter := auth.AccessScopeFilter{Unrestricted: false}
	if svc.canAccessMaintenanceTarget(ctx, emptyFilter, maintenance.TargetTypeServer, &s1) {
		t.Error("empty filter should deny")
	}
	nonEmptyFilter := auth.AccessScopeFilter{Unrestricted: false, GroupIDs: []int64{g1}}
	if svc.canAccessMaintenanceTarget(ctx, nonEmptyFilter, maintenance.TargetTypeServer, nil) {
		t.Error("nil server target should deny")
	}
	if svc.canAccessMaintenanceTarget(ctx, nonEmptyFilter, "unknown_type", &s1) {
		t.Error("unknown target type should deny")
	}
	// parseMaintenanceUpsertArgs explicit flags + bad ends_at.
	fVal := false
	badEnd := "not-a-date"
	if _, err := parseMaintenanceUpsertArgs(maintenanceUpsertArgs{Enabled: &fVal, SuppressAlerts: &fVal, ExcludeFromSLA: &fVal, EndsAt: &badEnd}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad ends_at err = %v, want ErrInvalidInput", err)
	}
	// Unknown field rejection across v2 tools.
	for _, tool := range []string{
		"get_storage_health", "get_network_exposure", "list_probes", "get_watchlist",
		"get_uptime_sla", "list_alerts_and_incidents", "list_maintenance_windows",
		"get_incident_forensics", "list_runbooks", "list_runbook_executions",
		"get_runtime_logs", "run_server_triage", "snooze_alert", "unsnooze_alert",
		"update_incident_postmortem", "create_maintenance_window",
		"update_maintenance_window", "delete_maintenance_window", "execute_runbook",
	} {
		if _, err := svc.CallTool(ctx, adminAuth, tool, json.RawMessage(`{"unknown_field":1}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("CallTool(%s, unknown_field) err = %v, want ErrInvalidInput", tool, err)
		}
	}

	// Additional provider error-mapping branches (logs.ErrInvalidParams, triage.ErrAuditUnavailable,
	// snooze ErrSnoozeNotFound, postmortem ErrInvalidInput, maintenance ErrNotFound on update).
	logsStub.err = logs.ErrInvalidParams
	if _, err := svc.CallTool(ctx, adminAuth, "get_runtime_logs", json.RawMessage(`{"server_id":`+intStr(s1)+`,"source":"journald"}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("logs ErrInvalidParams = %v", err)
	}
	triageStub.err = triage.ErrAuditUnavailable
	if _, err := svc.CallTool(ctx, adminAuth, "run_server_triage", json.RawMessage(`{"server_id":`+intStr(s1)+`}`), "127.0.0.1"); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("triage ErrAuditUnavailable = %v", err)
	}
	if _, err := svc.CallTool(ctx, adminAuth, "snooze_alert", json.RawMessage(`{"scope_type":"group","target_id":999999,"duration_minutes":10}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("snooze missing group = %v", err)
	}
	if _, err := svc.CallTool(ctx, adminAuth, "update_incident_postmortem", json.RawMessage(`{"event_id":`+intStr(evS2)+`,"status":"invalid_status"}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("postmortem invalid status = %v", err)
	}
	if _, err := svc.CallTool(ctx, adminAuth, "update_maintenance_window", json.RawMessage(`{"window_id":999999,"name":"x","schedule_type":"one_time","starts_at":"`+now.Add(time.Hour).Format(time.RFC3339)+`","ends_at":"`+now.Add(2*time.Hour).Format(time.RFC3339)+`","target_type":"all"}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing maintenance window = %v", err)
	}
	if _, err := svc.CallTool(ctx, adminAuth, "create_maintenance_window", json.RawMessage(`{"name":"","schedule_type":"one_time","target_type":"all"}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("create invalid maintenance window = %v", err)
	}
	if _, err := svc.CallTool(ctx, opAuth, "list_probes", json.RawMessage(`{"server_id":`+intStr(s2)+`}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("list_probes out-of-scope server = %v", err)
	}
	if _, err := svc.CallTool(ctx, opAuth, "list_alerts_and_incidents", json.RawMessage(`{"server_id":`+intStr(s2)+`}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("list_alerts out-of-scope server = %v", err)
	}
}

func intStr(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
