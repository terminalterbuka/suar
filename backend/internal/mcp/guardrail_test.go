package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/forensics"
	"suar/internal/maintenance"
	"suar/internal/runbooks"
	"suar/internal/triage"
	"suar/internal/vault"
)

type stubSnoozeProvider struct {
	nextID  int64
	created []alerts.AlertSnooze
}

func (s *stubSnoozeProvider) CreateSnooze(_ context.Context, in alerts.CreateSnoozeInput) (alerts.AlertSnooze, error) {
	s.nextID++
	snz := alerts.AlertSnooze{
		ID:        s.nextID,
		ScopeType: in.ScopeType,
		TargetID:  in.TargetID,
		Reason:    in.Reason,
	}
	s.created = append(s.created, snz)
	return snz, nil
}

func (s *stubSnoozeProvider) GetSnooze(_ context.Context, id int64) (alerts.AlertSnooze, error) {
	for _, snz := range s.created {
		if snz.ID == id {
			return snz, nil
		}
	}
	return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
}

func (s *stubSnoozeProvider) ClearSnooze(_ context.Context, id int64, _ *int64) (alerts.AlertSnooze, error) {
	for _, snz := range s.created {
		if snz.ID == id {
			return snz, nil
		}
	}
	return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
}

type stubRunbooksGuardrailProvider struct {
	rbs      map[int64]runbooks.Runbook
	executed []int64
	reqs     []runbooks.ExecuteRequest
}

func (s *stubRunbooksGuardrailProvider) Get(_ context.Context, id int64) (runbooks.Runbook, error) {
	rb, ok := s.rbs[id]
	if !ok {
		return runbooks.Runbook{}, runbooks.ErrNotFound
	}
	return rb, nil
}

func (s *stubRunbooksGuardrailProvider) Execute(_ context.Context, _ runbooks.Actor, runbookID int64, req runbooks.ExecuteRequest) (runbooks.RunDetail, error) {
	s.executed = append(s.executed, runbookID)
	s.reqs = append(s.reqs, req)
	return runbooks.RunDetail{
		Run: runbooks.RunbookRun{
			ID:          700 + int64(len(s.executed)),
			Status:      runbooks.RunStatusRunning,
			TargetCount: len(req.ServerIDs),
		},
	}, nil
}

func TestMCPGuardrailDefaultsBlastRadiusApprovalAndIsolation(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	approvalsStore := approvals.NewStore(db)

	adminHash, _ := auth.HashPassword("admin-secret-123")
	admin, err := authStore.CreateUser(ctx, auth.User{
		Username: "mcp-guard-admin", PasswordHash: adminHash, Role: auth.RoleAdmin,
		AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	var s1, s2, s3 int64
	for i, dst := range []*int64{&s1, &s2, &s3} {
		if err := db.QueryRowContext(ctx, `
			INSERT INTO servers (name, hostname, port, username, auth_method)
			VALUES ($1, $2, 22, 'ops', 'ssh_key') RETURNING id`,
			"srv-"+string(rune('a'+i)), "10.77.0."+string(rune('1'+i)),
		).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}

	snzStub := &stubSnoozeProvider{}
	rbStub := &stubRunbooksGuardrailProvider{
		rbs: map[int64]runbooks.Runbook{
			10: {ID: 10, Name: "Safe Restart", Script: "echo ok", DefaultScopeType: runbooks.ScopeAll, MCPAllowed: true},
		},
	}

	var notified []approvals.ApprovalRequest
	testCipher := vault.New(bytes.Repeat([]byte{0x42}, 32))
	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Snoozes:      snzStub,
		Runbooks:     rbStub,
		Approvals:    approvalsStore,
		Cipher:       testCipher,
		OnApprovalRequested: func(_ context.Context, req approvals.ApprovalRequest) {
			notified = append(notified, req)
		},
	})

	// 1. Token creation defaults: read-only -> none; write/exec -> mutating_only; max_blast_radius -> 5.
	roTok, err := svc.CreateToken(ctx, admin.ToIdentity(), CreateTokenInput{
		Name: "ro-tok", ExpiresInDays: 7, Scopes: []string{ScopeObservabilityRead},
	})
	if err != nil {
		t.Fatalf("CreateToken ro: %v", err)
	}
	if roTok.TokenInfo.ApprovalMode != approvals.ApprovalModeNone || roTok.TokenInfo.MaxBlastRadius != approvals.DefaultMaxBlastRadius {
		t.Fatalf("ro token defaults = (%q, %d), want (none, 5)", roTok.TokenInfo.ApprovalMode, roTok.TokenInfo.MaxBlastRadius)
	}

	mutTok, err := svc.CreateToken(ctx, admin.ToIdentity(), CreateTokenInput{
		Name: "mut-tok", ExpiresInDays: 7,
		Scopes: []string{ScopeObservabilityRead, ScopeAlertsManage, ScopeRunbooksExecute},
	})
	if err != nil {
		t.Fatalf("CreateToken mut: %v", err)
	}
	if mutTok.TokenInfo.ApprovalMode != approvals.ApprovalModeMutatingOnly || mutTok.TokenInfo.MaxBlastRadius != 5 {
		t.Fatalf("mut token defaults = (%q, %d), want (mutating_only, 5)", mutTok.TokenInfo.ApprovalMode, mutTok.TokenInfo.MaxBlastRadius)
	}

	// UpdateTokenPolicy shrinks blast radius to 2.
	two := 2
	updatedTok, err := svc.UpdateTokenPolicy(ctx, admin.ToIdentity(), mutTok.TokenInfo.ID, UpdateTokenPolicyInput{
		MaxBlastRadius: &two,
	})
	if err != nil || updatedTok.MaxBlastRadius != 2 {
		t.Fatalf("UpdateTokenPolicy = (%+v, %v)", updatedTok, err)
	}

	mutAuth, err := svc.AuthenticateToken(ctx, mutTok.Token)
	if err != nil {
		t.Fatal(err)
	}
	roAuth, err := svc.AuthenticateToken(ctx, roTok.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Blast radius exceeded: 3 servers > max_blast_radius(2) -> blast_radius_exceeded!
	blastArgs, _ := json.Marshal(map[string]any{
		"runbook_id": 10,
		"scope_type": "custom",
		"server_ids": []int64{s1, s2, s3},
	})
	if _, err := svc.CallTool(ctx, mutAuth, "execute_runbook", blastArgs, "127.0.0.1"); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "blast_radius_exceeded") {
		t.Fatalf("blast radius err = %v, want blast_radius_exceeded ErrForbidden", err)
	}

	// 3. Mutating tool within blast radius -> queued for approval (pending_approval), requester_user_id == nil!
	snoozeArgs, _ := json.Marshal(map[string]any{
		"scope_type":       "server",
		"target_id":        s1,
		"duration_minutes": 30,
		"reason":           "Planned agent maintenance",
	})
	resAny, err := svc.CallTool(ctx, mutAuth, "snooze_alert", snoozeArgs, "127.0.0.1")
	if err != nil {
		t.Fatalf("snooze_alert pending approval failed: %v", err)
	}
	resMap := resAny.(map[string]any)
	if resMap["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval, got %+v", resMap)
	}
	reqID := resMap["request_id"].(int64)
	if !strings.Contains(resMap["review_url"].(string), "/security?tab=approvals&request=") {
		t.Fatalf("unexpected review_url: %v", resMap["review_url"])
	}
	if len(snzStub.created) != 0 {
		t.Fatal("snooze_alert must not execute before human approval")
	}
	if len(notified) != 1 || notified[0].ID != reqID {
		t.Fatalf("expected OnApprovalRequested callback for id=%d, got %+v", reqID, notified)
	}

	storedReq, err := approvalsStore.GetRequest(ctx, reqID)
	if err != nil {
		t.Fatal(err)
	}
	if storedReq.RequesterUserID != nil || storedReq.RequesterMCPTokenID == nil || *storedReq.RequesterMCPTokenID != mutTok.TokenInfo.ID {
		t.Fatalf("mcp approval requester mismatch: user=%v token=%v", storedReq.RequesterUserID, storedReq.RequesterMCPTokenID)
	}
	// HIGH-06 / T2: raw_arguments_json must NEVER be present in PayloadSummary; ciphertext must be in payload_enc.
	if _, hasRaw := storedReq.PayloadSummary["raw_arguments_json"]; hasRaw {
		t.Fatalf("PayloadSummary leaked raw_arguments_json: %+v", storedReq.PayloadSummary)
	}
	if storedReq.PayloadEnc == "" {
		t.Fatal("expected encrypted payload_enc to be stored while pending")
	}

	// 4. get_approval_status: owning token sees pending; other token gets ErrNotFound!
	statusArgs, _ := json.Marshal(map[string]any{"request_id": reqID})
	stAny, err := svc.CallTool(ctx, mutAuth, "get_approval_status", statusArgs, "127.0.0.1")
	if err != nil {
		t.Fatalf("get_approval_status owner: %v", err)
	}
	if stAny.(map[string]any)["status"] != approvals.StatusPending {
		t.Fatalf("expected pending status, got %+v", stAny)
	}
	if _, err := svc.CallTool(ctx, roAuth, "get_approval_status", statusArgs, "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-token get_approval_status err = %v, want ErrNotFound", err)
	}

	// 5. Anti-TOCTOU check on ExecuteApprovedAction & happy-path execution after approval.
	tampered := storedReq
	tampered.PayloadDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, err := svc.ExecuteApprovedAction(ctx, tampered); !errors.Is(err, approvals.ErrPayloadModified) {
		t.Fatalf("tampered digest err = %v, want ErrPayloadModified", err)
	}

	// Solo admin can approve their own AI agent's request (since requester_user_id is nil).
	approved, err := approvalsStore.ApproveRequest(ctx, reqID, admin.ID, "looks safe", storedReq.PayloadDigest, "")
	if err != nil {
		t.Fatalf("ApproveRequest mcp_action: %v", err)
	}
	// DB payload_enc must be cleared on approve; pass captured ciphertext copy for post-commit execution.
	var encAfterApprove sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT payload_enc FROM approval_requests WHERE id = $1`, reqID).Scan(&encAfterApprove); err != nil {
		t.Fatal(err)
	}
	if encAfterApprove.Valid {
		t.Fatalf("expected DB payload_enc to be NULL after approve, got %q", encAfterApprove.String)
	}
	execCopy := approved
	execCopy.PayloadEnc = storedReq.PayloadEnc
	refID, summary, err := svc.ExecuteApprovedAction(ctx, execCopy)
	if err != nil {
		t.Fatalf("ExecuteApprovedAction: %v", err)
	}
	if refID != "snooze:1" || len(snzStub.created) != 1 {
		t.Fatalf("unexpected execution outcome ref=%q created=%d", refID, len(snzStub.created))
	}
	// T3: ExecuteApprovedAction must record audit.ActionMCPToolCall.
	var mcpAuditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = $1 AND outcome = $2`, audit.ActionMCPToolCall, audit.OutcomeSuccess).Scan(&mcpAuditCount); err != nil {
		t.Fatal(err)
	}
	if mcpAuditCount == 0 {
		t.Fatal("expected audit.ActionMCPToolCall event recorded for ExecuteApprovedAction")
	}
	// T7: UpdateTokenPolicy must record audit.ActionMCPTokenPolicyUpdate (not ActionMCPTokenCreate).
	var policyAuditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = $1`, audit.ActionMCPTokenPolicyUpdate).Scan(&policyAuditCount); err != nil {
		t.Fatal(err)
	}
	if policyAuditCount != 1 {
		t.Fatalf("expected 1 audit.ActionMCPTokenPolicyUpdate event, got %d", policyAuditCount)
	}
	if _, err := approvalsStore.RecordExecutionOutcome(ctx, reqID, refID, summary); err != nil {
		t.Fatal(err)
	}

	stAfterAny, err := svc.CallTool(ctx, mutAuth, "get_approval_status", statusArgs, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	stAfter := stAfterAny.(map[string]any)
	if stAfter["status"] != approvals.StatusApproved || stAfter["execution_ref_id"] != "snooze:1" {
		t.Fatalf("get_approval_status after approve = %+v", stAfter)
	}
}

type stubTriageGuardrailProvider struct{}

func (stubTriageGuardrailProvider) RunServerTriage(_ context.Context, _ *int64, serverID int64, _ string, _ *int64, _ triage.RunServerRequest) (triage.TriageRun, error) {
	return triage.TriageRun{ID: 1, ServerID: serverID}, nil
}

type stubForensicsGuardrailProvider struct {
	events map[int64]forensics.AlertEvent
}

func (s *stubForensicsGuardrailProvider) GetEvent(_ context.Context, id int64) (forensics.AlertEvent, error) {
	ev, ok := s.events[id]
	if !ok {
		return forensics.AlertEvent{}, forensics.ErrNotFound
	}
	return ev, nil
}
func (s *stubForensicsGuardrailProvider) GetSnapshotByEventID(context.Context, int64) (forensics.Snapshot, error) {
	return forensics.Snapshot{}, forensics.ErrNotFound
}
func (s *stubForensicsGuardrailProvider) GetPostmortemByEventID(context.Context, int64) (forensics.Postmortem, error) {
	return forensics.Postmortem{}, forensics.ErrNotFound
}
func (s *stubForensicsGuardrailProvider) UpsertPostmortem(_ context.Context, eventID, serverID int64, _ *int64, _ forensics.UpsertPostmortemInput) (forensics.Postmortem, error) {
	return forensics.Postmortem{EventID: eventID, ServerID: serverID}, nil
}

type stubMaintenanceGuardrailProvider struct {
	windows map[int64]maintenance.WindowView
}

func (s *stubMaintenanceGuardrailProvider) List(context.Context) ([]maintenance.WindowView, error) {
	return nil, nil
}
func (s *stubMaintenanceGuardrailProvider) Get(_ context.Context, id int64) (maintenance.WindowView, error) {
	w, ok := s.windows[id]
	if !ok {
		return maintenance.WindowView{}, maintenance.ErrNotFound
	}
	return w, nil
}
func (s *stubMaintenanceGuardrailProvider) Create(_ context.Context, _ *int64, in maintenance.UpsertInput) (maintenance.WindowView, error) {
	return maintenance.WindowView{ID: 88, Name: in.Name, TargetType: in.TargetType, TargetID: in.TargetID}, nil
}
func (s *stubMaintenanceGuardrailProvider) Update(_ context.Context, _ *int64, id int64, in maintenance.UpsertInput) (maintenance.WindowView, error) {
	return maintenance.WindowView{ID: id, Name: in.Name, TargetType: in.TargetType, TargetID: in.TargetID}, nil
}
func (s *stubMaintenanceGuardrailProvider) Delete(context.Context, *int64, int64) error { return nil }

func TestMCPGuardrailClassificationScopesAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	approvalsStore := approvals.NewStore(db)

	adminHash, _ := auth.HashPassword("admin-secret-123")
	admin, err := authStore.CreateUser(ctx, auth.User{
		Username: "mcp-edge-admin", PasswordHash: adminHash, Role: auth.RoleAdmin,
		AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	opHash, _ := auth.HashPassword("op-secret-123")
	scopedOp, err := authStore.CreateUser(ctx, auth.User{
		Username: "mcp-edge-op", PasswordHash: opHash, Role: auth.RoleOperator,
		AccessScope: auth.AccessScopeRestricted, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	var s1, grpID, tagID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method) VALUES ('edge-1','10.78.0.1',22,'ops','ssh_key') RETURNING id`).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('grp-a','grp-a',NOW(),NOW()) RETURNING id`).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, s1, grpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key, created_at) VALUES ('tag-a','tag-a',NOW()) RETURNING id`).Scan(&tagID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, s1, tagID); err != nil {
		t.Fatal(err)
	}

	snzStub := &stubSnoozeProvider{
		created: []alerts.AlertSnooze{
			{ID: 1, ScopeType: alerts.SnoozeScopeServer, TargetID: s1},
			{ID: 2, ScopeType: alerts.SnoozeScopeGroup, TargetID: grpID},
		},
	}
	forensicsStub := &stubForensicsGuardrailProvider{
		events: map[int64]forensics.AlertEvent{50: {ID: 50, ServerID: s1}},
	}
	maintStub := &stubMaintenanceGuardrailProvider{
		windows: map[int64]maintenance.WindowView{
			70: {ID: 70, Name: "Patch Window", TargetType: "group", TargetID: &grpID},
		},
	}
	rbStub := &stubRunbooksGuardrailProvider{
		rbs: map[int64]runbooks.Runbook{
			10: {
				ID: 10, Name: "Secret RB", Script: "echo ok", DefaultScopeType: runbooks.ScopeServer, DefaultScopeID: &s1,
				MCPAllowed: true, Parameters: []runbooks.ParameterDef{{Name: "api_secret", Secret: true}},
			},
			11: {ID: 11, Name: "Disallowed RB", Script: "echo no", DefaultScopeType: runbooks.ScopeServer, DefaultScopeID: &s1, MCPAllowed: false},
		},
	}

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 120,
		Triage:       stubTriageGuardrailProvider{},
		Snoozes:      snzStub,
		Forensics:    forensicsStub,
		Maintenance:  maintStub,
		Runbooks:     rbStub,
		Approvals:    approvalsStore,
		Cipher:       vault.New(bytes.Repeat([]byte{0x55}, 32)),
	})

	allExecTok, err := svc.CreateToken(ctx, admin.ToIdentity(), CreateTokenInput{
		Name: "all-exec-tok", ExpiresInDays: 7,
		Scopes:       []string{ScopeObservabilityRead, ScopeTriageRun, ScopeAlertsManage, ScopeMaintenanceManage, ScopeRunbooksExecute},
		ApprovalMode: approvals.ApprovalModeAllExec,
	})
	if err != nil {
		t.Fatalf("CreateToken all_exec: %v", err)
	}
	allExecAuth, err := svc.AuthenticateToken(ctx, allExecTok.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 1. run_server_triage under all_exec queues pending_approval; invalid server_id fails.
	triageArgs, _ := json.Marshal(map[string]any{"server_id": s1})
	if res, err := svc.CallTool(ctx, allExecAuth, "run_server_triage", triageArgs, "127.0.0.1"); err != nil || res.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("run_server_triage all_exec = (%v, %v)", res, err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "run_server_triage", json.RawMessage(`{"server_id":0}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("run_server_triage bad id err = %v, want ErrInvalidInput", err)
	}

	// 2. snooze_alert group scope + invalid inputs.
	grpSnooze, _ := json.Marshal(map[string]any{"scope_type": "group", "target_id": grpID, "duration_minutes": 10})
	if res, err := svc.CallTool(ctx, allExecAuth, "snooze_alert", grpSnooze, "127.0.0.1"); err != nil || res.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("snooze_alert group = (%v, %v)", res, err)
	}
	for _, bad := range []string{
		`{"scope_type":"bad","target_id":1,"duration_minutes":10}`,
		`{"scope_type":"server","target_id":0,"duration_minutes":10}`,
		`{"scope_type":"server","target_id":1,"duration_minutes":0}`,
	} {
		if _, err := svc.CallTool(ctx, allExecAuth, "snooze_alert", json.RawMessage(bad), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("snooze_alert %s err = %v, want ErrInvalidInput", bad, err)
		}
	}

	// 3. unsnooze_alert (server, group, not found, invalid id).
	for _, sid := range []int64{1, 2} {
		args, _ := json.Marshal(map[string]any{"snooze_id": sid})
		if res, err := svc.CallTool(ctx, allExecAuth, "unsnooze_alert", args, "127.0.0.1"); err != nil || res.(map[string]any)["status"] != "pending_approval" {
			t.Fatalf("unsnooze_alert %d = (%v, %v)", sid, res, err)
		}
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "unsnooze_alert", json.RawMessage(`{"snooze_id":0}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unsnooze_alert 0 = %v, want ErrInvalidInput", err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "unsnooze_alert", json.RawMessage(`{"snooze_id":999}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unsnooze_alert 999 = %v, want ErrNotFound", err)
	}

	// 4. update_incident_postmortem (valid, not found, invalid id).
	if res, err := svc.CallTool(ctx, allExecAuth, "update_incident_postmortem", json.RawMessage(`{"event_id":50,"summary":"Root cause found"}`), "127.0.0.1"); err != nil || res.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("update_incident_postmortem = (%v, %v)", res, err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "update_incident_postmortem", json.RawMessage(`{"event_id":0}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("update_incident_postmortem 0 = %v", err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "update_incident_postmortem", json.RawMessage(`{"event_id":999}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update_incident_postmortem 999 = %v", err)
	}

	// 5. create/update/delete maintenance window (tag, all, delete existing, invalid ids).
	startAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	endAt := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	createMaint, _ := json.Marshal(map[string]any{
		"name": "Tag Maint", "schedule_type": "one_time", "target_type": "tag", "target_id": tagID,
		"starts_at": startAt, "ends_at": endAt,
	})
	if res, err := svc.CallTool(ctx, allExecAuth, "create_maintenance_window", createMaint, "127.0.0.1"); err != nil || res.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("create_maintenance_window tag = (%v, %v)", res, err)
	}
	updateMaintBad, _ := json.Marshal(map[string]any{
		"window_id": 0, "name": "Bad", "schedule_type": "one_time", "target_type": "all",
		"starts_at": startAt, "ends_at": endAt,
	})
	if _, err := svc.CallTool(ctx, allExecAuth, "update_maintenance_window", updateMaintBad, "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("update_maintenance_window 0 = %v", err)
	}
	if res, err := svc.CallTool(ctx, allExecAuth, "delete_maintenance_window", json.RawMessage(`{"window_id":70}`), "127.0.0.1"); err != nil || res.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("delete_maintenance_window = (%v, %v)", res, err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "delete_maintenance_window", json.RawMessage(`{"window_id":0}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("delete_maintenance_window 0 = %v", err)
	}

	// 6. execute_runbook: secret parameter redaction, default scope fallback, mcp_not_allowed, not found, invalid id.
	rbSecretArgs, _ := json.Marshal(map[string]any{
		"runbook_id": 10,
		"parameters": map[string]any{"api_secret": "super-secret-value"},
	})
	rbRes, err := svc.CallTool(ctx, allExecAuth, "execute_runbook", rbSecretArgs, "127.0.0.1")
	if err != nil {
		t.Fatalf("execute_runbook secret: %v", err)
	}
	storedRBReq, err := approvalsStore.GetRequest(ctx, rbRes.(map[string]any)["request_id"].(int64))
	if err != nil {
		t.Fatal(err)
	}
	argsMap := storedRBReq.PayloadSummary["arguments"].(map[string]any)
	paramsMap := argsMap["parameters"].(map[string]any)
	if paramsMap["api_secret"] != runbooks.RedactedParamValue {
		t.Fatalf("expected secret runbook param redacted, got %v", paramsMap["api_secret"])
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "execute_runbook", json.RawMessage(`{"runbook_id":11}`), "127.0.0.1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("mcp_not_allowed err = %v, want ErrForbidden", err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "execute_runbook", json.RawMessage(`{"runbook_id":999}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing runbook err = %v, want ErrNotFound", err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "execute_runbook", json.RawMessage(`{"runbook_id":0}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid runbook_id err = %v, want ErrInvalidInput", err)
	}

	// 7. get_approval_status invalid id & not found.
	if _, err := svc.CallTool(ctx, allExecAuth, "get_approval_status", json.RawMessage(`{"request_id":0}`), "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("get_approval_status 0 = %v", err)
	}
	if _, err := svc.CallTool(ctx, allExecAuth, "get_approval_status", json.RawMessage(`{"request_id":999999}`), "127.0.0.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get_approval_status 999999 = %v", err)
	}

	// 8. resolveTargetServersForScope edge cases (scoped user vs unrestricted, server/group/tag/custom/all/invalid).
	scopedFilter := auth.AccessScopeFilter{Unrestricted: false, GroupIDs: []int64{grpID}, TagIDs: []int64{tagID}}
	if ids, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "server", &s1, nil); err != nil || len(ids) != 1 {
		t.Fatalf("resolve server scoped = (%v, %v)", ids, err)
	}
	if ids, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "custom", nil, []int64{s1}); err != nil || len(ids) != 1 {
		t.Fatalf("resolve custom scoped = (%v, %v)", ids, err)
	}
	if _, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "all", nil, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("resolve all scoped = %v, want ErrForbidden", err)
	}
	if _, _, err := svc.resolveTargetServersForScope(ctx, auth.AccessScopeFilter{Unrestricted: true}, "all", nil, nil); err != nil {
		t.Fatalf("resolve all unrestricted = %v", err)
	}
	if _, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "invalid", nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("resolve invalid = %v", err)
	}
	otherID := int64(9999)
	if _, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "group", &otherID, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("resolve forbidden group = %v", err)
	}
	if _, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "tag", &otherID, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("resolve forbidden tag = %v", err)
	}
	if _, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "server", nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("resolve nil server = %v", err)
	}
	if _, _, err := svc.resolveTargetServersForScope(ctx, scopedFilter, "custom", nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("resolve empty custom = %v", err)
	}
	if ids, _, err := svc.resolveAllServers(ctx, scopedFilter); err != nil || len(ids) != 1 {
		t.Fatalf("resolveAllServers scoped = (%v, %v)", ids, err)
	}

	// 9. VerifyApprovedActionDigest & ExecuteApprovedAction error branches (wrong kind, empty tool, missing token, revoked token).
	if _, err := svc.VerifyApprovedActionDigest(ctx, approvals.ApprovalRequest{Kind: approvals.KindJITAccess}); !errors.Is(err, approvals.ErrInvalidInput) {
		t.Fatalf("wrong kind verify = %v", err)
	}
	if _, err := svc.VerifyApprovedActionDigest(ctx, approvals.ApprovalRequest{Kind: approvals.KindMCPAction, PayloadSummary: map[string]any{}}); !errors.Is(err, approvals.ErrPayloadModified) {
		t.Fatalf("empty tool verify = %v", err)
	}
	if err := svc.RevokeToken(ctx, admin.ToIdentity(), allExecTok.TokenInfo.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ExecuteApprovedAction(ctx, storedRBReq); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ExecuteApprovedAction revoked token = %v, want ErrUnauthorized", err)
	}

	// 10. Pure helper unit tests: summarizeMCPExecutionResult, canonicalizeRawJSON, sanitizeArgumentsMap, firstServerIDPtr.
	if ref, sum := summarizeMCPExecutionResult("execute_runbook", map[string]any{
		"execution": runbooks.RunDetail{Run: runbooks.RunbookRun{ID: 44, Status: runbooks.RunStatusRunning, TargetCount: 2}},
	}); ref != "runbook_run:44" || sum["run_id"] != int64(44) {
		t.Fatalf("summarize runbook = (%q, %v)", ref, sum)
	}
	if ref, _ := summarizeMCPExecutionResult("create_maintenance_window", map[string]any{
		"window": maintenance.WindowView{ID: 55},
	}); ref != "maintenance_window:55" {
		t.Fatalf("summarize window = %q", ref)
	}
	if ref, sum := summarizeMCPExecutionResult("delete_maintenance_window", map[string]any{
		"window_id": int64(56),
	}); ref != "maintenance_window:56" || sum["deleted"] != true {
		t.Fatalf("summarize delete window = (%q, %v)", ref, sum)
	}
	if ref, _ := summarizeMCPExecutionResult("other", "plain"); ref != "mcp:other" {
		t.Fatalf("summarize non-map = %q", ref)
	}
	if string(canonicalizeRawJSON(nil)) != "{}" || string(canonicalizeRawJSON(json.RawMessage("null"))) != "{}" {
		t.Fatal("canonicalizeRawJSON empty/null failed")
	}
	redacted := sanitizeArgumentsMap([]byte(`{"password":"p1","nested":{"API_KEY":"k1","safe":"ok"},"items":[{"Authorization":"Bearer x","Cookie":"sid=1","PassWd":"pw","credential":"cred","ok":"yes"}]}`))
	if redacted["password"] != "[REDACTED]" ||
		redacted["nested"].(map[string]any)["API_KEY"] != "[REDACTED]" ||
		redacted["nested"].(map[string]any)["safe"] != "ok" {
		t.Fatalf("sanitizeArgumentsMap = %+v", redacted)
	}
	items := redacted["items"].([]any)
	item0 := items[0].(map[string]any)
	for _, k := range []string{"Authorization", "Cookie", "PassWd", "credential"} {
		if item0[k] != "[REDACTED]" {
			t.Fatalf("expected nested slice key %q redacted, got %+v", k, item0)
		}
	}
	if item0["ok"] != "yes" {
		t.Fatalf("expected safe nested slice value preserved, got %+v", item0)
	}
	if firstServerIDPtr(nil) != nil || *firstServerIDPtr([]int64{9}) != 9 {
		t.Fatal("firstServerIDPtr failed")
	}
	_ = scopedOp
}

func TestMCPGuardrailP0SecurityHardening(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	approvalsStore := approvals.NewStore(db)

	adminHash, _ := auth.HashPassword("admin-secret-123")
	admin, err := authStore.CreateUser(ctx, auth.User{
		Username: "p0-mcp-admin", PasswordHash: adminHash, Role: auth.RoleAdmin,
		AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	opHash, _ := auth.HashPassword("op-secret-123")
	op, err := authStore.CreateUser(ctx, auth.User{
		Username: "p0-mcp-op", PasswordHash: opHash, Role: auth.RoleOperator,
		AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	var s1, s2, grpID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method) VALUES ('p0-s1','10.79.0.1',22,'ops','ssh_key') RETURNING id`).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO servers (name, hostname, port, username, auth_method, jit_approval_required, jit_enforce_for_admins) VALUES ('p0-s2-jit','10.79.0.2',22,'ops','ssh_key',TRUE,TRUE) RETURNING id`).Scan(&s2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('p0-grp','p0-grp',NOW(),NOW()) RETURNING id`).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1,$2)`, s1, grpID); err != nil {
		t.Fatal(err)
	}

	rbStub := &stubRunbooksGuardrailProvider{
		rbs: map[int64]runbooks.Runbook{
			100: {ID: 100, Name: "Require Approval RB", Script: "echo v1", Interpreter: "sh", DefaultScopeType: runbooks.ScopeGroup, DefaultScopeID: &grpID, MCPAllowed: true, RequireApproval: true},
			101: {ID: 101, Name: "Normal RB", Script: "echo normal", Interpreter: "sh", DefaultScopeType: runbooks.ScopeServer, DefaultScopeID: &s2, MCPAllowed: true, RequireApproval: false},
		},
	}

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 120,
		Runbooks:     rbStub,
		Approvals:    approvalsStore,
		Cipher:       vault.New(bytes.Repeat([]byte{0x77}, 32)),
	})

	// 1. HIGH-02 / T1: Non-admin operator CANNOT create mutating/exec token with approval_mode="none" or max_blast_radius > 5.
	if _, err := svc.CreateToken(ctx, op.ToIdentity(), CreateTokenInput{
		Name: "op-bypass-none", ExpiresInDays: 7,
		Scopes:       []string{ScopeRunbooksExecute},
		ApprovalMode: approvals.ApprovalModeNone,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator CreateToken(none on exec) err = %v, want ErrForbidden", err)
	}
	highBlast := 10
	if _, err := svc.CreateToken(ctx, op.ToIdentity(), CreateTokenInput{
		Name: "op-bypass-blast", ExpiresInDays: 7,
		Scopes:         []string{ScopeRunbooksExecute},
		MaxBlastRadius: &highBlast,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator CreateToken(max_blast_radius=10) err = %v, want ErrForbidden", err)
	}
	// Operator creating default token succeeds, tightening succeeds, relaxing fails with ErrForbidden.
	opTok, err := svc.CreateToken(ctx, op.ToIdentity(), CreateTokenInput{
		Name: "op-normal", ExpiresInDays: 7,
		Scopes: []string{ScopeRunbooksExecute},
	})
	if err != nil {
		t.Fatalf("operator default CreateToken: %v", err)
	}
	allExecMode := approvals.ApprovalModeAllExec
	if _, err := svc.UpdateTokenPolicy(ctx, op.ToIdentity(), opTok.TokenInfo.ID, UpdateTokenPolicyInput{
		ApprovalMode: &allExecMode,
	}); err != nil {
		t.Fatalf("operator tightening policy should succeed: %v", err)
	}
	noneMode := approvals.ApprovalModeNone
	if _, err := svc.UpdateTokenPolicy(ctx, op.ToIdentity(), opTok.TokenInfo.ID, UpdateTokenPolicyInput{
		ApprovalMode: &noneMode,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator relaxing policy to none err = %v, want ErrForbidden", err)
	}
	ten := 10
	if _, err := svc.UpdateTokenPolicy(ctx, op.ToIdentity(), opTok.TokenInfo.ID, UpdateTokenPolicyInput{
		MaxBlastRadius: &ten,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator raising max_blast_radius>5 err = %v, want ErrForbidden", err)
	}

	// 2. HIGH-02 / T1: Admin token with approval_mode="none" STILL queues pending_approval for require_approval=true AND JIT server!
	adminNoneTok, err := svc.CreateToken(ctx, admin.ToIdentity(), CreateTokenInput{
		Name: "admin-none", ExpiresInDays: 7,
		Scopes:       []string{ScopeRunbooksExecute},
		ApprovalMode: approvals.ApprovalModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	adminNoneAuth, err := svc.AuthenticateToken(ctx, adminNoneTok.Token)
	if err != nil {
		t.Fatal(err)
	}

	resApp, err := svc.CallTool(ctx, adminNoneAuth, "execute_runbook", json.RawMessage(`{"runbook_id":100}`), "127.0.0.1")
	if err != nil || resApp.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("execute_runbook(require_approval=true, mode=none) = (%v, %v), want pending_approval", resApp, err)
	}
	if len(rbStub.executed) != 0 {
		t.Fatal("require_approval=true runbook must NOT bypass approval even with approval_mode=none")
	}
	reqAppID := resApp.(map[string]any)["request_id"].(int64)

	resJIT, err := svc.CallTool(ctx, adminNoneAuth, "execute_runbook", json.RawMessage(`{"runbook_id":101}`), "127.0.0.1")
	if err != nil || resJIT.(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("execute_runbook(JIT server, mode=none) = (%v, %v), want pending_approval", resJIT, err)
	}
	if len(rbStub.executed) != 0 {
		t.Fatal("JIT server runbook must NOT bypass approval even with approval_mode=none")
	}

	// 3. HIGH-07 / T5: Anti-TOCTOU on MCP execute_runbook script change + locked TargetServerIDs even when group grows!
	storedApp, err := approvalsStore.GetRequest(ctx, reqAppID)
	if err != nil {
		t.Fatal(err)
	}
	// Mutate script -> VerifyApprovedActionDigest and ExecuteApprovedAction must fail with ErrPayloadModified!
	rbStub.rbs[100] = runbooks.Runbook{ID: 100, Name: "Require Approval RB", Script: "echo tampered", Interpreter: "sh", DefaultScopeType: runbooks.ScopeGroup, DefaultScopeID: &grpID, MCPAllowed: true, RequireApproval: true}
	if _, err := svc.VerifyApprovedActionDigest(ctx, storedApp); !errors.Is(err, approvals.ErrPayloadModified) {
		t.Fatalf("VerifyApprovedActionDigest after script change err = %v, want ErrPayloadModified", err)
	}
	// Restore original script; add s2 to grpID AFTER approval request was created -> execution must STILL lock to [s1] only!
	rbStub.rbs[100] = runbooks.Runbook{ID: 100, Name: "Require Approval RB", Script: "echo v1", Interpreter: "sh", DefaultScopeType: runbooks.ScopeGroup, DefaultScopeID: &grpID, MCPAllowed: true, RequireApproval: true}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1,$2)`, s2, grpID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ExecuteApprovedAction(ctx, storedApp); err != nil {
		t.Fatalf("ExecuteApprovedAction clean runbook: %v", err)
	}
	if len(rbStub.reqs) != 1 || rbStub.reqs[0].ScopeType != runbooks.ScopeCustom || len(rbStub.reqs[0].ServerIDs) != 1 || rbStub.reqs[0].ServerIDs[0] != s1 {
		t.Fatalf("ExecuteApprovedAction must lock to original target [%d], got %+v", s1, rbStub.reqs)
	}

	// 4. HIGH-07 / T3: ExecuteApprovedAction re-validates MCP enabled flag and live owner role!
	disabledSvc := NewService(Options{
		DB: db, AuthStore: authStore, Audit: auditStore, Enabled: false,
		Runbooks: rbStub, Approvals: approvalsStore, Cipher: vault.New(bytes.Repeat([]byte{0x77}, 32)),
	})
	if _, _, err := disabledSvc.ExecuteApprovedAction(ctx, storedApp); !errors.Is(err, ErrMCPDisabled) {
		t.Fatalf("ExecuteApprovedAction when MCP disabled err = %v, want ErrMCPDisabled", err)
	}

	// Demote token owner to viewer -> ExecuteApprovedAction must fail with ErrForbidden!
	if _, err := db.ExecContext(ctx, `UPDATE users SET role = 'viewer' WHERE id = $1`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ExecuteApprovedAction(ctx, storedApp); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ExecuteApprovedAction after owner demoted to viewer err = %v, want ErrForbidden", err)
	}
}
