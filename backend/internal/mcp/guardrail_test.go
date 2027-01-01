package mcp

import (
	"context"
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
	"suar/internal/runbooks"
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
	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Snoozes:      snzStub,
		Runbooks:     rbStub,
		Approvals:    approvalsStore,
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
	refID, summary, err := svc.ExecuteApprovedAction(ctx, approved)
	if err != nil {
		t.Fatalf("ExecuteApprovedAction: %v", err)
	}
	if refID != "snooze:1" || len(snzStub.created) != 1 {
		t.Fatalf("unexpected execution outcome ref=%q created=%d", refID, len(snzStub.created))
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
