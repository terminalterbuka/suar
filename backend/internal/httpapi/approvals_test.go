package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/files"
	"suar/internal/mcp"
	"suar/internal/notifications"
	"suar/internal/runbooks"
	"suar/internal/server"
	"suar/internal/ssh"
)

type stubApprovalFilesService struct {
	listCalled  atomic.Int32
	writeCalled atomic.Int32
	delCalled   atomic.Int32
}

func (f *stubApprovalFilesService) List(context.Context, int64, int64, string) (files.ListResult, error) {
	f.listCalled.Add(1)
	return files.ListResult{CurrentPath: "/tmp", Entries: []files.FileEntry{}}, nil
}
func (f *stubApprovalFilesService) Preview(context.Context, int64, int64, string) (files.PreviewResult, error) {
	return files.PreviewResult{}, nil
}
func (f *stubApprovalFilesService) OpenDownload(context.Context, int64, int64, string) (files.DownloadHandle, error) {
	return files.DownloadHandle{}, nil
}
func (f *stubApprovalFilesService) Upload(context.Context, int64, int64, string, string, bool, io.Reader) (files.UploadResult, error) {
	f.writeCalled.Add(1)
	return files.UploadResult{Path: "/tmp/a.txt"}, nil
}
func (f *stubApprovalFilesService) ReadTextFile(context.Context, int64, int64, string) (files.TextFileContent, error) {
	return files.TextFileContent{Path: "/tmp/a.txt"}, nil
}
func (f *stubApprovalFilesService) WriteTextFile(context.Context, int64, int64, string, string, string, bool) (files.EditContentResult, error) {
	f.writeCalled.Add(1)
	return files.EditContentResult{Path: "/tmp/a.txt"}, nil
}
func (f *stubApprovalFilesService) Mkdir(context.Context, int64, int64, string) (files.MkdirResult, error) {
	f.writeCalled.Add(1)
	return files.MkdirResult{Path: "/tmp/dir"}, nil
}
func (f *stubApprovalFilesService) Rename(context.Context, int64, int64, string, string, bool) (files.RenameResult, error) {
	f.writeCalled.Add(1)
	return files.RenameResult{From: "/tmp/a", To: "/tmp/b"}, nil
}
func (f *stubApprovalFilesService) Delete(context.Context, int64, int64, string, bool) (files.DeleteResult, error) {
	f.delCalled.Add(1)
	return files.DeleteResult{Path: "/tmp/a.txt"}, nil
}

type noopRunbookResolver struct{}

func (noopRunbookResolver) ResolveDialRequest(context.Context, int64) (server.TestRequest, error) {
	return server.TestRequest{Host: "127.0.0.1", Port: 22, Username: "ops"}, nil
}

type recordingScriptRunner struct {
	runs atomic.Int32
}

func (r *recordingScriptRunner) RunRunbookScript(context.Context, server.TestRequest, ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
	r.runs.Add(1)
	return ssh.RunbookCommandResult{ExitCode: 0, Output: []byte("ok")}, nil
}

type stubMCPSnoozeService struct {
	nextID  int64
	created []alerts.AlertSnooze
}

func (s *stubMCPSnoozeService) CreateSnooze(_ context.Context, in alerts.CreateSnoozeInput) (alerts.AlertSnooze, error) {
	s.nextID++
	snz := alerts.AlertSnooze{ID: s.nextID, ScopeType: in.ScopeType, TargetID: in.TargetID, Reason: in.Reason}
	s.created = append(s.created, snz)
	return snz, nil
}
func (s *stubMCPSnoozeService) GetSnooze(_ context.Context, id int64) (alerts.AlertSnooze, error) {
	for _, snz := range s.created {
		if snz.ID == id {
			return snz, nil
		}
	}
	return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
}
func (s *stubMCPSnoozeService) ClearSnooze(_ context.Context, id int64, _ *int64) (alerts.AlertSnooze, error) {
	for _, snz := range s.created {
		if snz.ID == id {
			return snz, nil
		}
	}
	return alerts.AlertSnooze{}, alerts.ErrSnoozeNotFound
}

func TestApprovalsSoloAdminJITRunbooksMCPGuardrailAndRBAC(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	testLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, testLog)
	auditStore := audit.NewStore(db)
	userSvc := auth.NewUserService(authStore, auditStore)
	serverStore := server.NewStore(db)
	serverSvc := server.NewService(serverStore, nil, nil, nil)
	approvalsStore := approvals.NewStore(db)
	sessionsReg := approvals.NewSessionRegistry()
	notifStore := notifications.NewStore(db)
	notifHub := notifications.NewHub(notifications.HubOptions{})
	defer notifHub.Close()

	scriptRunner := &recordingScriptRunner{}
	rbSvc := runbooks.NewService(runbooks.ServiceOptions{
		DB:       db,
		Audit:    auditStore,
		Resolver: noopRunbookResolver{},
		Runner:   scriptRunner,
		Log:      testLog,
	})
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = rbSvc.Shutdown(shutCtx)
	}()

	filesStub := &stubApprovalFilesService{}
	snoozeStub := &stubMCPSnoozeService{}

	notifDeps := &NotificationsDeps{DB: db, Store: notifStore, Hub: notifHub}
	mcpSvc := mcp.NewService(mcp.Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Snoozes:      snoozeStub,
		Runbooks:     rbSvc,
		Approvals:    approvalsStore,
		OnApprovalRequested: func(c context.Context, req approvals.ApprovalRequest) {
			PublishApprovalNotification(c, Deps{Log: testLog, Notifications: notifDeps}, req)
		},
	})

	h := NewHandler(Deps{
		Log:           testLog,
		Auth:          authSvc,
		Users:         userSvc,
		Servers:       serverSvc,
		ScopeChecker:  serverStore,
		Files:         filesStub,
		Runbooks:      rbSvc,
		MCP:           mcpSvc,
		Terminal:      &TerminalDeps{Development: true},
		Notifications: notifDeps,
		Approvals: &ApprovalsDeps{
			DB:       db,
			Store:    approvalsStore,
			Sessions: sessionsReg,
			Audit:    auditStore,
		},
		SessionTTL: time.Hour,
	})

	createUser := func(username, password string, role auth.Role) auth.User {
		hash, err := auth.HashPassword(password)
		if err != nil {
			t.Fatal(err)
		}
		u, err := authStore.CreateUser(ctx, auth.User{
			Username: username, PasswordHash: hash, Role: role,
			AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	login := func(username, password string) *http.Cookie {
		b, _ := json.Marshal(map[string]string{"username": username, "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				return c
			}
		}
		t.Fatalf("login %s failed: %d %s", username, rec.Code, rec.Body.String())
		return nil
	}

	doReq := func(method, path string, cookie *http.Cookie, body string, extraHeaders map[string]string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Seed 1 admin + 1 operator + 1 viewer initially.
	admin1 := createUser("admin1", "admin1-secret-123", auth.RoleAdmin)
	op1 := createUser("op1", "op1-secret-123", auth.RoleOperator)
	_ = createUser("viewer1", "viewer1-secret-123", auth.RoleViewer)

	admin1Cookie := login("admin1", "admin1-secret-123")
	op1Cookie := login("op1", "op1-secret-123")
	viewer1Cookie := login("viewer1", "viewer1-secret-123")

	// 1. Create server with jit_approval_required=true and test Solo-Admin Anti-Lockout!
	rec := doReq(http.MethodPost, "/api/v1/servers", admin1Cookie, `{
		"name":"prod-db","hostname":"10.88.0.1","port":22,"username":"ops","authMethod":"ssh_key",
		"jit_approval_required":true,"jit_max_duration_minutes":60,"jit_enforce_for_admins":true
	}`, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "solo_admin_lockout") {
		t.Fatalf("solo-admin create jit_enforce_for_admins = %d %s, want 409 solo_admin_lockout", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodPost, "/api/v1/servers", admin1Cookie, `{
		"name":"prod-db","hostname":"10.88.0.1","port":22,"username":"ops","authMethod":"ssh_key",
		"jit_approval_required":true,"jit_max_duration_minutes":60,"jit_enforce_for_admins":false
	}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create prod-db = %d %s", rec.Code, rec.Body.String())
	}
	var srvDTO serverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &srvDTO); err != nil {
		t.Fatal(err)
	}
	if !srvDTO.JITApprovalRequired || srvDTO.JITMaxDurationMinutes != 60 || srvDTO.JITEnforceForAdmins {
		t.Fatalf("unexpected server JIT DTO: %+v", srvDTO)
	}

	// Add 2nd active admin -> now enabling jit_enforce_for_admins succeeds (200 OK).
	admin2 := createUser("admin2", "admin2-secret-123", auth.RoleAdmin)
	admin2Cookie := login("admin2", "admin2-secret-123")

	rec = doReq(http.MethodPatch, "/api/v1/servers/"+strconv.FormatInt(srvDTO.ID, 10), admin1Cookie, `{"jit_enforce_for_admins":true}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"jit_enforce_for_admins":true`) {
		t.Fatalf("enable jit_enforce_for_admins with 2 admins = %d %s", rec.Code, rec.Body.String())
	}

	// Attempting to disable, demote, or delete admin2 while server enforces JIT for admins -> 409 solo_admin_lockout!
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/users/" + strconv.FormatInt(admin2.ID, 10) + "/disable", ""},
		{http.MethodPatch, "/api/v1/users/" + strconv.FormatInt(admin2.ID, 10) + "/role", `{"role":"operator"}`},
		{http.MethodDelete, "/api/v1/users/" + strconv.FormatInt(admin2.ID, 10), ""},
	} {
		r := doReq(tc.method, tc.path, admin1Cookie, tc.body, nil)
		if r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), "solo_admin_lockout") {
			t.Fatalf("%s %s = %d %s, want 409 solo_admin_lockout", tc.method, tc.path, r.Code, r.Body.String())
		}
	}

	// 2. WebSSH & SFTP Write JIT Enforcement + Immediate Revoke Disconnect + SSE Notification!
	sub, err := notifHub.Subscribe(admin1.ID, func(notifications.Notification) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	// Operator without grant: WebSSH denied 403 jit_approval_required.
	termRec := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(srvDTO.ID, 10)+"/terminal", op1Cookie, "", map[string]string{
		"Origin": "http://example.com",
	})
	if termRec.Code != http.StatusForbidden || !strings.Contains(termRec.Body.String(), `"code":"jit_approval_required"`) || !strings.Contains(termRec.Body.String(), `"capability":"webssh"`) {
		t.Fatalf("WebSSH without JIT = %d %s", termRec.Code, termRec.Body.String())
	}

	// Verify jit.access_denied recorded in audit_events.
	var deniedAuditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = 'jit.access_denied' AND user_id = $1`, op1.ID).Scan(&deniedAuditCount); err != nil || deniedAuditCount < 1 {
		t.Fatalf("expected jit.access_denied audit row, got count=%d err=%v", deniedAuditCount, err)
	}

	// SFTP read/list allowed without JIT, SFTP write & delete denied 403 jit_approval_required!
	listRec := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(srvDTO.ID, 10)+"/files?path=/tmp", op1Cookie, "", nil)
	if listRec.Code != http.StatusOK || filesStub.listCalled.Load() != 1 {
		t.Fatalf("SFTP list without JIT = %d %s", listRec.Code, listRec.Body.String())
	}
	editRec := doReq(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(srvDTO.ID, 10)+"/files/content", op1Cookie, `{"path":"/tmp/a.txt","content":"hi"}`, nil)
	if editRec.Code != http.StatusForbidden || !strings.Contains(editRec.Body.String(), `"code":"jit_approval_required"`) || !strings.Contains(editRec.Body.String(), `"capability":"sftp_write"`) {
		t.Fatalf("SFTP edit without JIT = %d %s", editRec.Code, editRec.Body.String())
	}
	delRec := doReq(http.MethodDelete, "/api/v1/servers/"+strconv.FormatInt(srvDTO.ID, 10)+"/files?path=/tmp/a.txt", op1Cookie, "", nil)
	if delRec.Code != http.StatusForbidden || !strings.Contains(delRec.Body.String(), `"code":"jit_approval_required"`) {
		t.Fatalf("SFTP delete without JIT = %d %s", delRec.Code, delRec.Body.String())
	}

	// Viewer cannot request JIT (403).
	vRec := doReq(http.MethodPost, "/api/v1/approvals/jit", viewer1Cookie, `{"server_id":`+strconv.FormatInt(srvDTO.ID, 10)+`,"capabilities":["webssh"],"duration_minutes":30,"reason":"Viewer attempting JIT request"}`, nil)
	if vRec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /approvals/jit = %d, want 403", vRec.Code)
	}

	// Operator requests JIT for webssh + sftp_write -> 201 Created + SSE notification pushed!
	jitCreateRec := doReq(http.MethodPost, "/api/v1/approvals/jit", op1Cookie, `{
		"server_id":`+strconv.FormatInt(srvDTO.ID, 10)+`,
		"capabilities":["webssh","sftp_write"],
		"duration_minutes":30,
		"reason":"Investigating production database slow query"
	}`, nil)
	if jitCreateRec.Code != http.StatusCreated {
		t.Fatalf("POST /approvals/jit = %d %s", jitCreateRec.Code, jitCreateRec.Body.String())
	}
	var jitCreated approvalSingleResponse
	if err := json.Unmarshal(jitCreateRec.Body.Bytes(), &jitCreated); err != nil {
		t.Fatal(err)
	}
	jitIDStr := strconv.FormatInt(jitCreated.Request.ID, 10)

	// Confirm SSE notification received with expected deep-link.
	select {
	case n := <-sub.Events():
		wantLink := "/security?tab=approvals&request=" + jitIDStr
		if n.LinkPath != wantLink {
			t.Fatalf("notification link = %q, want %q", n.LinkPath, wantLink)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE approval notification")
	}

	// Operator cannot approve own request (403) and admin approves (200 OK).
	if r := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", op1Cookie, `{}`, nil); r.Code != http.StatusForbidden {
		t.Fatalf("operator approve = %d, want 403", r.Code)
	}
	approveRec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", admin1Cookie, `{"decision_note":"Approved for incident"}`, nil)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("admin approve JIT = %d %s", approveRec.Code, approveRec.Body.String())
	}

	// Now SFTP write succeeds!
	editOK := doReq(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(srvDTO.ID, 10)+"/files/content", op1Cookie, `{"path":"/tmp/a.txt","content":"fixed"}`, nil)
	if editOK.Code != http.StatusOK || filesStub.writeCalled.Load() != 1 {
		t.Fatalf("SFTP write with active JIT = %d %s", editOK.Code, editOK.Body.String())
	}

	// Simulate an active WebSSH session registered in SessionRegistry for (op1, srvDTO.ID);
	// Revoking the grant must IMMEDIATELY cancel it and return disconnected_sessions == 1!
	var sessionDisconnected atomic.Bool
	sessionsReg.Register(op1.ID, srvDTO.ID, "live-webssh-1", func() {
		sessionDisconnected.Store(true)
	})
	revRec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/revoke", admin2Cookie, `{"decision_note":"Incident closed"}`, nil)
	if revRec.Code != http.StatusOK {
		t.Fatalf("POST /approvals/revoke = %d %s", revRec.Code, revRec.Body.String())
	}
	var revResp approvalRevokeResponse
	if err := json.Unmarshal(revRec.Body.Bytes(), &revResp); err != nil {
		t.Fatal(err)
	}
	if !sessionDisconnected.Load() || revResp.DisconnectedSessions != 1 {
		t.Fatalf("expected immediate WebSSH disconnect, disconnected=%v count=%d", sessionDisconnected.Load(), revResp.DisconnectedSessions)
	}

	// 3. Runbooks HITL & Anti-TOCTOU!
	rbCreate := doReq(http.MethodPost, "/api/v1/runbooks", admin1Cookie, `{
		"name":"Restart App",
		"description":"Safe restart",
		"script":"echo restart-v1",
		"interpreter":"sh",
		"timeoutSeconds":60,
		"maxConcurrency":2,
		"defaultScopeType":"server",
		"defaultScopeId":`+strconv.FormatInt(srvDTO.ID, 10)+`,
		"parameters":[],
		"mcp_allowed":true,
		"require_approval":true
	}`, nil)
	if rbCreate.Code != http.StatusCreated || !strings.Contains(rbCreate.Body.String(), `"require_approval":true`) {
		t.Fatalf("POST /runbooks = %d %s", rbCreate.Code, rbCreate.Body.String())
	}
	var createdRB runbooks.Runbook
	if err := json.Unmarshal(rbCreate.Body.Bytes(), &createdRB); err != nil {
		t.Fatal(err)
	}
	rbIDStr := strconv.FormatInt(createdRB.ID, 10)

	// Executing runbook queues approval -> 202 Accepted {status: pending_approval}, zero SSH runs!
	execRec := doReq(http.MethodPost, "/api/v1/runbooks/"+rbIDStr+"/execute", op1Cookie, `{
		"scopeType":"server",
		"scopeId":`+strconv.FormatInt(srvDTO.ID, 10)+`,
		"approval_reason":"Restarting app after config update"
	}`, nil)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("POST /runbooks/execute = %d %s", execRec.Code, execRec.Body.String())
	}
	var pendingRB struct {
		Status   string                    `json:"status"`
		Approval approvals.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal(execRec.Body.Bytes(), &pendingRB); err != nil || pendingRB.Status != "pending_approval" {
		t.Fatalf("unexpected pending runbook response: %s", execRec.Body.String())
	}
	if scriptRunner.runs.Load() != 0 {
		t.Fatal("runbook must not execute SSH before approval")
	}

	// Anti-TOCTOU: tamper script while request is pending -> approve returns 409 payload_modified!
	patchRB := doReq(http.MethodPatch, "/api/v1/runbooks/"+rbIDStr, admin1Cookie, `{"script":"echo tampered-v2"}`, nil)
	if patchRB.Code != http.StatusOK {
		t.Fatalf("PATCH /runbooks = %d %s", patchRB.Code, patchRB.Body.String())
	}
	toctouRec := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(pendingRB.Approval.ID, 10)+"/approve", admin2Cookie, `{}`, nil)
	if toctouRec.Code != http.StatusConflict || !strings.Contains(toctouRec.Body.String(), "payload_modified") {
		t.Fatalf("anti-TOCTOU approve = %d %s, want 409 payload_modified", toctouRec.Code, toctouRec.Body.String())
	}

	// Clean runbook request -> approve executes runbook & stores execution_ref_id!
	execRec2 := doReq(http.MethodPost, "/api/v1/runbooks/"+rbIDStr+"/execute", op1Cookie, `{
		"scopeType":"server",
		"scopeId":`+strconv.FormatInt(srvDTO.ID, 10)+`
	}`, nil)
	if execRec2.Code != http.StatusAccepted {
		t.Fatalf("second runbook execute = %d %s", execRec2.Code, execRec2.Body.String())
	}
	var pendingRB2 struct {
		Approval approvals.ApprovalRequest `json:"approval"`
	}
	_ = json.Unmarshal(execRec2.Body.Bytes(), &pendingRB2)

	okApproveRB := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(pendingRB2.Approval.ID, 10)+"/approve", admin2Cookie, `{"decision_note":"Verified v2 script"}`, nil)
	if okApproveRB.Code != http.StatusOK {
		t.Fatalf("approve clean runbook = %d %s", okApproveRB.Code, okApproveRB.Body.String())
	}
	var approvedRBResp approvalSingleResponse
	_ = json.Unmarshal(okApproveRB.Body.Bytes(), &approvedRBResp)
	if !strings.HasPrefix(approvedRBResp.Request.ExecutionRefID, "runbook_run:") {
		t.Fatalf("expected runbook_run execution_ref_id, got %q", approvedRBResp.Request.ExecutionRefID)
	}

	// 4. MCP Server v2 Guardrail HTTP E2E + MCP Token Rejected 403 on Approve/Reject/Revoke!
	tokRec := doReq(http.MethodPost, "/api/mcp/tokens", admin1Cookie, `{
		"name":"ai-ops","expires_in_days":7,
		"scopes":["observability:read","alerts:manage"],
		"approval_mode":"mutating_only","max_blast_radius":2
	}`, nil)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/mcp/tokens = %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokCreated mcp.CreateTokenResult
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokCreated)

	// Call snooze_alert over /api/mcp -> returns pending_approval!
	rpcPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"snooze_alert","arguments":{"scope_type":"server","target_id":` + strconv.FormatInt(srvDTO.ID, 10) + `,"duration_minutes":15,"reason":"AI triage"}}}`
	mcpRec := doReq(http.MethodPost, "/api/mcp", nil, rpcPayload, map[string]string{
		"Authorization": "Bearer " + tokCreated.Token,
	})
	if mcpRec.Code != http.StatusOK || !strings.Contains(mcpRec.Body.String(), "pending_approval") {
		t.Fatalf("MCP snooze_alert = %d %s", mcpRec.Code, mcpRec.Body.String())
	}
	var rpcResp struct {
		Result struct {
			StructuredContent struct {
				Status    string `json:"status"`
				RequestID int64  `json:"request_id"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.Unmarshal(mcpRec.Body.Bytes(), &rpcResp)
	mcpReqIDStr := strconv.FormatInt(rpcResp.Result.StructuredContent.RequestID, 10)

	// MCP token attempting approve, reject, or revoke -> HARD 403 human_session_required!
	for _, action := range []string{"approve", "reject", "revoke"} {
		r := doReq(http.MethodPost, "/api/v1/approvals/"+mcpReqIDStr+"/"+action, nil, `{}`, map[string]string{
			"Authorization": "Bearer " + tokCreated.Token,
		})
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "human_session_required") {
			t.Fatalf("MCP token POST /approvals/%s/%s = %d %s, want 403 human_session_required", mcpReqIDStr, action, r.Code, r.Body.String())
		}
	}

	// Human admin1 approves MCP action -> executes snooze!
	mcpApproveRec := doReq(http.MethodPost, "/api/v1/approvals/"+mcpReqIDStr+"/approve", admin1Cookie, `{"decision_note":"OK for AI agent"}`, nil)
	if mcpApproveRec.Code != http.StatusOK || len(snoozeStub.created) != 1 {
		t.Fatalf("human approve MCP action = %d %s (snoozes=%d)", mcpApproveRec.Code, mcpApproveRec.Body.String(), len(snoozeStub.created))
	}

	// 5. List scoping, Self-Reject, Cancel & RBAC on /api/v1/approvals!
	// Admin1 submits JIT request, then tests self-approve (403), cancel by non-requester (403), cancel by self (200).
	a1Req := doReq(http.MethodPost, "/api/v1/approvals/jit", admin1Cookie, `{
		"server_id":`+strconv.FormatInt(srvDTO.ID, 10)+`,
		"capabilities":["webssh"],
		"duration_minutes":15,
		"reason":"Admin1 testing self-approval and cancel"
	}`, nil)
	if a1Req.Code != http.StatusCreated {
		t.Fatalf("admin1 JIT request = %d %s", a1Req.Code, a1Req.Body.String())
	}
	var a1Created approvalSingleResponse
	_ = json.Unmarshal(a1Req.Body.Bytes(), &a1Created)
	a1IDStr := strconv.FormatInt(a1Created.Request.ID, 10)

	if r := doReq(http.MethodPost, "/api/v1/approvals/"+a1IDStr+"/approve", admin1Cookie, `{}`, nil); r.Code != http.StatusForbidden {
		t.Fatalf("self-approve = %d, want 403", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/v1/approvals/"+a1IDStr+"/reject", admin1Cookie, `{}`, nil); r.Code != http.StatusForbidden {
		t.Fatalf("self-reject = %d, want 403", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/v1/approvals/"+a1IDStr+"/cancel", admin2Cookie, `{}`, nil); r.Code != http.StatusForbidden {
		t.Fatalf("other user cancel = %d, want 403", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/v1/approvals/"+a1IDStr+"/cancel", admin1Cookie, `{}`, nil); r.Code != http.StatusOK {
		t.Fatalf("requester cancel = %d %s", r.Code, r.Body.String())
	}
	// Second cancel on already-cancelled request -> 409.
	if r := doReq(http.MethodPost, "/api/v1/approvals/"+a1IDStr+"/cancel", admin1Cookie, `{}`, nil); r.Code != http.StatusConflict {
		t.Fatalf("double cancel = %d, want 409", r.Code)
	}

	// Operator listing /api/v1/approvals sees ONLY op1's requests (never admin1's or MCP requests!).
	opListRec := doReq(http.MethodGet, "/api/v1/approvals", op1Cookie, "", nil)
	if opListRec.Code != http.StatusOK {
		t.Fatalf("op1 GET /approvals = %d %s", opListRec.Code, opListRec.Body.String())
	}
	var opList approvalsListResponse
	_ = json.Unmarshal(opListRec.Body.Bytes(), &opList)
	for _, r := range opList.Requests {
		if r.RequesterUserID == nil || *r.RequesterUserID != op1.ID {
			t.Fatalf("operator saw foreign approval request: %+v", r)
		}
	}
	// Operator attempting GET /api/v1/approvals/{admin1ReqID} -> 404 anti-enumeration.
	if r := doReq(http.MethodGet, "/api/v1/approvals/"+a1IDStr, op1Cookie, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("op1 GET foreign approval = %d, want 404", r.Code)
	}
	// Admin2 rejects pendingRB (the tampered one still pending) -> 200 OK.
	if r := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(pendingRB.Approval.ID, 10)+"/reject", admin2Cookie, `{"decision_note":"Script changed"}`, nil); r.Code != http.StatusOK {
		t.Fatalf("admin2 reject = %d %s", r.Code, r.Body.String())
	}

	// PATCH /api/mcp/tokens/{id} updates approval_mode & max_blast_radius.
	patchTok := doReq(http.MethodPatch, "/api/mcp/tokens/"+strconv.FormatInt(tokCreated.TokenInfo.ID, 10), admin1Cookie, `{"approval_mode":"all_exec","max_blast_radius":3}`, nil)
	if patchTok.Code != http.StatusOK || !strings.Contains(patchTok.Body.String(), `"approval_mode":"all_exec"`) || !strings.Contains(patchTok.Body.String(), `"max_blast_radius":3`) {
		t.Fatalf("PATCH /api/mcp/tokens = %d %s", patchTok.Code, patchTok.Body.String())
	}

	// Scoped admin cannot view or approve requests targeting servers outside their scope (404).
	var otherGroupID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('other-group', 'other-group', NOW(), NOW()) RETURNING id`).Scan(&otherGroupID); err != nil {
		t.Fatal(err)
	}
	scopedCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{Unrestricted: false, GroupIDs: []int64{otherGroupID}})
	allowed, err := adminCanAccessApproval(scopedCtx, Deps{Approvals: &ApprovalsDeps{DB: db}}, jitCreated.Request)
	if err != nil || allowed {
		t.Fatalf("scoped admin access to out-of-scope approval = (%v, %v), want (false, nil)", allowed, err)
	}
	_ = admin1
}
