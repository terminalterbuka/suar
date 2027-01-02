package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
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
	"suar/internal/vault"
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
	mu   sync.Mutex
	envs []map[string]string
}

func (r *recordingScriptRunner) RunRunbookScript(_ context.Context, _ server.TestRequest, opts ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
	cp := make(map[string]string, len(opts.Env))
	for k, v := range opts.Env {
		cp[k] = v
	}
	r.mu.Lock()
	r.envs = append(r.envs, cp)
	r.mu.Unlock()
	r.runs.Add(1)
	return ssh.RunbookCommandResult{ExitCode: 0, Output: []byte("ok")}, nil
}

func (r *recordingScriptRunner) lastEnv() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.envs) == 0 {
		return nil
	}
	return r.envs[len(r.envs)-1]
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
	testCipher := vault.New(bytes.Repeat([]byte{0x31}, 32))
	mcpSvc := mcp.NewService(mcp.Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Snoozes:      snoozeStub,
		Runbooks:     rbSvc,
		Approvals:    approvalsStore,
		Cipher:       testCipher,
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
			Cipher:   testCipher,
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

type failingMCPExecutor struct {
	verifyErr error
	execErr   error
}

func (f failingMCPExecutor) Enabled() bool { return true }
func (f failingMCPExecutor) Status(auth.Identity) mcp.StatusInfo {
	return mcp.StatusInfo{Enabled: true}
}
func (f failingMCPExecutor) CreateToken(context.Context, auth.Identity, mcp.CreateTokenInput) (mcp.CreateTokenResult, error) {
	return mcp.CreateTokenResult{}, nil
}
func (f failingMCPExecutor) ListTokens(context.Context, auth.Identity) ([]mcp.Token, error) {
	return nil, nil
}
func (f failingMCPExecutor) RevokeToken(context.Context, auth.Identity, int64) error { return nil }
func (f failingMCPExecutor) VerifyApprovedActionDigest(_ context.Context, req approvals.ApprovalRequest) (string, error) {
	if f.verifyErr != nil {
		return "", f.verifyErr
	}
	return req.PayloadDigest, nil
}
func (f failingMCPExecutor) ExecuteApprovedAction(context.Context, approvals.ApprovalRequest) (string, map[string]any, error) {
	if f.execErr != nil {
		return "", nil, f.execErr
	}
	return "mcp:ok", map[string]any{"status": "executed"}, nil
}

func TestApprovalsValidationErrorPathsAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	testLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, testLog)
	auditStore := audit.NewStore(db)
	serverStore := server.NewStore(db)
	serverSvc := server.NewService(serverStore, nil, nil, nil)
	approvalsStore := approvals.NewStore(db)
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
	notifDeps := &NotificationsDeps{DB: db, Store: notifStore, Hub: notifHub}
	testCipher := vault.New(bytes.Repeat([]byte{0x32}, 32))
	mcpSvc := mcp.NewService(mcp.Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Runbooks:     rbSvc,
		Approvals:    approvalsStore,
		Cipher:       testCipher,
	})

	fixedNow := time.Now().UTC()
	h := NewHandler(Deps{
		Log:           testLog,
		Auth:          authSvc,
		Servers:       serverSvc,
		ScopeChecker:  serverStore,
		Files:         filesStub,
		Runbooks:      rbSvc,
		MCP:           mcpSvc,
		Notifications: notifDeps,
		Approvals: &ApprovalsDeps{
			DB:     db,
			Store:  approvalsStore,
			Audit:  auditStore,
			Cipher: testCipher,
			Now:    func() time.Time { return fixedNow },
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
			AccessScope: auth.AccessScopeAll, CreatedAt: fixedNow,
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
		t.Fatalf("login %s failed: %d", username, rec.Code)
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

	admin1 := createUser("cov-admin1", "admin1-secret-123", auth.RoleAdmin)
	_ = createUser("cov-admin2", "admin2-secret-123", auth.RoleAdmin)
	op1 := createUser("cov-op1", "op1-secret-123", auth.RoleOperator)
	admin1Cookie := login("cov-admin1", "admin1-secret-123")
	admin2Cookie := login("cov-admin2", "admin2-secret-123")
	op1Cookie := login("cov-op1", "op1-secret-123")

	// Create JIT-required server.
	srvRec := doReq(http.MethodPost, "/api/v1/servers", admin1Cookie, `{
		"name":"jit-edge","hostname":"10.89.0.1","port":22,"username":"ops","authMethod":"ssh_key",
		"jit_approval_required":true,"jit_max_duration_minutes":45,"jit_enforce_for_admins":false
	}`, nil)
	if srvRec.Code != http.StatusCreated {
		t.Fatalf("create server = %d %s", srvRec.Code, srvRec.Body.String())
	}
	var srvDTO serverResponse
	_ = json.Unmarshal(srvRec.Body.Bytes(), &srvDTO)
	srvIDStr := strconv.FormatInt(srvDTO.ID, 10)

	// 1. SFTP Write mutations (Upload, Mkdir, Rename) all blocked by JIT with 403 jit_approval_required.
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/v1/servers/" + srvIDStr + "/files/upload", ""},
		{http.MethodPost, "/api/v1/servers/" + srvIDStr + "/files/mkdir", `{"path":"/tmp/newdir"}`},
		{http.MethodPost, "/api/v1/servers/" + srvIDStr + "/files/rename", `{"from":"/tmp/a","to":"/tmp/b"}`},
	} {
		rec := doReq(tc.method, tc.path, op1Cookie, tc.body, nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"jit_approval_required"`) {
			t.Fatalf("%s %s without JIT = %d %s, want 403 jit_approval_required", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Runbook WITHOUT require_approval targeting a JIT-required server escalates to 202 pending_approval!
	rbRec := doReq(http.MethodPost, "/api/v1/runbooks", admin1Cookie, `{
		"name":"Inspect Logs","description":"Read logs","script":"echo logs","interpreter":"sh",
		"timeoutSeconds":30,"maxConcurrency":1,"defaultScopeType":"server","defaultScopeId":`+srvIDStr+`,
		"parameters":[],"mcp_allowed":false,"require_approval":false
	}`, nil)
	if rbRec.Code != http.StatusCreated {
		t.Fatalf("create runbook = %d %s", rbRec.Code, rbRec.Body.String())
	}
	var rb runbooks.Runbook
	_ = json.Unmarshal(rbRec.Body.Bytes(), &rb)
	rbIDStr := strconv.FormatInt(rb.ID, 10)

	// Short approval_reason rejected with 400.
	shortReason := doReq(http.MethodPost, "/api/v1/runbooks/"+rbIDStr+"/execute", op1Cookie, `{"scopeType":"server","scopeId":`+srvIDStr+`,"approval_reason":"hi"}`, nil)
	if shortReason.Code != http.StatusBadRequest {
		t.Fatalf("short runbook approval_reason = %d, want 400", shortReason.Code)
	}
	// Default generated reason succeeds with 202 Accepted.
	jitRBExec := doReq(http.MethodPost, "/api/v1/runbooks/"+rbIDStr+"/execute", op1Cookie, `{"scopeType":"server","scopeId":`+srvIDStr+`}`, nil)
	if jitRBExec.Code != http.StatusAccepted {
		t.Fatalf("JIT-escalated runbook execute = %d %s, want 202", jitRBExec.Code, jitRBExec.Body.String())
	}

	// 3. GET /api/v1/approvals query parameter validation & happy filters.
	for _, badQuery := range []string{
		"?status=bogus",
		"?kind=bogus",
		"?server_id=0",
		"?server_id=abc",
		"?active_grants=notabool",
		"?limit=0",
		"?limit=201",
		"?offset=-1",
	} {
		rec := doReq(http.MethodGet, "/api/v1/approvals"+badQuery, admin1Cookie, "", nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /approvals%s = %d, want 400", badQuery, rec.Code)
		}
	}
	validQuery := "/api/v1/approvals?status=pending&kind=runbook_exec&server_id=" + srvIDStr + "&active_grants=false&limit=10&offset=0"
	if rec := doReq(http.MethodGet, validQuery, admin1Cookie, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", validQuery, rec.Code, rec.Body.String())
	}

	// 4. GET /api/v1/approvals/{id} bad ID & 404.
	if rec := doReq(http.MethodGet, "/api/v1/approvals/notanid", admin1Cookie, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /approvals/notanid = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/approvals/999999", admin1Cookie, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /approvals/999999 = %d, want 404", rec.Code)
	}

	// 5. POST /api/v1/approvals/jit validation errors.
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"invalid_json", `{bad`, http.StatusBadRequest},
		{"non_positive_server", `{"server_id":0,"capabilities":["webssh"],"duration_minutes":15,"reason":"Valid reason text here"}`, http.StatusBadRequest},
		{"missing_server", `{"server_id":999999,"capabilities":["webssh"],"duration_minutes":15,"reason":"Valid reason text here"}`, http.StatusNotFound},
		{"duration_too_low", `{"server_id":` + srvIDStr + `,"capabilities":["webssh"],"duration_minutes":2,"reason":"Valid reason text here"}`, http.StatusBadRequest},
		{"duration_above_max", `{"server_id":` + srvIDStr + `,"capabilities":["webssh"],"duration_minutes":60,"reason":"Valid reason text here"}`, http.StatusBadRequest},
		{"invalid_capability", `{"server_id":` + srvIDStr + `,"capabilities":["bogus"],"duration_minutes":15,"reason":"Valid reason text here"}`, http.StatusBadRequest},
		{"short_reason", `{"server_id":` + srvIDStr + `,"capabilities":["webssh"],"duration_minutes":15,"reason":"short"}`, http.StatusBadRequest},
	} {
		rec := doReq(http.MethodPost, "/api/v1/approvals/jit", op1Cookie, tc.body, nil)
		if rec.Code != tc.want {
			t.Fatalf("POST /approvals/jit (%s) = %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// Create one valid JIT request to test decision endpoints thoroughly.
	jitRec := doReq(http.MethodPost, "/api/v1/approvals/jit", op1Cookie, `{
		"server_id":`+srvIDStr+`,"capabilities":["webssh"],"duration_minutes":15,"reason":"Testing decision validation paths"
	}`, nil)
	if jitRec.Code != http.StatusCreated {
		t.Fatalf("create JIT = %d %s", jitRec.Code, jitRec.Body.String())
	}
	var jitCreated approvalSingleResponse
	_ = json.Unmarshal(jitRec.Body.Bytes(), &jitCreated)
	jitIDStr := strconv.FormatInt(jitCreated.Request.ID, 10)

	// Admin GET /api/v1/approvals/{id} -> 200 OK.
	if rec := doReq(http.MethodGet, "/api/v1/approvals/"+jitIDStr, admin1Cookie, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("admin GET /approvals/%s = %d", jitIDStr, rec.Code)
	}

	// 6. requireHumanSessionOnly blocks X-API-Key, generic Bearer token, and suar_mcp_ session cookie!
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", admin1Cookie, `{}`, map[string]string{"X-API-Key": "k1"}); rec.Code != http.StatusForbidden {
		t.Fatalf("X-API-Key approve = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", admin1Cookie, `{}`, map[string]string{"Authorization": "Bearer any-token"}); rec.Code != http.StatusForbidden {
		t.Fatalf("Bearer approve = %d, want 403", rec.Code)
	}
	mcpCookie := &http.Cookie{Name: auth.SessionCookieName, Value: "suar_mcp_spoofed"}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", mcpCookie, `{}`, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("suar_mcp_ cookie approve = %d, want 403", rec.Code)
	}

	// 7. decodeOptionalDecisionBody edge cases (malformed, unknown field, trailing JSON, >500 chars, >16KiB).
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"malformed", `{bad`, http.StatusBadRequest},
		{"unknown_field", `{"unknown":true}`, http.StatusBadRequest},
		{"trailing_json", `{"decision_note":"ok"}{"extra":1}`, http.StatusBadRequest},
		{"note_too_long", `{"decision_note":"` + strings.Repeat("a", 505) + `"}`, http.StatusBadRequest},
		{"body_too_large", `{"decision_note":"` + strings.Repeat("a", 20000) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", admin1Cookie, tc.body, nil)
		if rec.Code != tc.want {
			t.Fatalf("decision body (%s) = %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// 8. Approve, Reject, Cancel, Revoke error paths (non-admin 403, bad id 400, not found 404, not_revocable 409).
	for _, action := range []string{"approve", "reject", "revoke"} {
		if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/"+action, op1Cookie, `{}`, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("operator %s = %d, want 403", action, rec.Code)
		}
		if rec := doReq(http.MethodPost, "/api/v1/approvals/bad/"+action, admin1Cookie, `{}`, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("bad id %s = %d, want 404", action, rec.Code)
		}
		if rec := doReq(http.MethodPost, "/api/v1/approvals/999999/"+action, admin1Cookie, `{}`, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("missing id %s = %d, want 404", action, rec.Code)
		}
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/bad/cancel", op1Cookie, `{}`, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("bad id cancel = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/999999/cancel", op1Cookie, `{}`, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("missing id cancel = %d, want 404", rec.Code)
	}
	// Revoking a still-pending request -> 409 not_revocable.
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/revoke", admin1Cookie, `{}`, nil); rec.Code != http.StatusConflict {
		t.Fatalf("revoke pending = %d, want 409", rec.Code)
	}
	// Approve with empty body (no body) -> 200 OK; second approve -> 409 not_pending; reject after approve -> 409 not_pending.
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", admin1Cookie, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("approve empty body = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/approve", admin2Cookie, `{}`, nil); rec.Code != http.StatusConflict {
		t.Fatalf("double approve = %d, want 409", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+jitIDStr+"/reject", admin2Cookie, `{}`, nil); rec.Code != http.StatusConflict {
		t.Fatalf("reject already approved = %d, want 409", rec.Code)
	}

	// 9. Approve runbook_exec when payload_summary is malformed or runbook was deleted -> 409 payload_modified.
	badRBReq, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:            approvals.KindRunbookExec,
		RequesterUserID: &op1.ID,
		TargetServerIDs: []int64{srvDTO.ID},
		Capabilities:    []string{approvals.CapabilityRunbook},
		Reason:          "Malformed runbook summary test",
		PayloadSummary:  map[string]any{"no_runbook_id": true},
		PayloadDigest:   "abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(badRBReq.ID, 10)+"/approve", admin1Cookie, `{}`, nil); rec.Code != http.StatusConflict {
		t.Fatalf("approve malformed runbook summary = %d, want 409", rec.Code)
	}
	deletedRBReq, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:            approvals.KindRunbookExec,
		RequesterUserID: &op1.ID,
		TargetServerIDs: []int64{srvDTO.ID},
		Capabilities:    []string{approvals.CapabilityRunbook},
		Reason:          "Deleted runbook test case",
		PayloadSummary:  map[string]any{"runbook_id": int64(999999)},
		PayloadDigest:   "abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(deletedRBReq.ID, 10)+"/approve", admin1Cookie, `{}`, nil); rec.Code != http.StatusConflict {
		t.Fatalf("approve deleted runbook = %d, want 409", rec.Code)
	}

	// 10. MCP action approval when execution fails -> records failed outcome cleanly (200 OK).
	mcpFailH := NewHandler(Deps{
		Log:  testLog,
		Auth: authSvc,
		MCP:  failingMCPExecutor{execErr: io.ErrUnexpectedEOF},
		Approvals: &ApprovalsDeps{
			DB:    db,
			Store: approvalsStore,
			Audit: auditStore,
			Now:   func() time.Time { return fixedNow },
		},
	})
	mcpReq, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:            approvals.KindMCPAction,
		TargetServerIDs: []int64{srvDTO.ID},
		Reason:          "MCP failing execution recording test",
		PayloadSummary:  map[string]any{"tool_name": "snooze_alert"},
		PayloadDigest:   "0123456789abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	failApproveReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(mcpReq.ID, 10)+"/approve", strings.NewReader(`{}`))
	failApproveReq.Header.Set("Content-Type", "application/json")
	failApproveReq.AddCookie(admin1Cookie)
	failApproveRec := httptest.NewRecorder()
	mcpFailH.ServeHTTP(failApproveRec, failApproveReq)
	if failApproveRec.Code != http.StatusOK || !strings.Contains(failApproveRec.Body.String(), `"status":"failed"`) {
		t.Fatalf("approve with failing mcp exec = %d %s", failApproveRec.Code, failApproveRec.Body.String())
	}

	// 11. Unavailable Approvals/Audit dependencies return 503.
	noStoreH := NewHandler(Deps{Log: testLog, Auth: authSvc, Approvals: &ApprovalsDeps{}})
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/approvals"},
		{http.MethodGet, "/api/v1/approvals/1"},
		{http.MethodPost, "/api/v1/approvals/jit"},
		{http.MethodPost, "/api/v1/approvals/1/approve"},
		{http.MethodPost, "/api/v1/approvals/1/reject"},
		{http.MethodPost, "/api/v1/approvals/1/cancel"},
		{http.MethodPost, "/api/v1/approvals/1/revoke"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		req.AddCookie(admin1Cookie)
		rec := httptest.NewRecorder()
		noStoreH.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("no-store %s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}

	// 12. PATCH /api/mcp/tokens/{id} validation & error mapping (httpapi/mcp_tokens.go).
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/api/mcp/tokens/bad", `{"approval_mode":"none"}`, http.StatusBadRequest},
		{"/api/mcp/tokens/0", `{"approval_mode":"none"}`, http.StatusBadRequest},
		{"/api/mcp/tokens/999999", `{"unknown":1}`, http.StatusBadRequest},
		{"/api/mcp/tokens/999999", `{"approval_mode":"none"}`, http.StatusNotFound},
	} {
		rec := doReq(http.MethodPatch, tc.path, admin1Cookie, tc.body, nil)
		if rec.Code != tc.want {
			t.Fatalf("PATCH %s %s = %d %s, want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}
	for _, tc := range []struct {
		err  error
		want int
	}{
		{mcp.ErrMCPDisabled, http.StatusForbidden},
		{mcp.ErrInvalidInput, http.StatusBadRequest},
		{mcp.ErrForbidden, http.StatusForbidden},
		{mcp.ErrTokenNotFound, http.StatusNotFound},
		{mcp.ErrUnauthorized, http.StatusUnauthorized},
		{mcp.ErrAuditUnavailable, http.StatusServiceUnavailable},
		{io.ErrUnexpectedEOF, http.StatusInternalServerError},
	} {
		rec := httptest.NewRecorder()
		if !writeMCPTokenError(rec, Deps{Log: testLog}, tc.err) || rec.Code != tc.want {
			t.Fatalf("writeMCPTokenError(%v) = %d, want %d", tc.err, rec.Code, tc.want)
		}
	}

	// 13. Helper coverage: PublishApprovalNotification (all kinds + nil) & parseRunbookApprovalSummary.
	PublishApprovalNotification(ctx, Deps{}, approvals.ApprovalRequest{ID: 1})
	for _, kind := range []string{approvals.KindJITAccess, approvals.KindRunbookExec, approvals.KindMCPAction} {
		PublishApprovalNotification(ctx, Deps{Log: testLog, Notifications: notifDeps}, approvals.ApprovalRequest{
			ID: 50, Kind: kind, Reason: "Test notification", TargetServerIDs: []int64{srvDTO.ID},
		})
	}
	if _, _, ok := parseRunbookApprovalSummary(nil); ok {
		t.Fatal("nil summary should fail")
	}
	if id, params, ok := parseRunbookApprovalSummary(map[string]any{
		"runbook_id": int(7),
		"parameters": map[string]any{"env": "prod"},
	}); !ok || id != 7 || params["env"] != "prod" {
		t.Fatalf("parseRunbookApprovalSummary int = (%d, %v, %v)", id, params, ok)
	}
	if id, _, ok := parseRunbookApprovalSummary(map[string]any{"runbook_id": float64(9)}); !ok || id != 9 {
		t.Fatalf("parseRunbookApprovalSummary float64 = (%d, %v)", id, ok)
	}

	// Direct checkServerJITAccess fail-closed when Audit == nil.
	recNoAudit := httptest.NewRecorder()
	reqNoAudit := httptest.NewRequest(http.MethodPut, "/", nil).WithContext(context.WithValue(ctx, identityKey{}, op1.ToIdentity()))
	if _, ok := checkServerJITAccess(recNoAudit, reqNoAudit, Deps{Approvals: &ApprovalsDeps{DB: db}}, srvDTO.ID, approvals.CapabilitySFTPWrite); ok || recNoAudit.Code != http.StatusServiceUnavailable {
		t.Fatalf("checkServerJITAccess without audit = (%v, %d), want (false, 503)", ok, recNoAudit.Code)
	}
	// checkServerJITAccess for missing server returns true (handler returns 404).
	recMissing := httptest.NewRecorder()
	if _, ok := checkServerJITAccess(recMissing, reqNoAudit, Deps{Approvals: &ApprovalsDeps{DB: db, Audit: auditStore}}, 999999, approvals.CapabilitySFTPWrite); !ok {
		t.Fatal("missing server should fall through to handler 404")
	}

	// 14. Fail-closed 503 audit_unavailable when DB is wired but Audit == nil.
	noAuditH := NewHandler(Deps{Log: testLog, Auth: authSvc, Approvals: &ApprovalsDeps{DB: db, Store: approvalsStore}})
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/approvals/jit", `{}`},
		{http.MethodPost, "/api/v1/approvals/1/approve", `{}`},
		{http.MethodPost, "/api/v1/approvals/1/reject", `{}`},
		{http.MethodPost, "/api/v1/approvals/1/cancel", `{}`},
		{http.MethodPost, "/api/v1/approvals/1/revoke", `{}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.AddCookie(admin1Cookie)
		rec := httptest.NewRecorder()
		noAuditH.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("no-audit %s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}

	// 15. Defense-in-depth restricted ScopeFilter anti-enumeration (404) across GET, approve, reject, revoke.
	var otherGrpID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('iso-grp', 'iso-grp', NOW(), NOW()) RETURNING id`).Scan(&otherGrpID); err != nil {
		t.Fatal(err)
	}
	pendForScope, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:                     approvals.KindJITAccess,
		RequesterUserID:          &op1.ID,
		TargetServerIDs:          []int64{srvDTO.ID},
		Capabilities:             []string{approvals.CapabilityWebSSH},
		RequestedDurationMinutes: 30,
		Reason:                   "Scope boundary enforcement test",
	})
	if err != nil {
		t.Fatal(err)
	}
	pendScopeID := strconv.FormatInt(pendForScope.ID, 10)
	scopedAdminCtx := context.WithValue(
		auth.WithScopeFilter(ctx, auth.AccessScopeFilter{Unrestricted: false, GroupIDs: []int64{otherGrpID}}),
		identityKey{},
		admin1.ToIdentity(),
	)
	baseScopedDeps := Deps{Log: testLog, Approvals: &ApprovalsDeps{DB: db, Store: approvalsStore, Audit: auditStore}}
	{
		r := httptest.NewRequest(http.MethodGet, "/api/v1/approvals", nil).WithContext(scopedAdminCtx)
		rec := httptest.NewRecorder()
		handleListApprovals(baseScopedDeps)(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("scoped admin GET /approvals = %d", rec.Code)
		}
	}
	for name, fn := range map[string]http.HandlerFunc{
		"get":     handleGetApproval(baseScopedDeps),
		"approve": handleApproveRequest(baseScopedDeps),
		"reject":  handleRejectRequest(baseScopedDeps),
		"revoke":  handleRevokeGrant(baseScopedDeps),
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+pendScopeID, strings.NewReader(`{}`)).WithContext(scopedAdminCtx)
		r.SetPathValue("id", pendScopeID)
		rec := httptest.NewRecorder()
		fn(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("scoped admin %s out-of-scope = %d, want 404", name, rec.Code)
		}
	}

	// 16. Missing Runbooks / MCP service or tampered MCP digest on approve.
	noSubH := NewHandler(Deps{Log: testLog, Auth: authSvc, Approvals: &ApprovalsDeps{DB: db, Store: approvalsStore, Audit: auditStore}})
	rbPend, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:            approvals.KindRunbookExec,
		RequesterUserID: &op1.ID,
		TargetServerIDs: []int64{srvDTO.ID},
		Capabilities:    []string{approvals.CapabilityRunbook},
		Reason:          "No runbooks service wired test",
		PayloadSummary:  map[string]any{"runbook_id": rb.ID},
		PayloadDigest:   "abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	rbNoSvcReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(rbPend.ID, 10)+"/approve", strings.NewReader(`{}`))
	rbNoSvcReq.AddCookie(admin1Cookie)
	rbNoSvcRec := httptest.NewRecorder()
	noSubH.ServeHTTP(rbNoSvcRec, rbNoSvcReq)
	if rbNoSvcRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve runbook with nil Runbooks = %d, want 503", rbNoSvcRec.Code)
	}

	mcpPend, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:            approvals.KindMCPAction,
		TargetServerIDs: []int64{srvDTO.ID},
		Reason:          "MCP missing/tampered digest test",
		PayloadSummary:  map[string]any{"tool_name": "snooze_alert"},
		PayloadDigest:   "abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	mcpNoSvcReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(mcpPend.ID, 10)+"/approve", strings.NewReader(`{}`))
	mcpNoSvcReq.AddCookie(admin1Cookie)
	mcpNoSvcRec := httptest.NewRecorder()
	noSubH.ServeHTTP(mcpNoSvcRec, mcpNoSvcReq)
	if mcpNoSvcRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve mcp with nil MCP = %d, want 503", mcpNoSvcRec.Code)
	}

	mcpTamperH := NewHandler(Deps{
		Log:       testLog,
		Auth:      authSvc,
		MCP:       failingMCPExecutor{verifyErr: approvals.ErrPayloadModified},
		Approvals: &ApprovalsDeps{DB: db, Store: approvalsStore, Audit: auditStore},
	})
	mcpTamperReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(mcpPend.ID, 10)+"/approve", strings.NewReader(`{}`))
	mcpTamperReq.AddCookie(admin1Cookie)
	mcpTamperRec := httptest.NewRecorder()
	mcpTamperH.ServeHTTP(mcpTamperRec, mcpTamperReq)
	if mcpTamperRec.Code != http.StatusConflict {
		t.Fatalf("approve mcp tampered digest = %d, want 409", mcpTamperRec.Code)
	}

	// 17. Direct handler identity-missing (401) guards & nil ApprovalsDeps defaults.
	var nilDeps *ApprovalsDeps
	if nilDeps.store() != nil || nilDeps.clock().IsZero() {
		t.Fatal("nil ApprovalsDeps store/clock failed")
	}
	if (&ApprovalsDeps{DB: db}).store() == nil {
		t.Fatal("lazy ApprovalsDeps store creation failed")
	}
	baseDeps := Deps{Log: testLog, Approvals: &ApprovalsDeps{DB: db, Store: approvalsStore, Audit: auditStore}}
	for _, fn := range []http.HandlerFunc{
		handleListApprovals(baseDeps),
		handleGetApproval(baseDeps),
		handleRequestJITApproval(baseDeps),
		handleApproveRequest(baseDeps),
		handleRejectRequest(baseDeps),
		handleCancelRequest(baseDeps),
		handleRevokeGrant(baseDeps),
	} {
		rec := httptest.NewRecorder()
		fn(rec, httptest.NewRequest(http.MethodPost, "/api/v1/approvals/1", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated direct handler = %d, want 401", rec.Code)
		}
	}
	recUnauthJIT := httptest.NewRecorder()
	if _, ok := checkServerJITAccess(recUnauthJIT, httptest.NewRequest(http.MethodPut, "/", nil), baseDeps, srvDTO.ID, approvals.CapabilitySFTPWrite); ok || recUnauthJIT.Code != http.StatusUnauthorized {
		t.Fatalf("unauth checkServerJITAccess = (%v, %d), want (false, 401)", ok, recUnauthJIT.Code)
	}
	if _, ok := checkServerJITAccess(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/", nil), Deps{}, srvDTO.ID, approvals.CapabilitySFTPWrite); !ok {
		t.Fatal("nil Approvals checkServerJITAccess should pass through")
	}
	_ = admin1
}

type failingApprovalAudit struct {
	fail bool
	real *audit.Store
}

func (f *failingApprovalAudit) Insert(ctx context.Context, e audit.Event) error {
	if f.fail {
		return errors.New("audit down")
	}
	return f.real.Insert(ctx, e)
}

func (f *failingApprovalAudit) InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error {
	if f.fail {
		return errors.New("audit tx down")
	}
	return f.real.InsertTx(ctx, tx, e)
}

func TestP0SecurityHotfixHTTPE2E(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	testLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, testLog)
	realAudit := audit.NewStore(db)
	auditGate := &failingApprovalAudit{real: realAudit}
	serverStore := server.NewStore(db)
	serverSvc := server.NewService(serverStore, nil, nil, nil)
	approvalsStore := approvals.NewStore(db)
	sessionsReg := approvals.NewSessionRegistry()
	testCipher := vault.New(bytes.Repeat([]byte{0x61}, 32))

	scriptRunner := &recordingScriptRunner{}
	rbSvc := runbooks.NewService(runbooks.ServiceOptions{
		DB:       db,
		Audit:    realAudit,
		Resolver: noopRunbookResolver{},
		Runner:   scriptRunner,
		Log:      testLog,
	})
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = rbSvc.Shutdown(shutCtx)
	}()

	mcpSvc := mcp.NewService(mcp.Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        realAudit,
		Enabled:      true,
		RateLimitRPM: 60,
		Runbooks:     rbSvc,
		Approvals:    approvalsStore,
		Cipher:       testCipher,
	})

	h := NewHandler(Deps{
		Log:          testLog,
		Auth:         authSvc,
		Servers:      serverSvc,
		ScopeChecker: serverStore,
		Runbooks:     rbSvc,
		MCP:          mcpSvc,
		Approvals: &ApprovalsDeps{
			DB:       db,
			Store:    approvalsStore,
			Sessions: sessionsReg,
			Audit:    auditGate,
			Cipher:   testCipher,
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
	doReq := func(method, path string, cookie *http.Cookie, body string) *httptest.ResponseRecorder {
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
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	admin1 := createUser("p0-admin1", "admin1-secret-123", auth.RoleAdmin)
	_ = createUser("p0-admin2", "admin2-secret-123", auth.RoleAdmin)
	op1 := createUser("p0-op1", "op1-secret-123", auth.RoleOperator)
	admin1Cookie := login("p0-admin1", "admin1-secret-123")
	op1Cookie := login("p0-op1", "op1-secret-123")

	// 1. HIGH-01: JIT policy mutations on POST/PATCH /api/v1/servers strictly admin-only.
	if rec := doReq(http.MethodPost, "/api/v1/servers", op1Cookie, `{
		"name":"op-jit-try","hostname":"10.90.0.1","port":22,"username":"ops","authMethod":"ssh_key",
		"jit_approval_required":true
	}`); rec.Code != http.StatusForbidden {
		t.Fatalf("HIGH-01 operator create with JIT=true = %d %s, want 403", rec.Code, rec.Body.String())
	}
	srvRec := doReq(http.MethodPost, "/api/v1/servers", admin1Cookie, `{
		"name":"p0-prod","hostname":"10.90.0.2","port":22,"username":"ops","authMethod":"ssh_key",
		"jit_approval_required":true,"jit_max_duration_minutes":60,"jit_enforce_for_admins":false
	}`)
	if srvRec.Code != http.StatusCreated {
		t.Fatalf("admin create JIT server = %d %s", srvRec.Code, srvRec.Body.String())
	}
	var srvDTO serverResponse
	_ = json.Unmarshal(srvRec.Body.Bytes(), &srvDTO)
	srvIDStr := strconv.FormatInt(srvDTO.ID, 10)

	for _, patchBody := range []string{
		`{"jit_approval_required":false}`,
		`{"jit_max_duration_minutes":240}`,
		`{"jit_enforce_for_admins":true}`,
	} {
		if rec := doReq(http.MethodPatch, "/api/v1/servers/"+srvIDStr, op1Cookie, patchBody); rec.Code != http.StatusForbidden {
			t.Fatalf("HIGH-01 operator PATCH %s = %d %s, want 403", patchBody, rec.Code, rec.Body.String())
		}
	}
	// Operator MAY update non-JIT fields (even when echoing unchanged JIT fields).
	if rec := doReq(http.MethodPatch, "/api/v1/servers/"+srvIDStr, op1Cookie, `{
		"name":"p0-prod-renamed","jit_approval_required":true,"jit_max_duration_minutes":60,"jit_enforce_for_admins":false
	}`); rec.Code != http.StatusOK {
		t.Fatalf("HIGH-01 operator PATCH non-JIT = %d %s, want 200", rec.Code, rec.Body.String())
	}
	// Admin MAY modify JIT fields.
	if rec := doReq(http.MethodPatch, "/api/v1/servers/"+srvIDStr, admin1Cookie, `{"jit_approval_required":false}`); rec.Code != http.StatusOK {
		t.Fatalf("HIGH-01 admin PATCH JIT = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// 2. HIGH-02: Operator cannot self-relax MCP token policy via HTTP; run-now on require_approval queues 202.
	if rec := doReq(http.MethodPost, "/api/mcp/tokens", op1Cookie, `{
		"name":"op-none","expires_in_days":7,"scopes":["runbooks:execute"],"approval_mode":"none"
	}`); rec.Code != http.StatusForbidden {
		t.Fatalf("HIGH-02 operator POST /api/mcp/tokens none = %d %s, want 403", rec.Code, rec.Body.String())
	}
	opTokRec := doReq(http.MethodPost, "/api/mcp/tokens", op1Cookie, `{
		"name":"op-default","expires_in_days":7,"scopes":["runbooks:execute"]
	}`)
	if opTokRec.Code != http.StatusCreated {
		t.Fatalf("operator POST default token = %d %s", opTokRec.Code, opTokRec.Body.String())
	}
	var opTok mcp.CreateTokenResult
	_ = json.Unmarshal(opTokRec.Body.Bytes(), &opTok)
	if rec := doReq(http.MethodPatch, "/api/mcp/tokens/"+strconv.FormatInt(opTok.TokenInfo.ID, 10), op1Cookie, `{"approval_mode":"none"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("HIGH-02 operator PATCH token none = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// Create normal runbook -> schedule it -> flip require_approval=true -> run-now MUST return 202 pending_approval!
	rbNormRec := doReq(http.MethodPost, "/api/v1/runbooks", admin1Cookie, `{
		"name":"Sched Target RB","script":"echo scheduled","interpreter":"sh",
		"timeoutSeconds":30,"maxConcurrency":1,"defaultScopeType":"server","defaultScopeId":`+srvIDStr+`
	}`)
	if rbNormRec.Code != http.StatusCreated {
		t.Fatalf("create normal rb = %d %s", rbNormRec.Code, rbNormRec.Body.String())
	}
	var rbNorm runbooks.Runbook
	_ = json.Unmarshal(rbNormRec.Body.Bytes(), &rbNorm)
	schedRec := doReq(http.MethodPost, "/api/v1/runbook-schedules", admin1Cookie, `{
		"name":"Hourly Norm","runbookId":`+strconv.FormatInt(rbNorm.ID, 10)+`,
		"scheduleType":"recurring","cronExpr":"0 * * * *","timezone":"UTC","scopeMode":"inherit"
	}`)
	if schedRec.Code != http.StatusCreated {
		t.Fatalf("create schedule = %d %s", schedRec.Code, schedRec.Body.String())
	}
	var createdSched struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(schedRec.Body.Bytes(), &createdSched)
	if _, err := db.ExecContext(ctx, `UPDATE runbooks SET require_approval = TRUE WHERE id = $1`, rbNorm.ID); err != nil {
		t.Fatal(err)
	}
	runNowRec := doReq(http.MethodPost, "/api/v1/runbook-schedules/"+strconv.FormatInt(createdSched.ID, 10)+"/run-now", op1Cookie, `{}`)
	if runNowRec.Code != http.StatusAccepted || !strings.Contains(runNowRec.Body.String(), `"pending_approval"`) {
		t.Fatalf("HIGH-02 run-now on require_approval runbook = %d %s, want 202 pending_approval", runNowRec.Code, runNowRec.Body.String())
	}
	if scriptRunner.runs.Load() != 0 {
		t.Fatalf("run-now must not run SSH directly when require_approval=true")
	}

	// 3. HIGH-06 / T2 & T4: HITL runbook with secret:true parameter NEVER leaks secret in API and executes REAL secret (not [REDACTED])!
	const secretVal = "TopSecret-Token-9988"
	rbSecRec := doReq(http.MethodPost, "/api/v1/runbooks", admin1Cookie, `{
		"name":"Secret Deploy RB","script":"echo $API_TOKEN","interpreter":"sh",
		"timeoutSeconds":30,"maxConcurrency":1,"defaultScopeType":"server","defaultScopeId":`+srvIDStr+`,
		"require_approval":true,
		"parameters":[{"name":"API_TOKEN","label":"API Token","required":true,"secret":true}]
	}`)
	if rbSecRec.Code != http.StatusCreated {
		t.Fatalf("create secret rb = %d %s", rbSecRec.Code, rbSecRec.Body.String())
	}
	var rbSec runbooks.Runbook
	_ = json.Unmarshal(rbSecRec.Body.Bytes(), &rbSec)
	execSecRec := doReq(http.MethodPost, "/api/v1/runbooks/"+strconv.FormatInt(rbSec.ID, 10)+"/execute", op1Cookie, `{
		"scopeType":"server","scopeId":`+srvIDStr+`,"parameters":{"API_TOKEN":"`+secretVal+`"}
	}`)
	if execSecRec.Code != http.StatusAccepted {
		t.Fatalf("execute secret rb = %d %s", execSecRec.Code, execSecRec.Body.String())
	}
	var pendingSec struct {
		Approval approvals.ApprovalRequest `json:"approval"`
	}
	_ = json.Unmarshal(execSecRec.Body.Bytes(), &pendingSec)
	secReqIDStr := strconv.FormatInt(pendingSec.Approval.ID, 10)

	// GET /approvals and GET /approvals/{id} must NEVER expose raw secret, raw_arguments_json, or payload_enc.
	for _, path := range []string{"/api/v1/approvals", "/api/v1/approvals/" + secReqIDStr} {
		gRec := doReq(http.MethodGet, path, admin1Cookie, "")
		if gRec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, gRec.Code)
		}
		body := gRec.Body.String()
		if strings.Contains(body, secretVal) || strings.Contains(body, "raw_arguments_json") || strings.Contains(body, "payload_enc") {
			t.Fatalf("HIGH-06 GET %s leaked secret/payload_enc: %s", path, body)
		}
	}
	// DB payload_enc must be populated while pending.
	var encBefore sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT payload_enc FROM approval_requests WHERE id = $1`, pendingSec.Approval.ID).Scan(&encBefore); err != nil {
		t.Fatal(err)
	}
	if !encBefore.Valid || encBefore.String == "" || strings.Contains(encBefore.String, secretVal) {
		t.Fatalf("expected encrypted payload_enc without plaintext secret, got %+v", encBefore)
	}

	// Approve -> must decrypt real secret, clear DB payload_enc, and pass REAL secret value to SSH runner!
	approveSecRec := doReq(http.MethodPost, "/api/v1/approvals/"+secReqIDStr+"/approve", admin1Cookie, `{"decision_note":"approved secret run"}`)
	if approveSecRec.Code != http.StatusOK {
		t.Fatalf("approve secret runbook = %d %s", approveSecRec.Code, approveSecRec.Body.String())
	}
	var encAfter sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT payload_enc FROM approval_requests WHERE id = $1`, pendingSec.Approval.ID).Scan(&encAfter); err != nil {
		t.Fatal(err)
	}
	if encAfter.Valid {
		t.Fatalf("expected payload_enc NULL after approve, got %q", encAfter.String)
	}
	deadline := time.Now().Add(3 * time.Second)
	for scriptRunner.runs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if scriptRunner.runs.Load() != 1 {
		t.Fatalf("expected 1 runbook execution after approve, got %d", scriptRunner.runs.Load())
	}
	gotEnv := scriptRunner.lastEnv()
	if gotEnv["API_TOKEN"] != secretVal {
		t.Fatalf("HIGH-06/T4 secret param env = %q, want real secret %q (never [REDACTED])", gotEnv["API_TOKEN"], secretVal)
	}

	// 4. HIGH-07 / T5: Approve rejects Web KindRunbookExec if requester was demoted to viewer!
	execDemoteRec := doReq(http.MethodPost, "/api/v1/runbooks/"+strconv.FormatInt(rbSec.ID, 10)+"/execute", op1Cookie, `{
		"scopeType":"server","scopeId":`+srvIDStr+`,"parameters":{"API_TOKEN":"`+secretVal+`"}
	}`)
	if execDemoteRec.Code != http.StatusAccepted {
		t.Fatalf("queue second secret rb = %d %s", execDemoteRec.Code, execDemoteRec.Body.String())
	}
	var pendingDemote struct {
		Approval approvals.ApprovalRequest `json:"approval"`
	}
	_ = json.Unmarshal(execDemoteRec.Body.Bytes(), &pendingDemote)
	if _, err := db.ExecContext(ctx, `UPDATE users SET role = 'viewer' WHERE id = $1`, op1.ID); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(pendingDemote.Approval.ID, 10)+"/approve", admin1Cookie, `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("HIGH-07/T5 approve after requester demoted to viewer = %d %s, want 403", rec.Code, rec.Body.String())
	}
	// Restore op1 role to operator.
	if _, err := db.ExecContext(ctx, `UPDATE users SET role = 'operator' WHERE id = $1`, op1.ID); err != nil {
		t.Fatal(err)
	}

	// 5. HIGH-07 / T6: handleRevokeGrant commits tx BEFORE revoking active WebSSH sessions!
	jitReq, err := approvalsStore.CreateRequest(ctx, approvals.CreateRequestInput{
		Kind:                     approvals.KindJITAccess,
		RequesterUserID:          &op1.ID,
		TargetServerIDs:          []int64{srvDTO.ID},
		Capabilities:             []string{approvals.CapabilityWebSSH},
		RequestedDurationMinutes: 30,
		Reason:                   "Verify revoke tx commit order before session disconnect",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvalsStore.ApproveRequest(ctx, jitReq.ID, admin1.ID, "ok", "", ""); err != nil {
		t.Fatal(err)
	}
	var disconnected atomic.Bool
	sessionsReg.Register(op1.ID, srvDTO.ID, "sess-t6", func() {
		disconnected.Store(true)
	})
	auditGate.fail = true
	revokeFailRec := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(jitReq.ID, 10)+"/revoke", admin1Cookie, `{"decision_note":"should fail audit"}`)
	if revokeFailRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("T6 revoke with failing audit = %d %s, want 503", revokeFailRec.Code, revokeFailRec.Body.String())
	}
	if disconnected.Load() {
		t.Fatal("T6 WebSSH session MUST NOT be disconnected when revoke tx/audit fails!")
	}
	auditGate.fail = false
	revokeOKRec := doReq(http.MethodPost, "/api/v1/approvals/"+strconv.FormatInt(jitReq.ID, 10)+"/revoke", admin1Cookie, `{"decision_note":"revoke now"}`)
	if revokeOKRec.Code != http.StatusOK {
		t.Fatalf("T6 revoke with working audit = %d %s, want 200", revokeOKRec.Code, revokeOKRec.Body.String())
	}
	if !disconnected.Load() {
		t.Fatal("T6 WebSSH session MUST be disconnected after revoke tx commits!")
	}
}
