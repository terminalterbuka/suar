package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/logs"
	"suar/internal/terminal"
)

type fakeUsersService struct {
	listResult   auth.UserListResult
	listErr      error
	createResult auth.UserRecord
	createErr    error
	updateDown   bool
	updateResult auth.UserRecord
	updateErr    error
	scopeResult  auth.UserRecord
	scopeErr     error
	disableRec   auth.UserRecord
	disableRev   int64
	disableErr   error
	enableResult auth.UserRecord
	enableErr    error
	deleteErr    error
	resetRec     auth.UserRecord
	resetRev     int64
	resetErr     error
	revokeRec    auth.UserRecord
	revokeRev    int64
	revokeErr    error
	reset2FARec  auth.UserRecord
	reset2FARev  int64
	reset2FAErr  error
	changeRev    int64
	changeErr    error

	lastQuery       auth.UserListQuery
	lastTokenHash   string
	lastActorID     int64
	lastTargetID    int64
	changePassCalls int
}

func (f *fakeUsersService) ListUsers(_ context.Context, q auth.UserListQuery) (auth.UserListResult, error) {
	f.lastQuery = q
	return f.listResult, f.listErr
}

func (f *fakeUsersService) CreateUser(_ context.Context, actorID int64, _ string, _ string, _ auth.Role) (auth.UserRecord, error) {
	f.lastActorID = actorID
	return f.createResult, f.createErr
}

func (f *fakeUsersService) UpdateRole(_ context.Context, actorID, targetID int64, _ auth.Role) (bool, auth.UserRecord, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.updateDown, f.updateResult, f.updateErr
}

func (f *fakeUsersService) UpdateScope(_ context.Context, actorID, targetID int64, _ string, _, _ []int64) (auth.UserRecord, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.scopeResult, f.scopeErr
}

func (f *fakeUsersService) DisableUser(_ context.Context, actorID, targetID int64) (auth.UserRecord, int64, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.disableRec, f.disableRev, f.disableErr
}

func (f *fakeUsersService) EnableUser(_ context.Context, actorID, targetID int64) (auth.UserRecord, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.enableResult, f.enableErr
}

func (f *fakeUsersService) DeleteUser(_ context.Context, actorID, targetID int64) error {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.deleteErr
}

func (f *fakeUsersService) ResetPassword(_ context.Context, actorID, targetID int64, tokenHash, _ string) (auth.UserRecord, int64, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	f.lastTokenHash = tokenHash
	return f.resetRec, f.resetRev, f.resetErr
}

func (f *fakeUsersService) RevokeSessions(_ context.Context, actorID, targetID int64) (auth.UserRecord, int64, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.revokeRec, f.revokeRev, f.revokeErr
}

func (f *fakeUsersService) ResetTwoFactor(_ context.Context, actorID, targetID int64) (auth.UserRecord, int64, error) {
	f.lastActorID = actorID
	f.lastTargetID = targetID
	return f.reset2FARec, f.reset2FARev, f.reset2FAErr
}

func (f *fakeUsersService) ChangePassword(_ context.Context, userID int64, tokenHash, _, _ string) (int64, error) {
	f.changePassCalls++
	f.lastActorID = userID
	f.lastTokenHash = tokenHash
	return f.changeRev, f.changeErr
}

type fakeAuditQueryService struct {
	result    audit.QueryResult
	err       error
	lastQuery audit.QueryParams
	calls     int
}

func (f *fakeAuditQueryService) ListEvents(_ context.Context, q audit.QueryParams) (audit.QueryResult, error) {
	f.calls++
	f.lastQuery = q
	return f.result, f.err
}

type fakeTermResolver struct {
	sessions map[string]terminal.Identity
}

func (f fakeTermResolver) BySessionHash(_ context.Context, hash string) (terminal.Identity, error) {
	id, ok := f.sessions[hash]
	if !ok {
		return terminal.Identity{}, auth.ErrUnauthenticated
	}
	return id, nil
}

type fakeTermRevalidator struct{}

func (fakeTermRevalidator) Revalidate(_ context.Context, _ string, _ int64, _ string) (terminal.RevocationReason, error) {
	return "", nil
}

type fakeLogsResolver struct {
	sessions map[string]logs.Identity
}

func (f fakeLogsResolver) BySessionHash(_ context.Context, hash string) (logs.Identity, error) {
	id, ok := f.sessions[hash]
	if !ok {
		return logs.Identity{}, auth.ErrUnauthenticated
	}
	return id, nil
}

type fakeLogsRevalidator struct{}

func (fakeLogsRevalidator) Revalidate(_ context.Context, _ string, _ int64, _ string) (logs.RevocationReason, error) {
	return "", nil
}

type noopLogsAudit struct{}

func (noopLogsAudit) Insert(_ context.Context, _ audit.Event) error { return nil }

func sampleUserRecord(id int64, username string, role auth.Role, disabled bool) auth.UserRecord {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var disabledAt *time.Time
	if disabled {
		t := now.Add(time.Minute)
		disabledAt = &t
	}
	return auth.UserRecord{
		User: auth.User{
			ID:           id,
			Username:     username,
			PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$shouldneverleak$hash",
			Role:         role,
			DisabledAt:   disabledAt,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		ActiveSessions: 1,
	}
}

func newUsersAuditHandler(role auth.Role, usersSvc UsersService, auditSvc AuditQueryService, term *TerminalDeps, logsDeps *LogsDeps) http.Handler {
	authSvc := &fakeAuth{
		loginUser: auth.Identity{ID: 1, Username: "actor", Role: role},
	}
	return NewHandler(Deps{
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:       authSvc,
		Users:      usersSvc,
		AuditQuery: auditSvc,
		Terminal:   term,
		Logs:       logsDeps,
	})
}

func doAuthReq(h http.Handler, method, target, body, origin string, withCookie bool) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, reader)
	req.Host = "suar.example"
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if withCookie {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "session-token-123"})
	}
	h.ServeHTTP(rec, req)
	return rec
}

func TestUsersAndAuditRBACAndCSRF(t *testing.T) {
	usersSvc := &fakeUsersService{
		listResult:   auth.UserListResult{Users: []auth.UserRecord{sampleUserRecord(1, "actor", auth.RoleAdmin, false)}},
		createResult: sampleUserRecord(2, "bob", auth.RoleOperator, false),
		updateResult: sampleUserRecord(2, "bob", auth.RoleViewer, false),
		scopeResult:  sampleUserRecord(2, "bob", auth.RoleViewer, false),
		disableRec:   sampleUserRecord(2, "bob", auth.RoleViewer, true),
		enableResult: sampleUserRecord(2, "bob", auth.RoleViewer, false),
		resetRec:     sampleUserRecord(2, "bob", auth.RoleViewer, false),
		revokeRec:    sampleUserRecord(2, "bob", auth.RoleViewer, false),
		reset2FARec:  sampleUserRecord(2, "bob", auth.RoleViewer, false),
	}
	auditSvc := &fakeAuditQueryService{
		result: audit.QueryResult{
			Filters: audit.FiltersMetadata{Actions: []string{}, Users: []audit.FilterUser{}},
		},
	}

	adminRoutes := []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/api/v1/users", "", http.StatusOK},
		{http.MethodPost, "/api/v1/users", `{"username":"bob","password":"password123","role":"operator"}`, http.StatusCreated},
		{http.MethodPatch, "/api/v1/users/2/role", `{"role":"viewer"}`, http.StatusOK},
		{http.MethodPut, "/api/v1/users/2/scope", `{"accessScope":"restricted","groupIds":[1],"tagIds":[]}`, http.StatusOK},
		{http.MethodPost, "/api/v1/users/2/disable", "", http.StatusOK},
		{http.MethodPost, "/api/v1/users/2/enable", "", http.StatusOK},
		{http.MethodPost, "/api/v1/users/2/reset-password", `{"password":"newpassword123"}`, http.StatusOK},
		{http.MethodPost, "/api/v1/users/2/revoke-sessions", "", http.StatusOK},
		{http.MethodPost, "/api/v1/users/2/reset-2fa", "", http.StatusOK},
		{http.MethodGet, "/api/v1/audit-events", "", http.StatusOK},
	}

	for _, tc := range adminRoutes {
		// Unauthenticated -> 401.
		hAdmin := newUsersAuditHandler(auth.RoleAdmin, usersSvc, auditSvc, nil, nil)
		rec := doAuthReq(hAdmin, tc.method, tc.path, tc.body, "", false)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", tc.method, tc.path, rec.Code)
		}

		// Viewer and Operator -> 403.
		for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator} {
			h := newUsersAuditHandler(role, usersSvc, auditSvc, nil, nil)
			rec := doAuthReq(h, tc.method, tc.path, tc.body, "", true)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s %s = %d, want 403", role, tc.method, tc.path, rec.Code)
			}
		}

		// Admin -> expected status, and never leaks PasswordHash.
		rec = doAuthReq(hAdmin, tc.method, tc.path, tc.body, "https://suar.example", true)
		if rec.Code != tc.want {
			t.Fatalf("admin %s %s = %d, want %d: %s", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
		raw := rec.Body.String()
		for _, secret := range []string{"passwordHash", "PasswordHash", "password_hash", "shouldneverleak", "argon2"} {
			if strings.Contains(raw, secret) {
				t.Fatalf("response for %s %s leaked %q: %s", tc.method, tc.path, secret, raw)
			}
		}

		// Cross-origin CSRF rejection on state-changing routes.
		if tc.method != http.MethodGet {
			csrfRec := doAuthReq(hAdmin, tc.method, tc.path, tc.body, "https://evil.example", true)
			if csrfRec.Code != http.StatusForbidden {
				t.Fatalf("cross-origin %s %s = %d, want 403", tc.method, tc.path, csrfRec.Code)
			}
		}
	}

	// Self-service password change works for viewer and operator, rejects cross-origin.
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator, auth.RoleAdmin} {
		h := newUsersAuditHandler(role, usersSvc, auditSvc, nil, nil)
		rec := doAuthReq(h, http.MethodPost, "/api/v1/auth/password", `{"currentPassword":"old","newPassword":"newpassword123"}`, "https://suar.example", true)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s change password = %d, want 200: %s", role, rec.Code, rec.Body.String())
		}
		if usersSvc.lastTokenHash != auth.HashToken("session-token-123") {
			t.Fatalf("ChangePassword tokenHash = %q, want %q", usersSvc.lastTokenHash, auth.HashToken("session-token-123"))
		}
		csrfRec := doAuthReq(h, http.MethodPost, "/api/v1/auth/password", `{"currentPassword":"old","newPassword":"newpassword123"}`, "https://evil.example", true)
		if csrfRec.Code != http.StatusForbidden {
			t.Fatalf("cross-origin change password = %d, want 403", csrfRec.Code)
		}
	}
}

func TestUsersErrorMappingAndBodyValidation(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantSlug string
	}{
		{"self", auth.ErrSelfActionForbidden, http.StatusBadRequest, "self_action_forbidden"},
		{"primary_admin_delete", auth.ErrPrimaryAdminProtected, http.StatusConflict, "primary_admin_protected"},
		{"primary_admin_role", auth.ErrPrimaryAdminRoleProtected, http.StatusConflict, "primary_admin_protected"},
		{"last_admin", auth.ErrLastAdminProtected, http.StatusConflict, "last_admin_protected"},
		{"dup", auth.ErrDuplicateUsername, http.StatusConflict, "already_exists"},
		{"not_found", auth.ErrNoUser, http.StatusNotFound, "not_found"},
		{"bad_creds", auth.ErrInvalidCredentials, http.StatusUnauthorized, "invalid_credentials"},
		{"audit_down", auth.ErrAuditUnavailable, http.StatusServiceUnavailable, "audit_unavailable"},
		{"invalid_input", auth.ErrInvalidUserInput, http.StatusBadRequest, "invalid_request"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &fakeUsersService{updateErr: tc.err, changeErr: tc.err}
			h := newUsersAuditHandler(auth.RoleAdmin, svc, nil, nil, nil)
			rec := doAuthReq(h, http.MethodPatch, "/api/v1/users/2/role", `{"role":"viewer"}`, "", true)
			if rec.Code != tc.wantCode {
				t.Fatalf("code = %d, want %d: %s", rec.Code, tc.wantCode, rec.Body.String())
			}
			var body ErrorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Error.Code != tc.wantSlug {
				t.Fatalf("error code = %q, want %q", body.Error.Code, tc.wantSlug)
			}
		})
	}

	// DELETE /api/v1/users/{id} returns 204 on success and 409 primary_admin_protected when protected.
	delSvc := &fakeUsersService{}
	delH := newUsersAuditHandler(auth.RoleAdmin, delSvc, nil, nil, nil)
	delRec := doAuthReq(delH, http.MethodDelete, "/api/v1/users/2", "", "", true)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /users/2 = %d, want 204: %s", delRec.Code, delRec.Body.String())
	}
	delSvc.deleteErr = auth.ErrPrimaryAdminProtected
	protRec := doAuthReq(delH, http.MethodDelete, "/api/v1/users/1", "", "", true)
	if protRec.Code != http.StatusConflict {
		t.Fatalf("DELETE /users/1 = %d, want 409: %s", protRec.Code, protRec.Body.String())
	}

	// HIGH-03: ResetPassword, ResetTwoFactor, RevokeSessions targeting primary admin return 403 primary_admin_protected.
	primSvc := &fakeUsersService{
		resetErr:    auth.ErrPrimaryAdminProtected,
		revokeErr:   auth.ErrPrimaryAdminProtected,
		reset2FAErr: auth.ErrPrimaryAdminProtected,
	}
	primH := newUsersAuditHandler(auth.RoleAdmin, primSvc, nil, nil, nil)
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/users/1/reset-password", `{"password":"newpassword123"}`},
		{"/api/v1/users/1/reset-2fa", ""},
		{"/api/v1/users/1/revoke-sessions", ""},
	} {
		r := doAuthReq(primH, http.MethodPost, tc.path, tc.body, "", true)
		if r.Code != http.StatusForbidden {
			t.Fatalf("POST %s primary protected = %d, want 403: %s", tc.path, r.Code, r.Body.String())
		}
		var eb ErrorBody
		if err := json.Unmarshal(r.Body.Bytes(), &eb); err != nil || eb.Error.Code != "primary_admin_protected" {
			t.Fatalf("POST %s body = %s, want primary_admin_protected", tc.path, r.Body.String())
		}
	}

	// Unknown JSON field rejected.
	h := newUsersAuditHandler(auth.RoleAdmin, &fakeUsersService{}, nil, nil, nil)
	rec := doAuthReq(h, http.MethodPost, "/api/v1/users", `{"username":"bob","password":"password123","role":"viewer","extra":1}`, "", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field code = %d, want 400", rec.Code)
	}

	// Oversized body rejected with 413.
	big := `{"username":"` + strings.Repeat("a", maxUserBody+10) + `"}`
	rec = doAuthReq(h, http.MethodPost, "/api/v1/users", big, "", true)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body code = %d, want 413", rec.Code)
	}

	// Invalid ID rejected with 404.
	rec = doAuthReq(h, http.MethodPost, "/api/v1/users/0/disable", "", "", true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("id=0 code = %d, want 404", rec.Code)
	}
}

func TestUsersKillUserHooksOnRegistries(t *testing.T) {
	ctx := context.Background()
	termReg := terminal.NewRegistry(terminal.Options{
		Limits: terminal.DefaultLimits(),
		IdentityResolver: fakeTermResolver{sessions: map[string]terminal.Identity{
			"h9":  {UserID: 9, Role: string(auth.RoleOperator)},
			"h10": {UserID: 10, Role: string(auth.RoleOperator)},
		}},
		Audit:       &terminalAudit{},
		Revalidator: fakeTermRevalidator{},
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	logsReg := logs.NewRegistry(logs.RegistryOptions{
		IdentityResolver: fakeLogsResolver{sessions: map[string]logs.Identity{
			"h9":  {UserID: 9, Role: string(auth.RoleOperator)},
			"h10": {UserID: 10, Role: string(auth.RoleOperator)},
		}},
		Audit:       noopLogsAudit{},
		Revalidator: fakeLogsRevalidator{},
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	reserveFor := func(hash string) {
		ts, err := termReg.Reserve(ctx, hash, 1, "fp")
		if err != nil {
			t.Fatalf("term reserve %s: %v", hash, err)
		}
		ts.BeginAudit()
		ls, err := logsReg.Reserve(ctx, hash, 1, "fp", logs.SnapshotRequest{
			Source: logs.SourceJournald, Target: "sshd", Lines: 50,
		})
		if err != nil {
			t.Fatalf("logs reserve %s: %v", hash, err)
		}
		ls.BeginAudit()
	}

	// User 10 is control and must stay untouched.
	reserveFor("h10")
	reserveFor("h9")
	if termReg.Count() != 2 || logsReg.Count() != 2 {
		t.Fatalf("counts before = %d/%d, want 2/2", termReg.Count(), logsReg.Count())
	}

	svc := &fakeUsersService{
		updateDown:   false, // upgrade / lateral: should NOT kill user 9
		updateResult: sampleUserRecord(9, "target", auth.RoleAdmin, false),
		scopeResult:  sampleUserRecord(9, "target", auth.RoleViewer, false),
		disableRec:   sampleUserRecord(9, "target", auth.RoleViewer, true),
		resetRec:     sampleUserRecord(9, "target", auth.RoleViewer, false),
		revokeRec:    sampleUserRecord(9, "target", auth.RoleViewer, false),
		reset2FARec:  sampleUserRecord(9, "target", auth.RoleViewer, false),
	}
	h := newUsersAuditHandler(auth.RoleAdmin, svc, nil,
		&TerminalDeps{Registry: termReg},
		&LogsDeps{Registry: logsReg},
	)

	// Non-downgrade role update leaves sessions open.
	rec := doAuthReq(h, http.MethodPatch, "/api/v1/users/9/role", `{"role":"admin"}`, "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 2 || logsReg.Count() != 2 {
		t.Fatalf("non-downgrade code=%d counts=%d/%d", rec.Code, termReg.Count(), logsReg.Count())
	}

	// Downgrade kills user 9 streams only.
	svc.updateDown = true
	rec = doAuthReq(h, http.MethodPatch, "/api/v1/users/9/role", `{"role":"viewer"}`, "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 1 || logsReg.Count() != 1 {
		t.Fatalf("downgrade code=%d counts=%d/%d, want 200 and 1/1", rec.Code, termReg.Count(), logsReg.Count())
	}

	// Disable kills user 9 streams.
	reserveFor("h9")
	rec = doAuthReq(h, http.MethodPost, "/api/v1/users/9/disable", "", "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 1 || logsReg.Count() != 1 {
		t.Fatalf("disable code=%d counts=%d/%d, want 200 and 1/1", rec.Code, termReg.Count(), logsReg.Count())
	}

	// Revoke sessions kills user 9 streams.
	reserveFor("h9")
	rec = doAuthReq(h, http.MethodPost, "/api/v1/users/9/revoke-sessions", "", "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 1 || logsReg.Count() != 1 {
		t.Fatalf("revoke-sessions code=%d counts=%d/%d, want 200 and 1/1", rec.Code, termReg.Count(), logsReg.Count())
	}

	// Reset password on another user (targetID=9 != actorID=1) kills user 9 streams.
	reserveFor("h9")
	rec = doAuthReq(h, http.MethodPost, "/api/v1/users/9/reset-password", `{"password":"newpassword123"}`, "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 1 || logsReg.Count() != 1 {
		t.Fatalf("reset-password code=%d counts=%d/%d, want 200 and 1/1", rec.Code, termReg.Count(), logsReg.Count())
	}

	// Reset 2FA on another user kills user 9 streams.
	reserveFor("h9")
	rec = doAuthReq(h, http.MethodPost, "/api/v1/users/9/reset-2fa", "", "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 1 || logsReg.Count() != 1 {
		t.Fatalf("reset-2fa code=%d counts=%d/%d, want 200 and 1/1", rec.Code, termReg.Count(), logsReg.Count())
	}

	// Scope update on another user kills user 9 streams.
	reserveFor("h9")
	rec = doAuthReq(h, http.MethodPut, "/api/v1/users/9/scope", `{"accessScope":"restricted","groupIds":[],"tagIds":[]}`, "", true)
	if rec.Code != http.StatusOK || termReg.Count() != 1 || logsReg.Count() != 1 {
		t.Fatalf("update-scope code=%d counts=%d/%d, want 200 and 1/1", rec.Code, termReg.Count(), logsReg.Count())
	}
}

func TestAuditEventsEndpointValidationAndMapping(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	uid := int64(2)
	uname := "alice"
	urole := "admin"
	rid := int64(7)

	auditSvc := &fakeAuditQueryService{
		result: audit.QueryResult{
			Items: []audit.EventRecord{
				{
					ID:            11,
					UserID:        &uid,
					Username:      &uname,
					UserRole:      &urole,
					Action:        audit.ActionUserCreated,
					ResourceType:  audit.ResourceTypeUser,
					ResourceID:    &rid,
					Outcome:       audit.OutcomeSuccess,
					CorrelationID: "corr-11",
					Metadata:      map[string]any{"role": "operator"},
					CreatedAt:     now,
				},
				{
					ID:            10,
					Action:        audit.ActionMonitoringRefreshCompleted,
					ResourceType:  audit.ResourceTypeServer,
					Outcome:       audit.OutcomeSuccess,
					CorrelationID: "corr-10",
					Metadata:      nil,
					CreatedAt:     now.Add(-time.Minute),
				},
			},
			Pagination: audit.Pagination{Page: 2, PageSize: 10, Total: 12, TotalPages: 2},
			Filters: audit.FiltersMetadata{
				Actions: []string{audit.ActionMonitoringRefreshCompleted, audit.ActionUserCreated},
				Users:   []audit.FilterUser{{ID: 2, Username: "alice", Role: "admin"}},
			},
		},
	}

	h := newUsersAuditHandler(auth.RoleAdmin, nil, auditSvc, nil, nil)

	badQueries := []string{
		"/api/v1/audit-events?userId=0",
		"/api/v1/audit-events?userId=abc",
		"/api/v1/audit-events?from=not-a-date",
		"/api/v1/audit-events?to=not-a-date",
		"/api/v1/audit-events?page=0",
		"/api/v1/audit-events?pageSize=101",
		"/api/v1/audit-events?page=1&page=2",
	}
	for _, target := range badQueries {
		rec := doAuthReq(h, http.MethodGet, target, "", "", true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400: %s", target, rec.Code, rec.Body.String())
		}
	}
	if auditSvc.calls != 0 {
		t.Fatalf("invalid queries reached service %d times", auditSvc.calls)
	}

	rec := doAuthReq(h, http.MethodGet, "/api/v1/audit-events?q=alice&action=users&userId=2&from=2026-12-10T00:00:00Z&to=2026-12-11T00:00:00Z&page=2&pageSize=10", "", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET valid audit-events = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if auditSvc.lastQuery.UserID != 2 || auditSvc.lastQuery.Page != 2 || auditSvc.lastQuery.PageSize != 10 || auditSvc.lastQuery.From == nil || auditSvc.lastQuery.To == nil {
		t.Fatalf("forwarded query = %+v", auditSvc.lastQuery)
	}

	var resp auditEventsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 2 || resp.Items[0].CreatedAt != "2026-12-10T15:30:00Z" {
		t.Fatalf("resp items = %+v", resp.Items)
	}
	if resp.Items[1].Username != nil || resp.Items[1].UserRole != nil || resp.Items[1].ResourceID != nil || resp.Items[1].Metadata != nil {
		t.Fatalf("nil fields not preserved as null: %+v", resp.Items[1])
	}
	if resp.Pagination.Total != 12 || resp.Pagination.TotalPages != 2 || len(resp.Filters.Actions) != 2 || len(resp.Filters.Users) != 1 {
		t.Fatalf("resp metadata = %+v", resp)
	}
}

func TestUsersAndAuthMeExposeIsOwner(t *testing.T) {
	now := time.Now().UTC()
	usersSvc := &fakeUsersService{
		listResult: auth.UserListResult{
			Users: []auth.UserRecord{
				{User: auth.User{ID: 1, Username: "primary_admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll, CreatedAt: now, UpdatedAt: now}, IsPrimary: true},
				{User: auth.User{ID: 2, Username: "extra_admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll, CreatedAt: now, UpdatedAt: now}, IsPrimary: false},
				{User: auth.User{ID: 3, Username: "op_user", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll, CreatedAt: now, UpdatedAt: now}, IsPrimary: false},
				{User: auth.User{ID: 4, Username: "view_user", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll, CreatedAt: now, UpdatedAt: now}, IsPrimary: false},
			},
			Summary: auth.UserSummary{Total: 4, Active: 4, Admins: 2},
		},
		createResult: auth.UserRecord{
			User:      auth.User{ID: 5, Username: "new_op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll, CreatedAt: now, UpdatedAt: now},
			IsPrimary: false,
		},
	}

	// Primary admin calling GET /api/v1/auth/me and GET /api/v1/users.
	primaryAuth := &fakeAuth{
		loginUser: auth.Identity{ID: 1, Username: "primary_admin", Role: auth.RoleAdmin, IsOwner: true, AccessScope: auth.AccessScopeAll},
	}
	hPrimary := NewHandler(Deps{
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:  primaryAuth,
		Users: usersSvc,
	})

	meRec := doAuthReq(hPrimary, http.MethodGet, "/api/v1/auth/me", "", "", true)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me = %d: %s", meRec.Code, meRec.Body.String())
	}
	var meResp map[string]any
	if err := json.Unmarshal(meRec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if got, ok := meResp["is_owner"].(bool); !ok || !got {
		t.Fatalf("primary admin /auth/me is_owner = %v (ok=%v), want true (body=%s)", got, ok, meRec.Body.String())
	}

	// Non-primary admin calling GET /api/v1/auth/me returns is_owner: false.
	secondAuth := &fakeAuth{
		loginUser: auth.Identity{ID: 2, Username: "extra_admin", Role: auth.RoleAdmin, IsOwner: false, AccessScope: auth.AccessScopeAll},
	}
	hSecond := NewHandler(Deps{
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:  secondAuth,
		Users: usersSvc,
	})
	meRec2 := doAuthReq(hSecond, http.MethodGet, "/api/v1/auth/me", "", "", true)
	if meRec2.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me (second admin) = %d: %s", meRec2.Code, meRec2.Body.String())
	}
	var meResp2 map[string]any
	if err := json.Unmarshal(meRec2.Body.Bytes(), &meResp2); err != nil {
		t.Fatalf("decode me 2: %v", err)
	}
	if got, ok := meResp2["is_owner"].(bool); !ok || got {
		t.Fatalf("second admin /auth/me is_owner = %v (ok=%v), want false (body=%s)", got, ok, meRec2.Body.String())
	}

	// GET /api/v1/users exposes is_owner=true only on primary admin.
	listRec := doAuthReq(hPrimary, http.MethodGet, "/api/v1/users", "", "", true)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users = %d: %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Users []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode users: %v", err)
	}
	if len(listResp.Users) != 4 {
		t.Fatalf("got %d users, want 4", len(listResp.Users))
	}
	for i, want := range []bool{true, false, false, false} {
		got, ok := listResp.Users[i]["is_owner"].(bool)
		if !ok || got != want {
			t.Fatalf("users[%d] is_owner = %v (ok=%v), want %v", i, got, ok, want)
		}
	}

	// POST /api/v1/users includes is_owner: false on newly created non-primary user.
	createRec := doAuthReq(hPrimary, http.MethodPost, "/api/v1/users", `{"username":"new_op","password":"validpassword123","role":"operator"}`, "http://suar.example", true)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/users = %d: %s", createRec.Code, createRec.Body.String())
	}
	var createResp map[string]any
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create user: %v", err)
	}
	if got, ok := createResp["is_owner"].(bool); !ok || got {
		t.Fatalf("created user is_owner = %v (ok=%v), want false (body=%s)", got, ok, createRec.Body.String())
	}
}
