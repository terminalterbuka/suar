package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/triage"
)

type fakeTriageService struct {
	checks    []triage.CheckDescriptor
	runResult triage.TriageRun
	runErr    error
	page      triage.RunListPage
	listErr   error
	getRun    triage.TriageRun
	getErr    error

	schedules    []triage.TriageSchedule
	schedResult  triage.TriageSchedule
	schedErr     error
	schedExec    triage.ScheduleExecutionResult
	schedExecErr error

	lastActorID  *int64
	lastServerID int64
	lastReq      triage.RunServerRequest
	lastLimit    int
	lastOffset   int
}

func (f *fakeTriageService) ListChecks() []triage.CheckDescriptor {
	return f.checks
}

func (f *fakeTriageService) RunServerTriage(_ context.Context, actorID *int64, serverID int64, _ string, _ *int64, req triage.RunServerRequest) (triage.TriageRun, error) {
	f.lastActorID = actorID
	f.lastServerID = serverID
	f.lastReq = req
	if f.runErr != nil {
		return triage.TriageRun{}, f.runErr
	}
	return f.runResult, nil
}

func (f *fakeTriageService) ListServerRuns(_ context.Context, serverID int64, limit, offset int) (triage.RunListPage, error) {
	f.lastServerID = serverID
	f.lastLimit = limit
	f.lastOffset = offset
	if f.listErr != nil {
		return triage.RunListPage{}, f.listErr
	}
	return f.page, nil
}

func (f *fakeTriageService) GetServerRun(_ context.Context, serverID, _ int64) (triage.TriageRun, error) {
	f.lastServerID = serverID
	if f.getErr != nil {
		return triage.TriageRun{}, f.getErr
	}
	return f.getRun, nil
}

func (f *fakeTriageService) ListSchedules(_ context.Context) ([]triage.TriageSchedule, error) {
	if f.schedErr != nil {
		return nil, f.schedErr
	}
	return f.schedules, nil
}

func (f *fakeTriageService) CreateSchedule(_ context.Context, actorID *int64, _ triage.CreateScheduleInput) (triage.TriageSchedule, error) {
	f.lastActorID = actorID
	if f.schedErr != nil {
		return triage.TriageSchedule{}, f.schedErr
	}
	return f.schedResult, nil
}

func (f *fakeTriageService) UpdateSchedule(_ context.Context, actorID *int64, _ int64, _ triage.UpdateScheduleInput) (triage.TriageSchedule, error) {
	f.lastActorID = actorID
	if f.schedErr != nil {
		return triage.TriageSchedule{}, f.schedErr
	}
	return f.schedResult, nil
}

func (f *fakeTriageService) DeleteSchedule(_ context.Context, actorID *int64, _ int64) error {
	f.lastActorID = actorID
	return f.schedErr
}

func (f *fakeTriageService) RunScheduleNow(_ context.Context, actorID *int64, _ int64) (triage.ScheduleExecutionResult, error) {
	f.lastActorID = actorID
	if f.schedExecErr != nil {
		return triage.ScheduleExecutionResult{}, f.schedExecErr
	}
	return f.schedExec, nil
}

type fakeTriageScopeChecker struct {
	allow map[int64]bool
}

func (c fakeTriageScopeChecker) CanAccessServer(_ context.Context, _ auth.AccessScopeFilter, serverID int64) (bool, error) {
	return c.allow[serverID], nil
}

type triageTestEnv struct {
	auth    *fakeAuth
	svc     *fakeTriageService
	handler http.Handler
}

func newTriageTestMux(t *testing.T, role auth.Role, scope auth.AccessScopeFilter, checker ServerScopeChecker) *triageTestEnv {
	t.Helper()
	authSvc := newFakeAuth(t)
	authSvc.loginUser.Role = role
	if !scope.Unrestricted {
		authSvc.loginUser.AccessScope = auth.AccessScopeRestricted
		for _, gid := range scope.GroupIDs {
			authSvc.loginUser.AllowedGroups = append(authSvc.loginUser.AllowedGroups, auth.ScopeRef{ID: gid, Name: "grp"})
		}
		for _, tid := range scope.TagIDs {
			authSvc.loginUser.AllowedTags = append(authSvc.loginUser.AllowedTags, auth.ScopeRef{ID: tid, Name: "tag"})
		}
	}

	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	svc := &fakeTriageService{
		checks: triage.NewDefaultRegistry().List(),
		runResult: triage.TriageRun{
			ID:            10,
			ServerID:      1,
			ServerName:    "prod-1",
			TriggerSource: triage.TriggerManual,
			OverallStatus: triage.StatusWarning,
			WindowHours:   24,
			StartedAt:     now,
			CompletedAt:   now,
		},
		page: triage.RunListPage{
			Items:  []triage.TriageRun{{ID: 10, ServerID: 1, OverallStatus: triage.StatusWarning}},
			Total:  1,
			Limit:  20,
			Offset: 0,
		},
		getRun: triage.TriageRun{
			ID:            10,
			ServerID:      1,
			OverallStatus: triage.StatusWarning,
		},
	}

	d := Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         authSvc,
		ScopeChecker: checker,
	}
	mux := http.NewServeMux()
	registerTriageRoutesWithService(mux, d, svc)
	return &triageTestEnv{auth: authSvc, svc: svc, handler: mux}
}

func doTriageReq(h http.Handler, method, target, body string, cookie bool) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	}
	h.ServeHTTP(rec, req)
	return rec
}

func TestTriageEndpointsAuthAndRBAC(t *testing.T) {
	t.Run("unauthenticated returns 401", func(t *testing.T) {
		env := newTriageTestMux(t, auth.RoleAdmin, auth.AccessScopeFilter{Unrestricted: true}, nil)
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/api/v1/triage/checks"},
			{http.MethodPost, "/api/v1/servers/1/triage/run"},
			{http.MethodGet, "/api/v1/servers/1/triage/runs"},
			{http.MethodGet, "/api/v1/servers/1/triage/runs/10"},
		} {
			rec := doTriageReq(env.handler, tc.method, tc.path, "", false)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s: code = %d, want 401", tc.method, tc.path, rec.Code)
			}
		}
	})

	t.Run("viewer can read but cannot trigger run", func(t *testing.T) {
		env := newTriageTestMux(t, auth.RoleViewer, auth.AccessScopeFilter{Unrestricted: true}, nil)

		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/triage/checks", "", true); rec.Code != http.StatusOK {
			t.Fatalf("checks: code = %d body = %s", rec.Code, rec.Body.String())
		}
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs", "", true); rec.Code != http.StatusOK {
			t.Fatalf("runs: code = %d body = %s", rec.Code, rec.Body.String())
		}
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs/10", "", true); rec.Code != http.StatusOK {
			t.Fatalf("get run: code = %d body = %s", rec.Code, rec.Body.String())
		}
		if rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/1/triage/run", "", true); rec.Code != http.StatusForbidden {
			t.Fatalf("run post: code = %d, want 403", rec.Code)
		}
	})

	for _, role := range []auth.Role{auth.RoleOperator, auth.RoleAdmin} {
		t.Run(string(role)+" allowed on all endpoints", func(t *testing.T) {
			env := newTriageTestMux(t, role, auth.AccessScopeFilter{Unrestricted: true}, nil)
			rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/1/triage/run", `{"checks":["dmesg"],"windowHours":12}`, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("run post: code = %d body = %s", rec.Code, rec.Body.String())
			}
			if len(env.svc.lastReq.Checks) != 1 || env.svc.lastReq.Checks[0] != "dmesg" || env.svc.lastReq.WindowHours == nil || *env.svc.lastReq.WindowHours != 12 {
				t.Fatalf("unexpected decoded request: %+v", env.svc.lastReq)
			}
		})
	}
}

func TestTriageEndpointsScopeValidationAndErrors(t *testing.T) {
	t.Run("restricted scope enforced", func(t *testing.T) {
		checker := fakeTriageScopeChecker{allow: map[int64]bool{1: true, 2: false}}
		env := newTriageTestMux(t, auth.RoleOperator, auth.AccessScopeFilter{GroupIDs: []int64{1}}, checker)

		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs", "", true); rec.Code != http.StatusOK {
			t.Fatalf("allowed server: code=%d", rec.Code)
		}
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/2/triage/runs", "", true); rec.Code != http.StatusForbidden {
			t.Fatalf("denied server runs: code=%d, want 403", rec.Code)
		}
		if rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/2/triage/run", "", true); rec.Code != http.StatusForbidden {
			t.Fatalf("denied server run post: code=%d, want 403", rec.Code)
		}
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/2/triage/runs/10", "", true); rec.Code != http.StatusForbidden {
			t.Fatalf("denied server get run: code=%d, want 403", rec.Code)
		}
	})

	t.Run("request validation and error mapping", func(t *testing.T) {
		env := newTriageTestMux(t, auth.RoleAdmin, auth.AccessScopeFilter{Unrestricted: true}, nil)

		// Empty POST body is allowed.
		if rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/1/triage/run", "", true); rec.Code != http.StatusOK {
			t.Fatalf("empty body run: code=%d body=%s", rec.Code, rec.Body.String())
		}
		// Unknown JSON field rejected.
		if rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/1/triage/run", `{"unknown":true}`, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("unknown field: code=%d, want 400", rec.Code)
		}
		// Pagination query validation.
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs?limit=101", "", true); rec.Code != http.StatusBadRequest {
			t.Fatalf("limit=101: code=%d, want 400", rec.Code)
		}
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs?offset=-1", "", true); rec.Code != http.StatusBadRequest {
			t.Fatalf("offset=-1: code=%d, want 400", rec.Code)
		}
		// Valid pagination forwarded.
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs?limit=50&offset=10", "", true); rec.Code != http.StatusOK {
			t.Fatalf("valid pagination: code=%d", rec.Code)
		}
		if env.svc.lastLimit != 50 || env.svc.lastOffset != 10 {
			t.Fatalf("limit=%d offset=%d, want 50/10", env.svc.lastLimit, env.svc.lastOffset)
		}

		// SSH / domain errors mapped cleanly.
		env.svc.runErr = server.ErrHostKeyUntrusted
		if rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/1/triage/run", "", true); rec.Code != http.StatusConflict {
			t.Fatalf("host key untrusted: code=%d, want 409", rec.Code)
		}
		env.svc.runErr = context.DeadlineExceeded
		if rec := doTriageReq(env.handler, http.MethodPost, "/api/v1/servers/1/triage/run", "", true); rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("timeout: code=%d, want 504", rec.Code)
		}
		env.svc.getErr = triage.ErrNotFound
		if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/servers/1/triage/runs/999", "", true); rec.Code != http.StatusNotFound {
			t.Fatalf("missing run: code=%d, want 404", rec.Code)
		}

		// Verify checks response JSON shape.
		rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/triage/checks", "", true)
		var body struct {
			Checks []triage.CheckDescriptor `json:"checks"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Checks) != 3 {
			t.Fatalf("checks count = %d, want 3", len(body.Checks))
		}
	})
}

type httpFakeDigestSender struct {
	calls int
}

func (s *httpFakeDigestSender) SendDigestToChannels(_ context.Context, channelIDs []int64, _ alerts.DigestMessage) (alerts.DigestSendReport, error) {
	s.calls++
	return alerts.DigestSendReport{Sent: len(channelIDs)}, nil
}

type httpFakeSession struct{}

func (httpFakeSession) Run(_ context.Context, _ string, _ time.Duration, _ int) (triage.CommandResult, error) {
	return triage.CommandResult{Stdout: "-- No entries --\n", ExitCode: 0}, nil
}

func (httpFakeSession) Close() error { return nil }

type httpFakeDialer struct{ name string }

func (d httpFakeDialer) DialTriageSession(_ context.Context, _ int64) (triage.TriageSession, string, error) {
	return httpFakeSession{}, d.name, nil
}

func TestTriageScheduleEndpointsAuthAndRBAC(t *testing.T) {
	t.Run("unauthenticated returns 401", func(t *testing.T) {
		env := newTriageTestMux(t, auth.RoleAdmin, auth.AccessScopeFilter{Unrestricted: true}, nil)
		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/api/v1/triage/schedules"},
			{http.MethodPost, "/api/v1/triage/schedules"},
			{http.MethodPut, "/api/v1/triage/schedules/1"},
			{http.MethodDelete, "/api/v1/triage/schedules/1"},
			{http.MethodPost, "/api/v1/triage/schedules/1/run"},
		} {
			rec := doTriageReq(env.handler, tc.method, tc.path, "", false)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s: code = %d, want 401", tc.method, tc.path, rec.Code)
			}
		}
	})

	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator} {
		t.Run(string(role)+" can list schedules but cannot manage or run", func(t *testing.T) {
			env := newTriageTestMux(t, role, auth.AccessScopeFilter{Unrestricted: true}, nil)
			if rec := doTriageReq(env.handler, http.MethodGet, "/api/v1/triage/schedules", "", true); rec.Code != http.StatusOK {
				t.Fatalf("GET schedules: code=%d, want 200", rec.Code)
			}
			for _, tc := range []struct {
				method string
				path   string
				body   string
			}{
				{http.MethodPost, "/api/v1/triage/schedules", `{"name":"x"}`},
				{http.MethodPut, "/api/v1/triage/schedules/1", `{"name":"x"}`},
				{http.MethodDelete, "/api/v1/triage/schedules/1", ""},
				{http.MethodPost, "/api/v1/triage/schedules/1/run", ""},
			} {
				rec := doTriageReq(env.handler, tc.method, tc.path, tc.body, true)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s %s as %s: code = %d, want 403", tc.method, tc.path, role, rec.Code)
				}
			}
		})
	}
}

func TestTriageScheduleHTTPCRUDValidationRunAndAudit(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()

	var userID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role)
		VALUES ('http-triage-admin', 'hash', 'admin')
		RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	var chID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO alert_channels (name, kind, enabled, encrypted_config, target_hint)
		VALUES ('HTTP Hook', 'webhook', TRUE, $1, 'hooks.example.com')
		RETURNING id`, []byte("cipher")).Scan(&chID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, credential_ciphertext, host_key, status)
		VALUES ('http-srv-1', '10.50.0.1', 22, 'suar-mon', 'password', 'cipher', 'ssh-ed25519 AAAA', 'reachable')`); err != nil {
		t.Fatal(err)
	}

	auditStore := audit.NewStore(db)
	digestSender := &httpFakeDigestSender{}
	svc := triage.NewService(triage.ServiceOptions{
		Store:  triage.NewStore(db),
		Dialer: httpFakeDialer{name: "http-srv-1"},
		Audit:  auditStore,
		Alerts: digestSender,
	})

	authSvc := newFakeAuth(t)
	authSvc.loginUser.ID = userID
	authSvc.loginUser.Role = auth.RoleAdmin
	authSvc.loginUser.AccessScope = auth.AccessScopeAll

	d := Deps{
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth: authSvc,
	}
	mux := http.NewServeMux()
	registerTriageRoutesWithService(mux, d, svc)

	// Validation errors -> 400.
	badBodies := []struct {
		name string
		body string
	}{
		{"invalid timezone", `{"name":"s1","scopeType":"all","checks":["dmesg"],"runTimes":["08:00"],"timezone":"Mars/Olympus","deliveryMode":"always","channelIds":[1]}`},
		{"invalid run_times", `{"name":"s2","scopeType":"all","checks":["dmesg"],"runTimes":["25:99"],"timezone":"UTC","deliveryMode":"always","channelIds":[1]}`},
		{"empty channelIds", `{"name":"s3","scopeType":"all","checks":["dmesg"],"runTimes":["08:00"],"timezone":"UTC","deliveryMode":"always","channelIds":[]}`},
	}
	for _, tc := range badBodies {
		rec := doTriageReq(mux, http.MethodPost, "/api/v1/triage/schedules", tc.body, true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: code = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Create -> 201.
	createBody, _ := json.Marshal(map[string]any{
		"name":         "Daily Prod",
		"scopeType":    "all",
		"checks":       []string{"dmesg"},
		"runTimes":     []string{"08:00"},
		"timezone":     "Asia/Jakarta",
		"windowHours":  24,
		"deliveryMode": "always",
		"channelIds":   []int64{chID},
	})
	rec := doTriageReq(mux, http.MethodPost, "/api/v1/triage/schedules", string(createBody), true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST create: code = %d body = %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		Schedule triage.TriageSchedule `json:"schedule"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatal(err)
	}
	schedID := createResp.Schedule.ID
	if schedID <= 0 || createResp.Schedule.Name != "Daily Prod" {
		t.Fatalf("unexpected created schedule: %+v", createResp.Schedule)
	}

	// Duplicate name -> 409.
	rec = doTriageReq(mux, http.MethodPost, "/api/v1/triage/schedules", string(createBody), true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST duplicate: code = %d, want 409", rec.Code)
	}

	// List -> 200.
	rec = doTriageReq(mux, http.MethodGet, "/api/v1/triage/schedules", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET list: code = %d body = %s", rec.Code, rec.Body.String())
	}

	// Update -> 200.
	putBody, _ := json.Marshal(map[string]any{
		"name":         "Daily Prod Updated",
		"enabled":      true,
		"scopeType":    "all",
		"scopeId":      nil,
		"checks":       []string{"dmesg", "bruteforce"},
		"runTimes":     []string{"09:00", "21:00"},
		"timezone":     "UTC",
		"windowHours":  12,
		"deliveryMode": "always",
		"channelIds":   []int64{chID},
	})
	rec = doTriageReq(mux, http.MethodPut, "/api/v1/triage/schedules/"+itoa(schedID), string(putBody), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT update: code = %d body = %s", rec.Code, rec.Body.String())
	}

	// Run Now -> 200.
	rec = doTriageReq(mux, http.MethodPost, "/api/v1/triage/schedules/"+itoa(schedID)+"/run", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST run: code = %d body = %s", rec.Code, rec.Body.String())
	}
	var execResp triage.ScheduleExecutionResult
	if err := json.Unmarshal(rec.Body.Bytes(), &execResp); err != nil {
		t.Fatal(err)
	}
	if execResp.TotalTargets != 1 || execResp.SentCount != 1 || digestSender.calls != 1 {
		t.Fatalf("unexpected run response: %+v (calls=%d)", execResp, digestSender.calls)
	}

	// Delete -> 204.
	rec = doTriageReq(mux, http.MethodDelete, "/api/v1/triage/schedules/"+itoa(schedID), "", true)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE: code = %d body = %s", rec.Code, rec.Body.String())
	}

	// Verify audit events recorded in DB.
	for _, action := range []string{
		audit.ActionTriageScheduleCreated,
		audit.ActionTriageScheduleUpdated,
		audit.ActionTriageScheduleExecuted,
		audit.ActionTriageScheduleDeleted,
	} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = $1`, action).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("audit count for %s = %d, want 1", action, count)
		}
	}
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}
