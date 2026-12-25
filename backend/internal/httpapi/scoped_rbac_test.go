package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/files"
	"suar/internal/logs"
	"suar/internal/runbooks"
	"suar/internal/runtime"
	"suar/internal/server"
	"suar/internal/ssh"
	"suar/internal/terminal"
	"suar/internal/vault"
)

type scopedRunbookResolver struct{}

func (scopedRunbookResolver) ResolveDialRequest(_ context.Context, serverID int64) (server.TestRequest, error) {
	return server.TestRequest{Host: fmt.Sprintf("srv-%d.internal", serverID), Port: 22, Username: "root"}, nil
}

type scopedRunbookRunner struct {
	mu      sync.Mutex
	outputs map[string]string
}

func (r *scopedRunbookRunner) RunRunbookScript(_ context.Context, req server.TestRequest, _ ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error) {
	r.mu.Lock()
	out := r.outputs[req.Host]
	r.mu.Unlock()
	if out == "" {
		out = "ok:" + req.Host
	}
	return ssh.RunbookCommandResult{
		Output:   []byte(out),
		ExitCode: 0,
	}, nil
}

type scopedSessionIDResolver struct {
	authSvc *auth.Service
}

func (r scopedSessionIDResolver) BySessionHash(ctx context.Context, tokenHash string) (terminal.Identity, error) {
	id, err := r.authSvc.IdentityBySessionHash(ctx, tokenHash)
	if err != nil {
		return terminal.Identity{}, err
	}
	return terminal.Identity{UserID: id.ID, Role: string(id.Role)}, nil
}

type scopedLogsIDResolver struct {
	authSvc *auth.Service
}

func (r scopedLogsIDResolver) BySessionHash(ctx context.Context, tokenHash string) (logs.Identity, error) {
	id, err := r.authSvc.IdentityBySessionHash(ctx, tokenHash)
	if err != nil {
		return logs.Identity{}, err
	}
	return logs.Identity{UserID: id.ID, Role: string(id.Role)}, nil
}

type scopedRBACFixture struct {
	db           *sql.DB
	handler      http.Handler
	authSvc      *auth.Service
	userSvc      *auth.UserService
	serverStore  *server.Store
	serverSvc    *server.Service
	orgSvc       *server.OrganizationService
	sshKeySvc    *server.SSHKeyService
	alertsSvc    *alerts.Service
	runbooksSvc  *runbooks.Service
	termReg      *terminal.Registry
	logsReg      *logs.Registry
	runbookHosts *scopedRunbookRunner

	adminID   int64
	opProdID  int64
	viewEmpty int64
	adminTok  string
	opProdTok string
	viewTok   string
	prodSrvID int64
	stgSrvID  int64
	prodGrpID int64
	stgTagID  int64
	sharedKey int64
}

func newScopedRBACFixture(t *testing.T) *scopedRBACFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	key := bytes.Repeat([]byte{0x42}, 32)
	v := vault.New(key)
	auditStore := audit.NewStore(db)
	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, log)
	authSvc.ConfigureTwoFactor(v, auditStore)
	userSvc := auth.NewUserService(authStore, auditStore)

	serverStore := server.NewStore(db)
	scanner := &fakeScanResult{res: terminalScanCandidate}
	conn := &fakeTestResult{}
	serverSvc := server.NewService(serverStore, v, scanner, conn)
	orgSvc := server.NewOrganizationService(serverStore, auditStore)
	sshKeySvc := server.NewSSHKeyService(serverStore, v, auditStore)
	fleetSvc := server.NewFleetService(serverStore, serverSvc, 2*time.Minute)

	alertsSvc := alerts.NewService(alerts.ServiceOptions{
		DB:    db,
		Vault: v,
		Audit: auditStore,
		Log:   log,
	})
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = alertsSvc.Stop(stopCtx)
	})

	rbRunner := &scopedRunbookRunner{outputs: map[string]string{}}
	runbooksSvc := runbooks.NewService(runbooks.ServiceOptions{
		DB:       db,
		Audit:    auditStore,
		Resolver: scopedRunbookResolver{},
		Runner:   rbRunner,
		Log:      log,
	})
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runbooksSvc.Shutdown(stopCtx)
	})

	termReg := terminal.NewRegistry(terminal.Options{
		Limits:           terminal.DefaultLimits(),
		IdentityResolver: scopedSessionIDResolver{authSvc: authSvc},
		Audit:            &terminalAudit{},
		Revalidator:      &fakeRevalidator{},
		Log:              log,
	})
	logsLimits := logs.DefaultLimits()
	logsReg := logs.NewRegistry(logs.RegistryOptions{
		Limits:           logsLimits,
		IdentityResolver: scopedLogsIDResolver{authSvc: authSvc},
		Audit:            noopLogsAudit{},
		Revalidator:      logsRevalidatorStub{},
		Log:              log,
	})
	logsSvc := logs.NewService(logs.ServiceOptions{
		Resolver: &logsServiceResolver{svc: serverSvc},
		Runner:   &logsRunnerFake{},
		Audit:    noopLogsAudit{},
		Limits:   logsLimits,
	})
	filesSvc := files.NewService(files.ServiceOptions{
		Resolver: &filesResolverFake{svc: serverSvc},
		Opener:   &filesSFTPOpener{},
		Audit:    &filesAuditFake{},
	})
	rtSvc := runtime.NewService(runtime.ServiceOptions{
		Resolver: &runtimeFakeResolver{name: "prod"},
		Opener:   &runtimeFakeOpener{session: &runtimeFakeSession{replies: map[string]ssh.RuntimeCommandResult{}}},
		Audit:    &runtimeFakeAudit{},
	})

	handler := NewHandler(Deps{
		Log:          log,
		Auth:         authSvc,
		SessionTTL:   time.Hour,
		Servers:      serverSvc,
		Organization: orgSvc,
		Monitoring:   &fakeMonitoringService{},
		Fleet:        fleetSvc,
		Terminal: &TerminalDeps{
			Registry:      termReg,
			Dialer:        &terminalDialer{},
			TrustedOrigin: "https://suar.example",
		},
		Logs: &LogsDeps{
			Service:       logsSvc,
			Registry:      logsReg,
			Dialer:        &logsDialerFake{},
			TrustedOrigin: "https://suar.example",
		},
		Files:        filesSvc,
		Users:        userSvc,
		AuditQuery:   auditStore,
		Alerts:       alertsSvc,
		Runtime:      rtSvc,
		Runbooks:     runbooksSvc,
		SSHKeys:      sshKeySvc,
		ScopeChecker: serverStore,
	})

	// Bootstrap admin, create op_prod and view_empty.
	if err := authSvc.Bootstrap(ctx, "admin", "adminpass1234"); err != nil {
		t.Fatal(err)
	}
	adminIDObj, adminTok, err := authSvc.Login(ctx, "10.0.0.1", "admin", "adminpass1234")
	if err != nil {
		t.Fatal(err)
	}
	opRec, err := userSvc.CreateUser(ctx, adminIDObj.ID, "op_prod", "operatorpass123", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	viewRec, err := userSvc.CreateUser(ctx, adminIDObj.ID, "view_empty", "viewerpass123", auth.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	// Create Production group and staging tag.
	prodGrp, err := orgSvc.CreateGroup(ctx, adminIDObj.ID, server.Group{Name: "Production"})
	if err != nil {
		t.Fatal(err)
	}
	stgTag, err := orgSvc.CreateTag(ctx, adminIDObj.ID, server.Tag{Name: "staging"})
	if err != nil {
		t.Fatal(err)
	}

	// Create shared SSH key and two servers: srv-prod (Production) and srv-staging (staging).
	sshKey, err := sshKeySvc.Generate(ctx, adminIDObj.ID, server.GenerateSSHKeyInput{Name: "shared-vault-key"})
	if err != nil {
		t.Fatal(err)
	}
	prodSrv, err := serverSvc.Create(ctx, server.CreateInput{
		Name: "srv-prod", Hostname: "prod.internal", Port: 22, Username: "root",
		AuthMethod: server.AuthMethodVaultKey,
		Credential: server.CredentialInput{SSHKeyID: &sshKey.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	stgSrv, err := serverSvc.Create(ctx, server.CreateInput{
		Name: "srv-staging", Hostname: "staging.internal", Port: 22, Username: "root",
		AuthMethod: server.AuthMethodVaultKey,
		Credential: server.CredentialInput{SSHKeyID: &sshKey.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := orgSvc.ReplaceGroupServers(ctx, adminIDObj.ID, prodGrp.ID, []int64{prodSrv.ID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := orgSvc.ReplaceServerTags(ctx, adminIDObj.ID, stgSrv.ID, []int64{stgTag.ID}); err != nil {
		t.Fatal(err)
	}

	// Set scopes: op_prod -> restricted to Production group; view_empty -> restricted with 0 groups & 0 tags.
	if _, err := userSvc.UpdateScope(ctx, adminIDObj.ID, opRec.ID, auth.AccessScopeRestricted, []int64{prodGrp.ID}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := userSvc.UpdateScope(ctx, adminIDObj.ID, viewRec.ID, auth.AccessScopeRestricted, nil, nil); err != nil {
		t.Fatal(err)
	}

	_, opTok, err := authSvc.Login(ctx, "10.0.0.2", "op_prod", "operatorpass123")
	if err != nil {
		t.Fatal(err)
	}
	_, viewTok, err := authSvc.Login(ctx, "10.0.0.3", "view_empty", "viewerpass123")
	if err != nil {
		t.Fatal(err)
	}

	rbRunner.outputs[fmt.Sprintf("srv-%d.internal", prodSrv.ID)] = "PROD_SECRET_STDOUT"
	rbRunner.outputs[fmt.Sprintf("srv-%d.internal", stgSrv.ID)] = "STAGING_SECRET_STDOUT"

	return &scopedRBACFixture{
		db:           db,
		handler:      handler,
		authSvc:      authSvc,
		userSvc:      userSvc,
		serverStore:  serverStore,
		serverSvc:    serverSvc,
		orgSvc:       orgSvc,
		sshKeySvc:    sshKeySvc,
		alertsSvc:    alertsSvc,
		runbooksSvc:  runbooksSvc,
		termReg:      termReg,
		logsReg:      logsReg,
		runbookHosts: rbRunner,
		adminID:      adminIDObj.ID,
		opProdID:     opRec.ID,
		viewEmpty:    viewRec.ID,
		adminTok:     adminTok,
		opProdTok:    opTok,
		viewTok:      viewTok,
		prodSrvID:    prodSrv.ID,
		stgSrvID:     stgSrv.ID,
		prodGrpID:    prodGrp.ID,
		stgTagID:     stgTag.ID,
		sharedKey:    sshKey.ID,
	}
}

func (f *scopedRBACFixture) do(token, method, target, body, origin string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.Host = "suar.example"
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestScopedRBACFullStackPostgreSQL(t *testing.T) {
	f := newScopedRBACFixture(t)
	ctx := context.Background()

	t.Run("user scope endpoint, auth/me, CSRF, validation, and stream kill", func(t *testing.T) {
		// Non-admin rejected with 403.
		if rec := f.do(f.opProdTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.viewEmpty), `{"accessScope":"all"}`, "https://suar.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("operator PUT scope = %d, want 403", rec.Code)
		}
		if rec := f.do(f.viewTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.opProdID), `{"accessScope":"all"}`, "https://suar.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("viewer PUT scope = %d, want 403", rec.Code)
		}
		// Cross-origin CSRF rejected with 403.
		if rec := f.do(f.adminTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.opProdID), `{"accessScope":"all"}`, "https://evil.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("CSRF PUT scope = %d, want 403", rec.Code)
		}
		// Restricting admin rejected with 400.
		if rec := f.do(f.adminTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.adminID), fmt.Sprintf(`{"accessScope":"restricted","groupIds":[%d],"tagIds":[]}`, f.prodGrpID), "https://suar.example"); rec.Code != http.StatusBadRequest {
			t.Fatalf("restrict admin = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		// Unknown field rejected with 400.
		if rec := f.do(f.adminTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.opProdID), `{"accessScope":"all","extra":1}`, "https://suar.example"); rec.Code != http.StatusBadRequest {
			t.Fatalf("unknown field = %d, want 400", rec.Code)
		}
		// Invalid groupId rejected with 400.
		if rec := f.do(f.adminTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.opProdID), `{"accessScope":"restricted","groupIds":[99999],"tagIds":[]}`, "https://suar.example"); rec.Code != http.StatusBadRequest {
			t.Fatalf("missing groupId = %d, want 400", rec.Code)
		}

		// /api/v1/auth/me exposes accessScope, allowedGroups, allowedTags.
		meRec := f.do(f.opProdTok, http.MethodGet, "/api/v1/auth/me", "", "")
		if meRec.Code != http.StatusOK {
			t.Fatalf("op_prod /auth/me = %d: %s", meRec.Code, meRec.Body.String())
		}
		var meBody meResponse
		if err := json.Unmarshal(meRec.Body.Bytes(), &meBody); err != nil {
			t.Fatal(err)
		}
		if meBody.AccessScope != auth.AccessScopeRestricted || len(meBody.AllowedGroups) != 1 || meBody.AllowedGroups[0].ID != f.prodGrpID || len(meBody.AllowedTags) != 0 {
			t.Fatalf("op_prod /auth/me = %+v", meBody)
		}

		// Reserve active terminal & log stream for op_prod; PUT /users/{id}/scope must kill them.
		ts, err := f.termReg.Reserve(ctx, auth.HashToken(f.opProdTok), f.prodSrvID, "fp")
		if err != nil {
			t.Fatalf("term reserve: %v", err)
		}
		ts.BeginAudit()
		ls, err := f.logsReg.Reserve(ctx, auth.HashToken(f.opProdTok), f.prodSrvID, "fp", logs.SnapshotRequest{
			Source: logs.SourceJournald, Target: "sshd", Lines: 50,
		})
		if err != nil {
			t.Fatalf("logs reserve: %v", err)
		}
		ls.BeginAudit()
		if f.termReg.Count() != 1 || f.logsReg.Count() != 1 {
			t.Fatalf("stream counts before scope update = %d/%d", f.termReg.Count(), f.logsReg.Count())
		}

		updRec := f.do(f.adminTok, http.MethodPut, fmt.Sprintf("/api/v1/users/%d/scope", f.opProdID),
			fmt.Sprintf(`{"accessScope":"restricted","groupIds":[%d],"tagIds":[]}`, f.prodGrpID), "https://suar.example")
		if updRec.Code != http.StatusOK {
			t.Fatalf("PUT scope = %d: %s", updRec.Code, updRec.Body.String())
		}
		if f.termReg.Count() != 0 || f.logsReg.Count() != 0 {
			t.Fatalf("stream counts after scope update = %d/%d, want 0/0", f.termReg.Count(), f.logsReg.Count())
		}

		var auditCount int
		if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = $1 AND resource_id = $2`, audit.ActionUserScopeUpdated, f.opProdID).Scan(&auditCount); err != nil || auditCount < 1 {
			t.Fatalf("users.scope_updated audit count = %d, err = %v", auditCount, err)
		}
	})

	t.Run("servers, fleet overview, groups, tags, and per-server route guards", func(t *testing.T) {
		// List servers: admin=2, op_prod=1 (srv-prod), view_empty=0.
		for _, tc := range []struct {
			name    string
			tok     string
			wantLen int
		}{
			{"admin", f.adminTok, 2},
			{"op_prod", f.opProdTok, 1},
			{"view_empty", f.viewTok, 0},
		} {
			rec := f.do(tc.tok, http.MethodGet, "/api/v1/servers", "", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("%s GET /servers = %d: %s", tc.name, rec.Code, rec.Body.String())
			}
			var body struct {
				Servers []serverResponse `json:"servers"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if len(body.Servers) != tc.wantLen {
				t.Fatalf("%s servers len = %d, want %d", tc.name, len(body.Servers), tc.wantLen)
			}
			if tc.name == "op_prod" && body.Servers[0].ID != f.prodSrvID {
				t.Fatalf("op_prod got server %d, want %d", body.Servers[0].ID, f.prodSrvID)
			}

			// Fleet overview matches.
			fRec := f.do(tc.tok, http.MethodGet, "/api/v1/fleet/overview", "", "")
			if fRec.Code != http.StatusOK {
				t.Fatalf("%s GET /fleet/overview = %d: %s", tc.name, fRec.Code, fRec.Body.String())
			}
			var fleet fleetResponse
			if err := json.Unmarshal(fRec.Body.Bytes(), &fleet); err != nil {
				t.Fatal(err)
			}
			if fleet.Summary.Total != int64(tc.wantLen) || len(fleet.Servers) != tc.wantLen {
				t.Fatalf("%s fleet summary.Total=%d len=%d, want %d", tc.name, fleet.Summary.Total, len(fleet.Servers), tc.wantLen)
			}
		}

		// Groups & Tags lists and GETs.
		if rec := f.do(f.opProdTok, http.MethodGet, "/api/v1/server-groups", "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Production") {
			t.Fatalf("op_prod GET /server-groups = %d %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(f.opProdTok, http.MethodGet, "/api/v1/server-tags", "", ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "staging") {
			t.Fatalf("op_prod GET /server-tags leaked staging = %d %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(f.opProdTok, http.MethodGet, fmt.Sprintf("/api/v1/server-tags/%d", f.stgTagID), "", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("op_prod GET staging tag = %d, want 403", rec.Code)
		}
		if rec := f.do(f.opProdTok, http.MethodGet, fmt.Sprintf("/api/v1/server-tags/%d/servers", f.stgTagID), "", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("op_prod GET staging tag servers = %d, want 403", rec.Code)
		}
		if rec := f.do(f.opProdTok, http.MethodPut, fmt.Sprintf("/api/v1/server-groups/%d/servers", f.prodGrpID), fmt.Sprintf(`{"serverIds":[%d,%d]}`, f.prodSrvID, f.stgSrvID), "https://suar.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("op_prod PUT group servers with out-of-scope server = %d, want 403", rec.Code)
		}
		if rec := f.do(f.opProdTok, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/tags", f.prodSrvID), fmt.Sprintf(`{"tagIds":[%d]}`, f.stgTagID), "https://suar.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("op_prod PUT server tags with unassigned tag = %d, want 403", rec.Code)
		}

		// Every /servers/{id}* route for out-of-scope stgSrvID -> 403 for op_prod.
		outOfScopeRoutes := []struct {
			method, path, body string
		}{
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d", f.stgSrvID), ""},
			{http.MethodPatch, fmt.Sprintf("/api/v1/servers/%d", f.stgSrvID), `{"username":"u2"}`},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/scan", f.stgSrvID), ""},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/host-key", f.stgSrvID), `{"fingerprint":"SHA256:X"}`},
			{http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/host-key", f.stgSrvID), ""},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/test", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/capabilities", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/overview", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/monitoring", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/telemetry/history?range=1h", f.stgSrvID), ""},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/monitoring/refresh", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/groups", f.stgSrvID), ""},
			{http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/groups", f.stgSrvID), fmt.Sprintf(`{"groupIds":[%d]}`, f.prodGrpID)},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/tags", f.stgSrvID), ""},
			{http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/tags", f.stgSrvID), `{"tagIds":[]}`},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/terminal", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/targets?source=journald", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs?source=journald&target=sshd", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/logs/stream?source=journald&target=sshd", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files?path=/", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files/preview?path=/etc/hosts", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files/content?path=/etc/hosts", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files/download?path=/etc/hosts", f.stgSrvID), ""},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/upload", f.stgSrvID), ""},
			{http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", f.stgSrvID), `{"path":"/tmp/x","content":"a"}`},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/mkdir", f.stgSrvID), `{"path":"/tmp/d"}`},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/rename", f.stgSrvID), `{"from":"/tmp/a","to":"/tmp/b"}`},
			{http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/files?path=/tmp/a", f.stgSrvID), ""},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/runtime/overview", f.stgSrvID), ""},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/runtime/services/action", f.stgSrvID), `{"unit":"nginx.service","action":"restart"}`},
			{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/runtime/containers/action", f.stgSrvID), `{"runtime":"docker","container":"web","action":"restart"}`},
			{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/runtime/containers/docker/web/logs", f.stgSrvID), ""},
		}
		for _, tc := range outOfScopeRoutes {
			rec := f.do(f.opProdTok, tc.method, tc.path, tc.body, "https://suar.example")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("op_prod %s %s = %d, want 403: %s", tc.method, tc.path, rec.Code, rec.Body.String())
			}
			// view_empty also gets 403 on read endpoints (and 403 from perm or scope on writes).
			vRec := f.do(f.viewTok, tc.method, tc.path, tc.body, "https://suar.example")
			if vRec.Code != http.StatusForbidden {
				t.Fatalf("view_empty %s %s = %d, want 403: %s", tc.method, tc.path, vRec.Code, vRec.Body.String())
			}
		}

		// In-scope prodSrvID works for op_prod.
		if rec := f.do(f.opProdTok, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d", f.prodSrvID), "", ""); rec.Code != http.StatusOK {
			t.Fatalf("op_prod GET prod server = %d: %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(f.opProdTok, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/overview", f.prodSrvID), "", ""); rec.Code != http.StatusOK {
			t.Fatalf("op_prod GET prod overview = %d: %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(f.opProdTok, http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/monitoring/refresh", f.prodSrvID), "{}", "https://suar.example"); rec.Code != http.StatusAccepted {
			t.Fatalf("op_prod POST prod refresh = %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("ssh keys attachedServerCount and attachedServers are scoped", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			tok       string
			wantCount int
		}{
			{"admin", f.adminTok, 2},
			{"op_prod", f.opProdTok, 1},
			{"view_empty", f.viewTok, 0},
		} {
			listRec := f.do(tc.tok, http.MethodGet, "/api/v1/ssh-keys", "", "")
			if listRec.Code != http.StatusOK {
				t.Fatalf("%s GET /ssh-keys = %d: %s", tc.name, listRec.Code, listRec.Body.String())
			}
			var listBody struct {
				SSHKeys []sshKeyResponse `json:"sshKeys"`
			}
			if err := json.Unmarshal(listRec.Body.Bytes(), &listBody); err != nil {
				t.Fatal(err)
			}
			if len(listBody.SSHKeys) != 1 || listBody.SSHKeys[0].AttachedServerCount != tc.wantCount {
				t.Fatalf("%s sshKeys = %+v, want count %d", tc.name, listBody.SSHKeys, tc.wantCount)
			}

			detRec := f.do(tc.tok, http.MethodGet, fmt.Sprintf("/api/v1/ssh-keys/%d", f.sharedKey), "", "")
			if detRec.Code != http.StatusOK {
				t.Fatalf("%s GET /ssh-keys/{id} = %d: %s", tc.name, detRec.Code, detRec.Body.String())
			}
			var detBody sshKeyDetailResponse
			if err := json.Unmarshal(detRec.Body.Bytes(), &detBody); err != nil {
				t.Fatal(err)
			}
			if detBody.AttachedServerCount != tc.wantCount || len(detBody.AttachedServers) != tc.wantCount {
				t.Fatalf("%s detail = %+v, want %d", tc.name, detBody, tc.wantCount)
			}
			if tc.name == "op_prod" && detBody.AttachedServers[0].ID != f.prodSrvID {
				t.Fatalf("op_prod saw server %+v, want srv-prod", detBody.AttachedServers[0])
			}
		}
	})

	t.Run("alerts overview, rules, and deliveries are scoped", func(t *testing.T) {
		rAll, err := f.alertsSvc.CreateRule(ctx, f.adminID, alerts.CreateRuleInput{
			Name: "rule-all", Severity: alerts.SeverityWarning, Condition: alerts.ConditionServerOffline,
			ScopeType: alerts.ScopeAll,
		})
		if err != nil {
			t.Fatal(err)
		}
		rProdGrp, err := f.alertsSvc.CreateRule(ctx, f.adminID, alerts.CreateRuleInput{
			Name: "rule-prod-grp", Severity: alerts.SeverityCritical, Condition: alerts.ConditionServerOffline,
			ScopeType: alerts.ScopeGroup, ScopeID: &f.prodGrpID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.alertsSvc.CreateRule(ctx, f.adminID, alerts.CreateRuleInput{
			Name: "rule-stg-tag", Severity: alerts.SeverityWarning, Condition: alerts.ConditionServerOffline,
			ScopeType: alerts.ScopeTag, ScopeID: &f.stgTagID,
		}); err != nil {
			t.Fatal(err)
		}
		rProdSrv, err := f.alertsSvc.CreateRule(ctx, f.adminID, alerts.CreateRuleInput{
			Name: "rule-prod-srv", Severity: alerts.SeverityInfo, Condition: alerts.ConditionServerOffline,
			ScopeType: alerts.ScopeServer, ScopeID: &f.prodSrvID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.alertsSvc.CreateRule(ctx, f.adminID, alerts.CreateRuleInput{
			Name: "rule-stg-srv", Severity: alerts.SeverityCritical, Condition: alerts.ConditionServerOffline,
			ScopeType: alerts.ScopeServer, ScopeID: &f.stgSrvID,
		}); err != nil {
			t.Fatal(err)
		}

		// Seed firing alert_states on srv-prod and srv-staging, plus deliveries (prod, staging, NULL test).
		now := time.Now().UTC()
		for _, st := range []struct {
			ruleID, srvID int64
			ack           bool
		}{
			{rProdGrp.ID, f.prodSrvID, true},
			{rAll.ID, f.stgSrvID, false},
		} {
			var ackAt any
			var ackBy any
			if st.ack {
				ackAt = now
				ackBy = f.adminID
			}
			if _, err := f.db.ExecContext(ctx, `
				INSERT INTO alert_states (rule_id, server_id, status, breach_count, summary, fired_at, acknowledged_at, acknowledged_by, updated_at)
				VALUES ($1, $2, 'firing', 1, 'down', $3, $4, $5, $3)`,
				st.ruleID, st.srvID, now, ackAt, ackBy); err != nil {
				t.Fatal(err)
			}
		}
		for _, dl := range []struct {
			ruleID *int64
			srvID  *int64
			srvNm  string
			status string
		}{
			{&rProdSrv.ID, &f.prodSrvID, "srv-prod", alerts.DeliverySent},
			{&rAll.ID, &f.stgSrvID, "srv-staging", alerts.DeliveryFailed},
			{nil, nil, "suar", alerts.DeliverySent},
		} {
			if _, err := f.db.ExecContext(ctx, `
				INSERT INTO alert_deliveries (rule_id, rule_name, server_id, server_name, channel_name, channel_kind, event_type, severity, summary, delivery_status, created_at)
				VALUES ($1, 'rule', $2, $3, 'ch', 'webhook', 'firing', 'warning', 'sum', $4, $5)`,
				dl.ruleID, dl.srvID, dl.srvNm, dl.status, now); err != nil {
				t.Fatal(err)
			}
		}

		// op_prod sees 3 rules (all, prodGrp, prodSrv), 1 firing, 1 acked, 1 delivery, 0 failed.
		ovRec := f.do(f.opProdTok, http.MethodGet, "/api/v1/alerts/overview", "", "")
		if ovRec.Code != http.StatusOK {
			t.Fatalf("op_prod /alerts/overview = %d: %s", ovRec.Code, ovRec.Body.String())
		}
		var ov alertsOverviewResponse
		if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
			t.Fatal(err)
		}
		if ov.Summary.TotalRules != 3 || ov.Summary.EnabledRules != 3 ||
			ov.Summary.FiringCount != 1 || ov.Summary.AcknowledgedCount != 1 ||
			ov.Summary.Deliveries24h != 1 || ov.Summary.Failed24h != 0 ||
			len(ov.Firing) != 1 || ov.Firing[0].ServerID != f.prodSrvID {
			t.Fatalf("op_prod alerts overview = %+v", ov)
		}

		rulesRec := f.do(f.opProdTok, http.MethodGet, "/api/v1/alerts/rules", "", "")
		if rulesRec.Code != http.StatusOK {
			t.Fatalf("op_prod /alerts/rules = %d", rulesRec.Code)
		}
		var rulesBody struct {
			Rules []ruleDTO `json:"rules"`
		}
		_ = json.Unmarshal(rulesRec.Body.Bytes(), &rulesBody)
		if len(rulesBody.Rules) != 3 {
			t.Fatalf("op_prod rules count = %d, want 3", len(rulesBody.Rules))
		}

		delivRec := f.do(f.opProdTok, http.MethodGet, "/api/v1/alerts/deliveries", "", "")
		var delivBody deliveriesResponse
		_ = json.Unmarshal(delivRec.Body.Bytes(), &delivBody)
		if delivBody.Pagination.Total != 1 || len(delivBody.Items) != 1 || *delivBody.Items[0].ServerID != f.prodSrvID {
			t.Fatalf("op_prod deliveries = %+v", delivBody)
		}

		// view_empty sees 0 rules, 0 firing, 0 deliveries.
		vOvRec := f.do(f.viewTok, http.MethodGet, "/api/v1/alerts/overview", "", "")
		var vOv alertsOverviewResponse
		_ = json.Unmarshal(vOvRec.Body.Bytes(), &vOv)
		if vOv.Summary.TotalRules != 0 || vOv.Summary.FiringCount != 0 || vOv.Summary.Deliveries24h != 0 || len(vOv.Firing) != 0 {
			t.Fatalf("view_empty alerts overview = %+v", vOv)
		}
		vDelivRec := f.do(f.viewTok, http.MethodGet, "/api/v1/alerts/deliveries", "", "")
		var vDeliv deliveriesResponse
		_ = json.Unmarshal(vDelivRec.Body.Bytes(), &vDeliv)
		if vDeliv.Pagination.Total != 0 || len(vDeliv.Items) != 0 {
			t.Fatalf("view_empty deliveries = %+v", vDeliv)
		}
	})

	t.Run("runbooks execute, runs list/detail stdout isolation, and cancel", func(t *testing.T) {
		rb, err := f.runbooksSvc.Create(ctx, runbooks.Actor{ID: f.adminID, Username: "admin"}, runbooks.CreateRequest{
			Name:             "echo-check",
			Script:           "echo hi\n",
			Interpreter:      runbooks.InterpreterSH,
			DefaultScopeType: runbooks.ScopeAll,
		})
		if err != nil {
			t.Fatal(err)
		}

		// op_prod cannot execute on out-of-scope tag, server, or mixed custom list.
		for _, payload := range []string{
			fmt.Sprintf(`{"scopeType":"tag","scopeId":%d}`, f.stgTagID),
			fmt.Sprintf(`{"scopeType":"server","scopeId":%d}`, f.stgSrvID),
			fmt.Sprintf(`{"scopeType":"custom","serverIds":[%d,%d]}`, f.prodSrvID, f.stgSrvID),
		} {
			rec := f.do(f.opProdTok, http.MethodPost, fmt.Sprintf("/api/v1/runbooks/%d/execute", rb.ID), payload, "https://suar.example")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("op_prod execute %s = %d, want 403: %s", payload, rec.Code, rec.Body.String())
			}
		}

		// op_prod execute on scopeType=all runs ONLY on srv-prod.
		opExecRec := f.do(f.opProdTok, http.MethodPost, fmt.Sprintf("/api/v1/runbooks/%d/execute", rb.ID), `{"scopeType":"all"}`, "https://suar.example")
		if opExecRec.Code != http.StatusAccepted {
			t.Fatalf("op_prod execute all = %d: %s", opExecRec.Code, opExecRec.Body.String())
		}
		var opExecDet runbooks.RunDetail
		_ = json.Unmarshal(opExecRec.Body.Bytes(), &opExecDet)
		if opExecDet.Run.TargetCount != 1 || len(opExecDet.Targets) != 1 || *opExecDet.Targets[0].ServerID != f.prodSrvID {
			t.Fatalf("op_prod execute all targets = %+v", opExecDet)
		}

		// Admin executes on scopeType=all (both srv-prod and srv-staging) and staging-only.
		admAllRec := f.do(f.adminTok, http.MethodPost, fmt.Sprintf("/api/v1/runbooks/%d/execute", rb.ID), `{"scopeType":"all"}`, "https://suar.example")
		if admAllRec.Code != http.StatusAccepted {
			t.Fatalf("admin execute all = %d: %s", admAllRec.Code, admAllRec.Body.String())
		}
		var admAllDet runbooks.RunDetail
		_ = json.Unmarshal(admAllRec.Body.Bytes(), &admAllDet)

		admStgRec := f.do(f.adminTok, http.MethodPost, fmt.Sprintf("/api/v1/runbooks/%d/execute", rb.ID), fmt.Sprintf(`{"scopeType":"server","scopeId":%d}`, f.stgSrvID), "https://suar.example")
		if admStgRec.Code != http.StatusAccepted {
			t.Fatalf("admin execute staging = %d: %s", admStgRec.Code, admStgRec.Body.String())
		}
		var admStgDet runbooks.RunDetail
		_ = json.Unmarshal(admStgRec.Body.Bytes(), &admStgDet)

		// Wait for runs to finish so output is persisted.
		pollTicker := time.NewTicker(20 * time.Millisecond)
		pollTimer := time.NewTimer(3 * time.Second)
		for {
			det, err := f.runbooksSvc.GetRun(ctx, admAllDet.Run.ID)
			if err == nil && det.Run.Status != runbooks.RunStatusRunning {
				det2, err2 := f.runbooksSvc.GetRun(ctx, admStgDet.Run.ID)
				if err2 == nil && det2.Run.Status != runbooks.RunStatusRunning {
					break
				}
			}
			select {
			case <-pollTicker.C:
			case <-pollTimer.C:
				pollTicker.Stop()
				pollTimer.Stop()
				t.Fatal("timed out waiting for runbook runs to finish")
			}
		}
		pollTicker.Stop()
		pollTimer.Stop()

		// op_prod GET /runbooks/runs/{admAllRunID} sees only srv-prod, never STAGING_SECRET_STDOUT.
		getMixed := f.do(f.opProdTok, http.MethodGet, fmt.Sprintf("/api/v1/runbooks/runs/%d", admAllDet.Run.ID), "", "")
		if getMixed.Code != http.StatusOK {
			t.Fatalf("op_prod get mixed run = %d: %s", getMixed.Code, getMixed.Body.String())
		}
		if strings.Contains(getMixed.Body.String(), "STAGING_SECRET_STDOUT") || !strings.Contains(getMixed.Body.String(), "PROD_SECRET_STDOUT") {
			t.Fatalf("op_prod mixed run output isolation failed: %s", getMixed.Body.String())
		}
		var opMixedDet runbooks.RunDetail
		_ = json.Unmarshal(getMixed.Body.Bytes(), &opMixedDet)
		if opMixedDet.Run.TargetCount != 1 || len(opMixedDet.Targets) != 1 || *opMixedDet.Targets[0].ServerID != f.prodSrvID {
			t.Fatalf("op_prod mixed run counts = %+v", opMixedDet)
		}

		// op_prod GET /runbooks/runs/{admStgRunID} -> 403 forbidden.
		if rec := f.do(f.opProdTok, http.MethodGet, fmt.Sprintf("/api/v1/runbooks/runs/%d", admStgDet.Run.ID), "", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("op_prod get staging-only run = %d, want 403", rec.Code)
		}

		// op_prod ListRuns excludes staging-only run and reports targetCount=1 on mixed run.
		listRec := f.do(f.opProdTok, http.MethodGet, "/api/v1/runbooks/runs", "", "")
		if listRec.Code != http.StatusOK {
			t.Fatalf("op_prod list runs = %d", listRec.Code)
		}
		var page runbooks.RunListPage
		_ = json.Unmarshal(listRec.Body.Bytes(), &page)
		if page.Pagination.Total != 2 {
			t.Fatalf("op_prod runs total = %d, want 2", page.Pagination.Total)
		}
		for _, item := range page.Items {
			if item.ID == admStgDet.Run.ID {
				t.Fatalf("staging-only run leaked to op_prod")
			}
			if item.ID == admAllDet.Run.ID && item.TargetCount != 1 {
				t.Fatalf("mixed run TargetCount = %d, want 1", item.TargetCount)
			}
		}

		// op_prod CancelRun on mixed run -> 403 forbidden (even while/after running).
		if rec := f.do(f.opProdTok, http.MethodPost, fmt.Sprintf("/api/v1/runbooks/runs/%d/cancel", admAllDet.Run.ID), "", "https://suar.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("op_prod cancel mixed run = %d, want 403", rec.Code)
		}

		// view_empty sees 0 runs and 403 on GetRun.
		vList := f.do(f.viewTok, http.MethodGet, "/api/v1/runbooks/runs", "", "")
		var vPage runbooks.RunListPage
		_ = json.Unmarshal(vList.Body.Bytes(), &vPage)
		if vPage.Pagination.Total != 0 || len(vPage.Items) != 0 {
			t.Fatalf("view_empty runs = %+v", vPage)
		}
		if rec := f.do(f.viewTok, http.MethodGet, fmt.Sprintf("/api/v1/runbooks/runs/%d", admAllDet.Run.ID), "", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("view_empty get run = %d, want 403", rec.Code)
		}
	})
}
