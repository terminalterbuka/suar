package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/files"
	"suar/internal/mcp"
	"suar/internal/server"
)

type failingAudit struct{}

func (failingAudit) InsertTx(context.Context, *sql.Tx, audit.Event) error {
	return errors.New("audit down")
}

func setupMCPTransportTest(t *testing.T, enabled bool, rpm int, disabledTools []string, customAudit interface {
	InsertTx(context.Context, *sql.Tx, audit.Event) error
}) (http.Handler, *sql.DB, *auth.Service, *mcp.Service, auth.User, auth.User, int64, int64) {
	t.Helper()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	authSvc := auth.NewService(authStore, time.Hour, log)
	if err := authSvc.Bootstrap(t.Context(), "admin", "admin-pass-1234"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	adminUser, err := authStore.UserByUsername(t.Context(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	userSvc := auth.NewUserService(authStore, auditStore)
	opRec, err := userSvc.CreateUser(t.Context(), adminUser.ID, "op-restricted", "op-pass-1234", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	var g1, g2, s1, s2 int64
	if err := db.QueryRow(`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('alpha', 'alpha', $1, $1) RETURNING id`, now).Scan(&g1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('beta', 'beta', $1, $1) RETURNING id`, now).Scan(&g2); err != nil {
		t.Fatal(err)
	}
	if _, err := userSvc.UpdateScope(t.Context(), adminUser.ID, opRec.ID, auth.AccessScopeRestricted, []int64{g1}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('alpha-01', '10.0.0.1', 22, 'suar-mon', 'ssh_key', 'reachable', $1, $1) RETURNING id`, now).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('beta-01', '10.0.0.2', 22, 'suar-mon', 'ssh_key', 'reachable', $1, $1) RETURNING id`, now).Scan(&s2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2), ($3, $4)`, s1, g1, s2, g2); err != nil {
		t.Fatal(err)
	}

	var aw interface {
		InsertTx(context.Context, *sql.Tx, audit.Event) error
	} = auditStore
	if customAudit != nil {
		aw = customAudit
	}

	mcpSvc := mcp.NewService(mcp.Options{
		DB:            db,
		AuthStore:     authStore,
		Audit:         aw,
		Enabled:       enabled,
		RateLimitRPM:  rpm,
		DisabledTools: disabledTools,
		Clock:         func() time.Time { return now },
	})

	h := NewHandler(Deps{
		Log:          log,
		Auth:         authSvc,
		Servers:      server.NewService(server.NewStore(db), nil, nil, nil),
		Terminal:     &TerminalDeps{TrustedOrigin: "https://suar.example.com"},
		Files:        files.NewService(files.ServiceOptions{Audit: auditStore}),
		MCP:          mcpSvc,
		SessionTTL:   time.Hour,
		CookieSecure: false,
	})
	return h, db, authSvc, mcpSvc, adminUser, opRec.User, s1, s2
}

func doMCP(h http.Handler, method, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/mcp", strings.NewReader(body))
	req.RemoteAddr = "198.51.100.12:55555"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMCPEndpointDisabledAndMethodHandling(t *testing.T) {
	hDisabled, _, _, _, _, _, _, _ := setupMCPTransportTest(t, false, 60, nil, nil)
	if rec := doMCP(hDisabled, http.MethodPost, "suar_mcp_dummy", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled POST /api/mcp code = %d, want 404", rec.Code)
	}

	hEnabled, _, _, _, _, _, _, _ := setupMCPTransportTest(t, true, 60, nil, nil)
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		rec := doMCP(hEnabled, method, "", "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/mcp code = %d, want 405", method, rec.Code)
		}
		if rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("%s /api/mcp Allow = %q, want POST", method, rec.Header().Get("Allow"))
		}
	}
}

func TestMCPEndpointAuthIsolationBatchRateLimitAndAudit(t *testing.T) {
	h, db, authSvc, mcpSvc, adminUser, opUser, s1, s2 := setupMCPTransportTest(t, true, 3, []string{"get_os_updates"}, nil)

	adminSessCookie := loginCookieForTest(t, authSvc, "admin", "admin-pass-1234")
	opTokRes, err := mcpSvc.CreateToken(t.Context(), opUser.ToIdentity(), mcp.CreateTokenInput{
		Name:          "op-limited",
		ExpiresInDays: 7,
		AllowedTools:  []string{"list_servers", "get_server_overview"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Dashboard session cookie or non-MCP bearer rejected on /api/mcp.
	cookieReq := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	cookieReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminSessCookie})
	cookieRec := httptest.NewRecorder()
	h.ServeHTTP(cookieRec, cookieReq)
	if cookieRec.Code != http.StatusUnauthorized {
		t.Fatalf("session cookie on /api/mcp code = %d, want 401", cookieRec.Code)
	}
	if rec := doMCP(h, http.MethodPost, adminSessCookie, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session token as bearer on /api/mcp code = %d, want 401", rec.Code)
	}
	// Valid MCP token rejected on REST, WebSSH terminal, SFTP files, and MCP token routes.
	for _, target := range []string{
		"/api/v1/servers",
		"/api/v1/servers/" + strconvI64(s1) + "/terminal",
		"/api/v1/servers/" + strconvI64(s1) + "/files",
		"/api/mcp/tokens",
		"/api/mcp/status",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+opTokRes.Token)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: opTokRes.Token})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s with suar_mcp_ token code = %d, want 401", target, rec.Code)
		}
	}

	// 2. Initialize, notifications/initialized (202), and tools/list.
	initRec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if initRec.Code != http.StatusOK || !strings.Contains(initRec.Body.String(), `"protocolVersion"`) {
		t.Fatalf("initialize: code=%d body=%s", initRec.Code, initRec.Body.String())
	}
	notifRec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("notifications/initialized code = %d, want 202", notifRec.Code)
	}
	listRec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list code = %d body = %s", listRec.Code, listRec.Body.String())
	}
	var listEnv struct {
		Result struct {
			Tools []mcp.ToolDefinition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listEnv); err != nil {
		t.Fatal(err)
	}
	if len(listEnv.Result.Tools) != 2 {
		t.Fatalf("tools/list len = %d, want 2 (token allowlist)", len(listEnv.Result.Tools))
	}
	for _, tool := range listEnv.Result.Tools {
		if !tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint || !tool.Annotations.IdempotentHint || tool.Annotations.OpenWorldHint {
			t.Fatalf("unexpected annotations on %s: %+v", tool.Name, tool.Annotations)
		}
	}

	// 3. 4th request within same minute hits per-token rate limit (429 + Retry-After).
	rlRec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit: code=%d retryAfter=%q", rlRec.Code, rlRec.Header().Get("Retry-After"))
	}

	// Verify last_used_at and last_used_ip were recorded.
	var lastIP sql.NullString
	var lastUsed sql.NullTime
	if err := db.QueryRow(`SELECT last_used_at, last_used_ip FROM mcp_tokens WHERE id = $1`, opTokRes.TokenInfo.ID).Scan(&lastUsed, &lastIP); err != nil {
		t.Fatal(err)
	}
	if !lastUsed.Valid || lastIP.String != "198.51.100.12" {
		t.Fatalf("last_used = %v / %q", lastUsed.Valid, lastIP.String)
	}

	// Fresh admin token to test batch, negative inputs, cross-scope, and audit log.
	adminTokRes, err := mcpSvc.CreateToken(t.Context(), adminUser.ToIdentity(), mcp.CreateTokenInput{Name: "admin-full", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}

	// 4. JSON-RPC batch rejected.
	batchRec := doMCP(h, http.MethodPost, adminTokRes.Token, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	if batchRec.Code != http.StatusBadRequest || !strings.Contains(batchRec.Body.String(), "-32600") {
		t.Fatalf("batch rejection: code=%d body=%s", batchRec.Code, batchRec.Body.String())
	}

	// 5. Unknown fields and path-like server_id rejected.
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_server_overview","arguments":{"server_id":"../1"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_server_overview","arguments":{"server_id":` + strconvI64(s1) + `,"extra":"nope"}}}`,
	} {
		rec := doMCP(h, http.MethodPost, adminTokRes.Token, payload)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "-32602") {
			t.Fatalf("strict validation payload=%s got code=%d body=%s", payload, rec.Code, rec.Body.String())
		}
	}

	// Advance clock 1 minute so op token resets, then test cross-scope denial and valid call.
	now2 := time.Date(2026, 12, 15, 11, 1, 0, 0, time.UTC)
	mcpSvc.SetClock(func() time.Time { return now2 })

	crossRec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_server_overview","arguments":{"server_id":`+strconvI64(s2)+`}}}`)
	if !strings.Contains(crossRec.Body.String(), "-32003") {
		t.Fatalf("cross-scope denial body=%s, want -32003", crossRec.Body.String())
	}
	okRec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_server_overview","arguments":{"server_id":`+strconvI64(s1)+`}}}`)
	if !strings.Contains(okRec.Body.String(), `"alpha-01"`) {
		t.Fatalf("allowed server overview body=%s", okRec.Body.String())
	}

	// Verify audit_events recorded source='mcp' with mcp_token_id, mcp_token_prefix, tool, server_id.
	var metaRaw string
	var outcome string
	if err := db.QueryRow(`
		SELECT outcome, metadata::text
		FROM audit_events
		WHERE action = $1 AND source = 'mcp' AND resource_id = $2 AND outcome = 'success'
		ORDER BY id DESC LIMIT 1`,
		audit.ActionMCPToolCall, s1,
	).Scan(&outcome, &metaRaw); err != nil {
		t.Fatalf("query mcp audit event: %v", err)
	}
	for _, want := range []string{`"mcp_token_id"`, `"mcp_token_prefix"`, `"get_server_overview"`, `"server_id"`} {
		if !strings.Contains(metaRaw, want) {
			t.Fatalf("audit metadata %s missing %s", metaRaw, want)
		}
	}

	// Verify tools/list for admin includes list_audit_events and excludes disabled get_os_updates.
	adminListRec := doMCP(h, http.MethodPost, adminTokRes.Token, `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`)
	var adminListEnv struct {
		Result struct {
			Tools []mcp.ToolDefinition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(adminListRec.Body.Bytes(), &adminListEnv); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(adminListEnv.Result.Tools))
	for _, tl := range adminListEnv.Result.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Contains(names, "list_audit_events") || slices.Contains(names, "get_os_updates") {
		t.Fatalf("admin tools/list = %v", names)
	}

	// 6. Revoked token, expired token, and disabled user all rejected with 401 on POST /api/mcp.
	if err := mcpSvc.RevokeToken(t.Context(), opUser.ToIdentity(), opTokRes.TokenInfo.ID); err != nil {
		t.Fatal(err)
	}
	if rec := doMCP(h, http.MethodPost, opTokRes.Token, `{"jsonrpc":"2.0","id":9,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token on /api/mcp code = %d, want 401", rec.Code)
	}

	// Disabled user rejected with 401.
	if _, err := db.Exec(`UPDATE users SET disabled_at = $2 WHERE id = $1`, adminUser.ID, now2); err != nil {
		t.Fatal(err)
	}
	if rec := doMCP(h, http.MethodPost, adminTokRes.Token, `{"jsonrpc":"2.0","id":10,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user token on /api/mcp code = %d, want 401", rec.Code)
	}
	if _, err := db.Exec(`UPDATE users SET disabled_at = NULL WHERE id = $1`, adminUser.ID); err != nil {
		t.Fatal(err)
	}

	// Expired token rejected with 401.
	mcpSvc.SetClock(func() time.Time { return now2.Add(8 * 24 * time.Hour) })
	if rec := doMCP(h, http.MethodPost, adminTokRes.Token, `{"jsonrpc":"2.0","id":11,"method":"ping"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token on /api/mcp code = %d, want 401", rec.Code)
	}
}

func TestMCPEndpointFailClosedAuditBlocksToolOutput(t *testing.T) {
	// First seed with real audit to create token, then swap to failing audit handler.
	hOK, db, authSvc, mcpSvc, adminUser, _, _, _ := setupMCPTransportTest(t, true, 60, nil, nil)
	_ = hOK
	tokRes, err := mcpSvc.CreateToken(t.Context(), adminUser.ToIdentity(), mcp.CreateTokenInput{Name: "fail-closed", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	mcpFailSvc := mcp.NewService(mcp.Options{
		DB:           db,
		AuthStore:    auth.NewStore(db),
		Audit:        failingAudit{},
		Enabled:      true,
		RateLimitRPM: 60,
		Clock:        func() time.Time { return now },
	})
	hFail := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         authSvc,
		MCP:          mcpFailSvc,
		SessionTTL:   time.Hour,
		CookieSecure: false,
	})

	rec := doMCP(hFail, http.MethodPost, tokRes.Token, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_servers","arguments":{}}}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("fail-closed audit code = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "alpha-01") || !strings.Contains(rec.Body.String(), "-32000") {
		t.Fatalf("fail-closed audit leaked data or wrong error: %s", rec.Body.String())
	}
}
