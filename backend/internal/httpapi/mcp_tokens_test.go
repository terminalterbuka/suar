package httpapi

import (
	"encoding/json"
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
	"suar/internal/mcp"
)

func setupMCPTokenHTTPTest(t *testing.T, enabled bool, disabledTools []string) (http.Handler, *auth.Service, auth.User, auth.User) {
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
		t.Fatalf("load admin: %v", err)
	}
	userSvc := auth.NewUserService(authStore, auditStore)
	viewerRec, err := userSvc.CreateUser(t.Context(), adminUser.ID, "viewer", "viewer-pass-1234", auth.RoleViewer)
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}

	mcpSvc := mcp.NewService(mcp.Options{
		DB:            db,
		AuthStore:     authStore,
		Audit:         auditStore,
		Enabled:       enabled,
		RateLimitRPM:  60,
		DisabledTools: disabledTools,
	})

	h := NewHandler(Deps{
		Log:          log,
		Auth:         authSvc,
		MCP:          mcpSvc,
		SessionTTL:   time.Hour,
		CookieSecure: false,
	})
	return h, authSvc, adminUser, viewerRec.User
}

func loginCookieForTest(t *testing.T, authSvc *auth.Service, username, password string) string {
	t.Helper()
	_, tok, err := authSvc.Login(t.Context(), "127.0.0.1", username, password)
	if err != nil {
		t.Fatalf("login(%s): %v", username, err)
	}
	return tok
}

func TestMCPTokenEndpointsLifecycleAndIsolation(t *testing.T) {
	h, authSvc, _, _ := setupMCPTokenHTTPTest(t, true, []string{"get_os_updates"})
	adminCookie := loginCookieForTest(t, authSvc, "admin", "admin-pass-1234")
	viewerCookie := loginCookieForTest(t, authSvc, "viewer", "viewer-pass-1234")

	// Status filters disabled tool and RBAC.
	statusRec := doWithCookie(h, http.MethodGet, "/api/mcp/status", viewerCookie)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("viewer status code = %d body = %s", statusRec.Code, statusRec.Body.String())
	}
	var viewerStatus mcp.StatusInfo
	if err := json.Unmarshal(statusRec.Body.Bytes(), &viewerStatus); err != nil {
		t.Fatal(err)
	}
	if !viewerStatus.Enabled || viewerStatus.RateLimitRPM != 60 {
		t.Fatalf("unexpected viewer status: %+v", viewerStatus)
	}
	if slices.Contains(viewerStatus.AvailableTools, "get_os_updates") || slices.Contains(viewerStatus.AvailableTools, "list_audit_events") {
		t.Fatalf("unexpected tools for viewer: %v", viewerStatus.AvailableTools)
	}

	// Create token via POST /api/mcp/tokens.
	createReq := httptest.NewRequest(http.MethodPost, "/api/mcp/tokens", strings.NewReader(`{"name":"Cursor Dev","expires_in_days":14,"allowed_tools":["list_servers"]}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: viewerCookie})
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create token code = %d body = %s", createRec.Code, createRec.Body.String())
	}
	var created mcp.CreateTokenResult
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, mcp.TokenPrefix) {
		t.Fatalf("missing suar_mcp_ prefix: %q", created.Token)
	}

	// GET /api/mcp/tokens never leaks token_hash or raw token.
	listRec := doWithCookie(h, http.MethodGet, "/api/mcp/tokens", viewerCookie)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list tokens code = %d", listRec.Code)
	}
	listBody := listRec.Body.String()
	if strings.Contains(listBody, created.Token) || strings.Contains(listBody, "token_hash") || strings.Contains(listBody, mcp.HashToken(created.Token)) {
		t.Fatalf("list tokens leaked sensitive token material: %s", listBody)
	}

	// MCP token MUST be rejected by /api/mcp/status, /api/mcp/tokens, and dashboard REST routes.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/mcp/status"},
		{http.MethodGet, "/api/mcp/tokens"},
		{http.MethodGet, "/api/v1/auth/me"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+created.Token)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminCookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with suar_mcp_ Bearer returned %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Admin can revoke viewer's token.
	delRec := doWithCookie(h, http.MethodDelete, "/api/mcp/tokens/"+strconvI64(created.TokenInfo.ID), adminCookie)
	if delRec.Code != http.StatusOK {
		t.Fatalf("admin delete token code = %d body = %s", delRec.Code, delRec.Body.String())
	}
}

func TestMCPTokenDisabledAllowsRevokeBlocksCreate(t *testing.T) {
	h, authSvc, _, _ := setupMCPTokenHTTPTest(t, false, nil)
	adminCookie := loginCookieForTest(t, authSvc, "admin", "admin-pass-1234")

	req := httptest.NewRequest(http.MethodPost, "/api/mcp/tokens", strings.NewReader(`{"name":"Test","expires_in_days":7}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("create while disabled code = %d, want 403", rec.Code)
	}
	if code, _ := errorBody(t, rec); code != "mcp_disabled" {
		t.Fatalf("error code = %q, want mcp_disabled", code)
	}

	// Revoke route stays active even when MCP is disabled (404 for missing token, not 403/404 disabled).
	delRec := doWithCookie(h, http.MethodDelete, "/api/mcp/tokens/999", adminCookie)
	if delRec.Code != http.StatusNotFound {
		t.Fatalf("revoke missing token while disabled code = %d, want 404", delRec.Code)
	}
}

func strconvI64(v int64) string {
	return strings.TrimSpace(jsonNumber(v))
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
