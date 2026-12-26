package httpapi

import (
	"bytes"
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
	"suar/internal/backup"
	"suar/internal/database"
	"suar/internal/mcp"
	"suar/internal/runbooks"
	"suar/internal/vault"
)

func TestMCPv2TokenScopesAndRunbookMCPAllowedHTTP(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, nil)
	auditStore := audit.NewStore(db)
	testLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	adminHash, _ := auth.HashPassword("admin-secret-123")
	adminUser, err := authStore.CreateUser(ctx, auth.User{
		Username: "admin", PasswordHash: adminHash, Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	viewerHash, _ := auth.HashPassword("viewer-secret-123")
	_, err = authStore.CreateUser(ctx, auth.User{
		Username: "viewer", PasswordHash: viewerHash, Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	rbSvc := runbooks.NewService(runbooks.ServiceOptions{DB: db, Audit: auditStore, Log: testLog})
	mcpSvc := mcp.NewService(mcp.Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Runbooks:     rbSvc,
	})
	h := NewHandler(Deps{
		Log:        testLog,
		Auth:       authSvc,
		MCP:        mcpSvc,
		Runbooks:   rbSvc,
		SessionTTL: time.Hour,
	})

	loginCookie := func(user, pass string) *http.Cookie {
		body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				return c
			}
		}
		t.Fatalf("failed login for %s: %d %s", user, rec.Code, rec.Body.String())
		return nil
	}

	adminCookie := loginCookie("admin", "admin-secret-123")
	viewerCookie := loginCookie("viewer", "viewer-secret-123")

	// 1. Admin creates MCP token with custom valid scopes.
	tokBody := `{"name":"ops-agent","expires_in_days":30,"scopes":["observability:read","logs:read","runbooks:execute"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/mcp/tokens", strings.NewReader(tokBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"runbooks:execute"`) {
		t.Fatalf("POST /api/mcp/tokens = %d %s", rec.Code, rec.Body.String())
	}

	// 2. Invalid scope -> 400; Viewer requesting alerts:manage -> 403; oversized body -> 413.
	reqBad := httptest.NewRequest(http.MethodPost, "/api/mcp/tokens", strings.NewReader(`{"name":"bad","expires_in_days":7,"scopes":["super:root"]}`))
	reqBad.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBad)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown scope code = %d, want 400", rec.Code)
	}

	reqForb := httptest.NewRequest(http.MethodPost, "/api/mcp/tokens", strings.NewReader(`{"name":"esc","expires_in_days":7,"scopes":["alerts:manage"]}`))
	reqForb.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqForb)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer alerts:manage code = %d, want 403", rec.Code)
	}

	reqBig := httptest.NewRequest(http.MethodPost, "/api/mcp/tokens", strings.NewReader(`{"name":"`+strings.Repeat("x", 9000)+`","expires_in_days":7}`))
	reqBig.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBig)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized token body = %d, want 413", rec.Code)
	}

	// 3. GET /api/mcp/status exposes available_scopes.
	reqStatus := httptest.NewRequest(http.MethodGet, "/api/mcp/status", nil)
	reqStatus.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqStatus)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"available_scopes"`) {
		t.Fatalf("GET /api/mcp/status = %d %s", rec.Code, rec.Body.String())
	}

	// 4. Admin creates runbook with mcp_allowed=true; verify returned on GET and preserved in .suarbak.
	rbPayload := `{"name":"MCP Safe Restart","description":"safe","script":"echo ok","interpreter":"sh","timeoutSeconds":60,"maxConcurrency":2,"defaultScopeType":"all","parameters":[],"mcp_allowed":true}`
	reqRB := httptest.NewRequest(http.MethodPost, "/api/v1/runbooks", strings.NewReader(rbPayload))
	reqRB.Header.Set("Content-Type", "application/json")
	reqRB.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqRB)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"mcp_allowed":true`) {
		t.Fatalf("POST /api/v1/runbooks = %d %s", rec.Code, rec.Body.String())
	}
	var createdRB runbooks.Runbook
	if err := json.Unmarshal(rec.Body.Bytes(), &createdRB); err != nil {
		t.Fatal(err)
	}

	// Direct handler RBAC guard: non-admin identity attempting mcp_allowed=true gets 403.
	opCtx := context.WithValue(ctx, identityKey{}, auth.Identity{ID: 999, Username: "op", Role: auth.RoleOperator})
	reqOpRB := httptest.NewRequest(http.MethodPost, "/api/v1/runbooks", strings.NewReader(rbPayload)).WithContext(opCtx)
	rec = httptest.NewRecorder()
	handleCreateRunbook(Deps{Log: testLog, Runbooks: rbSvc})(rec, reqOpRB)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin create runbook mcp_allowed=true code = %d, want 403", rec.Code)
	}
	reqOpPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/runbooks/1", strings.NewReader(`{"mcp_allowed":true}`)).WithContext(opCtx)
	reqOpPatch.SetPathValue("id", "1")
	rec = httptest.NewRecorder()
	handleUpdateRunbook(Deps{Log: testLog, Runbooks: rbSvc})(rec, reqOpPatch)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin patch runbook mcp_allowed=true code = %d, want 403", rec.Code)
	}

	// 5. Verify .suarbak export/restore preserves mcp_allowed=true cleanly.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	bakStore := backup.NewStore(db, vault.New(key), auditStore, "3.0.0")
	uid := adminUser.ID
	sealed, err := bakStore.Export(ctx, backup.ExportRequest{
		Selection:  backup.ExportSelection{Runbooks: true},
		Passphrase: "test-passphrase-1234",
	}, backup.Actor{UserID: &uid, Source: audit.SourceWeb})
	if err != nil {
		t.Fatalf("backup Export: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM runbooks WHERE id = $1`, createdRB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := bakStore.Restore(ctx, sealed, "test-passphrase-1234", backup.ConflictModeOverwrite, backup.Actor{UserID: &uid, Source: audit.SourceWeb}); err != nil {
		t.Fatalf("backup Restore: %v", err)
	}
	var restoredAllowed bool
	if err := db.QueryRowContext(ctx, `SELECT mcp_allowed FROM runbooks WHERE name = 'MCP Safe Restart'`).Scan(&restoredAllowed); err != nil {
		t.Fatal(err)
	}
	if !restoredAllowed {
		t.Fatal("expected restored runbook to preserve mcp_allowed = true")
	}
}
