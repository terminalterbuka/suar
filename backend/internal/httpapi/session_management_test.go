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
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/terminal"
)

type controllableClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *controllableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *controllableClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func setupSessionHTTPTest(t *testing.T, ttl, idleTimeout time.Duration) (http.Handler, *auth.Service, *sql.DB, *controllableClock) {
	t.Helper()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	clock := &controllableClock{now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	authSvc := auth.NewService(authStore, ttl, log)
	authSvc.SetClock(clock.Now)
	authSvc.SetIdleTimeout(idleTimeout)
	authSvc.SetActivityThrottle(time.Minute)
	authSvc.ConfigureTwoFactor(nil, auditStore)

	if err := authSvc.Bootstrap(t.Context(), "admin", "admin-pass-1234"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	adminUser, err := authStore.UserByUsername(t.Context(), "admin")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	userSvc := auth.NewUserService(authStore, auditStore)
	if _, err := userSvc.CreateUser(t.Context(), adminUser.ID, "bob", "bob-pass-12345", auth.RoleViewer); err != nil {
		t.Fatalf("create bob: %v", err)
	}

	h := NewHandler(Deps{
		Log:          log,
		Auth:         authSvc,
		Users:        userSvc,
		AuditQuery:   auditStore,
		SessionTTL:   ttl,
		CookieSecure: false,
		Terminal: &TerminalDeps{
			Registry: terminal.NewRegistry(terminal.Options{Log: log}),
		},
	})
	return h, authSvc, db, clock
}

func loginViaHTTP(t *testing.T, h http.Handler, username, password, remoteAddr, ua string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"`+username+`","password":"`+password+`"}`))
	req.RemoteAddr = remoteAddr
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login(%s) code=%d body=%s", username, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c.Value
		}
	}
	t.Fatalf("login(%s) missing session cookie", username)
	return ""
}

func TestSessionIdleTimeoutAndBackgroundPollingHTTP(t *testing.T) {
	h, _, _, clock := setupSessionHTTPTest(t, 2*time.Hour, 10*time.Minute)
	cookie := loginViaHTTP(t, h, "admin", "admin-pass-1234", "203.0.113.10:55123", "Mozilla/5.0 Chrome/130.0")

	// /auth/me returns session metadata and idle_timeout_seconds.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("me code=%d body=%s", rec.Code, rec.Body.String())
	}
	var me map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me["session_id"] == nil || me["session_expires_at"] == nil || me["last_activity_at"] == nil {
		t.Fatalf("missing session fields in /auth/me: %s", rec.Body.String())
	}
	if int(me["idle_timeout_seconds"].(float64)) != 600 {
		t.Fatalf("idle_timeout_seconds = %v, want 600", me["idle_timeout_seconds"])
	}
	initialActivity := me["last_activity_at"].(string)

	// Background request after 7m does NOT extend last_activity_at.
	clock.Advance(7 * time.Minute)
	bgReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	bgReq.Header.Set("X-Suar-Background", "1")
	bgReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	bgRec := httptest.NewRecorder()
	h.ServeHTTP(bgRec, bgReq)
	if bgRec.Code != http.StatusOK {
		t.Fatalf("bg me code=%d", bgRec.Code)
	}
	var bgMe map[string]any
	if err := json.Unmarshal(bgRec.Body.Bytes(), &bgMe); err != nil {
		t.Fatal(err)
	}
	if bgMe["last_activity_at"].(string) != initialActivity {
		t.Fatalf("X-Suar-Background extended last_activity_at: %v -> %v", initialActivity, bgMe["last_activity_at"])
	}

	// Keepalive refreshes last_activity_at without moving session_expires_at.
	keepReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/session/keepalive", nil)
	keepReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	keepRec := httptest.NewRecorder()
	h.ServeHTTP(keepRec, keepReq)
	if keepRec.Code != http.StatusOK {
		t.Fatalf("keepalive code=%d body=%s", keepRec.Code, keepRec.Body.String())
	}
	var keepBody map[string]any
	if err := json.Unmarshal(keepRec.Body.Bytes(), &keepBody); err != nil {
		t.Fatal(err)
	}
	if keepBody["last_activity_at"].(string) == initialActivity {
		t.Fatalf("keepalive did not advance last_activity_at")
	}
	if keepBody["session_expires_at"].(string) != me["session_expires_at"].(string) {
		t.Fatalf("keepalive modified session_expires_at")
	}

	// Advance 11m past keepalive -> session must expire with 401.
	clock.Advance(11 * time.Minute)
	expReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	expReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	expRec := httptest.NewRecorder()
	h.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after idle expiry, got %d body=%s", expRec.Code, expRec.Body.String())
	}
}

func TestActiveSessionsListRevokeAndAuditHTTP(t *testing.T) {
	h, authSvc, db, clock := setupSessionHTTPTest(t, 2*time.Hour, 30*time.Minute)

	c1 := loginViaHTTP(t, h, "admin", "admin-pass-1234", "203.0.113.1:1001", "Firefox/132.0")
	clock.Advance(time.Minute)
	c2 := loginViaHTTP(t, h, "admin", "admin-pass-1234", "203.0.113.2:1002", "Chrome/131.0")
	clock.Advance(time.Minute)
	c3 := loginViaHTTP(t, h, "admin", "admin-pass-1234", "203.0.113.3:1003", "Safari/18.0")
	bobCookie := loginViaHTTP(t, h, "bob", "bob-pass-12345", "203.0.113.99:9999", "Edge/130.0")

	// List sessions for c3.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sessions", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: c3})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list sessions code=%d body=%s", rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	if strings.Contains(bodyStr, "token") || strings.Contains(bodyStr, auth.HashToken(c3)) || strings.Contains(bodyStr, c3) {
		t.Fatalf("session list leaked token data: %s", bodyStr)
	}
	var listResp struct {
		Sessions []struct {
			ID        int64  `json:"id"`
			IsCurrent bool   `json:"is_current"`
			IPAddress string `json:"ip_address"`
			UserAgent string `json:"user_agent"`
		} `json:"sessions"`
		IdleTimeoutSeconds int64 `json:"idle_timeout_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Sessions) != 3 || listResp.IdleTimeoutSeconds != 1800 {
		t.Fatalf("unexpected sessions response: %+v", listResp)
	}
	if !listResp.Sessions[0].IsCurrent || listResp.Sessions[0].IPAddress != "203.0.113.3" {
		t.Fatalf("expected newest session to be current: %+v", listResp.Sessions[0])
	}

	// Bob cannot revoke admin's session.
	targetID := listResp.Sessions[1].ID
	crossReq := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/"+sessionIDStr(targetID), nil)
	crossReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: bobCookie})
	crossRec := httptest.NewRecorder()
	h.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusNotFound {
		t.Fatalf("cross-user revoke code=%d, want 404", crossRec.Code)
	}

	// Revoke c2 by ID.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/"+sessionIDStr(targetID), nil)
	delReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: c3})
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("revoke session code=%d body=%s", delRec.Code, delRec.Body.String())
	}

	// c2 now returns 401.
	checkC2 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	checkC2.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: c2})
	checkC2Rec := httptest.NewRecorder()
	h.ServeHTTP(checkC2Rec, checkC2)
	if checkC2Rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session c2 returned %d", checkC2Rec.Code)
	}

	// Revoke other sessions via DELETE /api/v1/auth/sessions.
	othersReq := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions", nil)
	othersReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: c3})
	othersRec := httptest.NewRecorder()
	h.ServeHTTP(othersRec, othersReq)
	if othersRec.Code != http.StatusOK {
		t.Fatalf("revoke others code=%d body=%s", othersRec.Code, othersRec.Body.String())
	}

	// c1 is revoked, c3 stays valid.
	checkC1 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	checkC1.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: c1})
	checkC1Rec := httptest.NewRecorder()
	h.ServeHTTP(checkC1Rec, checkC1)
	if checkC1Rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected c1 revoked, got %d", checkC1Rec.Code)
	}

	checkC3 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	checkC3.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: c3})
	checkC3Rec := httptest.NewRecorder()
	h.ServeHTTP(checkC3Rec, checkC3)
	if checkC3Rec.Code != http.StatusOK {
		t.Fatalf("expected c3 active, got %d", checkC3Rec.Code)
	}

	// MCP token isolation still rejects suar_mcp_ tokens on session endpoints.
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/auth/sessions"},
		{http.MethodPost, "/api/v1/auth/session/keepalive"},
	} {
		mcpReq := httptest.NewRequest(ep.method, ep.path, nil)
		mcpReq.Header.Set("Authorization", "Bearer suar_mcp_fake_token_should_fail")
		mcpRec := httptest.NewRecorder()
		h.ServeHTTP(mcpRec, mcpReq)
		if mcpRec.Code != http.StatusUnauthorized {
			t.Fatalf("MCP token on %s %s returned %d, want 401", ep.method, ep.path, mcpRec.Code)
		}
	}

	// Audit events recorded for both actions.
	var revokeCount, revokeOthersCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = $1`, audit.ActionAuthSessionRevoke).Scan(&revokeCount); err != nil || revokeCount != 1 {
		t.Fatalf("audit auth.session.revoke count=%d err=%v", revokeCount, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = $1`, audit.ActionAuthSessionRevokeOthers).Scan(&revokeOthersCount); err != nil || revokeOthersCount != 1 {
		t.Fatalf("audit auth.session.revoke_others count=%d err=%v", revokeOthersCount, err)
	}

	// Verify idleTimeout = 0 disables idle timeout in HTTP path as well.
	authSvc.SetIdleTimeout(0)
	cInf := loginViaHTTP(t, h, "bob", "bob-pass-12345", "203.0.113.50:5000", "curl/8.0")
	clock.Advance(90 * time.Minute)
	meInf := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meInf.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cInf})
	meInfRec := httptest.NewRecorder()
	h.ServeHTTP(meInfRec, meInf)
	if meInfRec.Code != http.StatusOK {
		t.Fatalf("idleTimeout=0 should keep session active until TTL: code=%d", meInfRec.Code)
	}
	var infBody map[string]any
	_ = json.Unmarshal(meInfRec.Body.Bytes(), &infBody)
	if int(infBody["idle_timeout_seconds"].(float64)) != 0 {
		t.Fatalf("expected idle_timeout_seconds=0, got %v", infBody["idle_timeout_seconds"])
	}
}

func TestRevokeSessionAuditFailClosedHTTP(t *testing.T) {
	h, authSvc, _, _ := setupSessionHTTPTest(t, time.Hour, 30*time.Minute)
	cookie := loginViaHTTP(t, h, "admin", "admin-pass-1234", "203.0.113.10:1234", "Chrome/131.0")

	// Break audit writes via explicit failing writer.
	authSvc.SetAuditWriter(failingHTTPTestAuditWriter{})
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when audit unavailable, got %d body=%s", rec.Code, rec.Body.String())
	}
}

type failingHTTPTestAuditWriter struct{}

func (failingHTTPTestAuditWriter) InsertTx(_ context.Context, _ *sql.Tx, _ audit.Event) error {
	return errors.New("audit unavailable")
}

func sessionIDStr(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
