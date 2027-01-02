package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/oidc"
	"suar/internal/vault"
)

type httpTestMockIDP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	nonce  string
	groups []string
}

func newHTTPTestMockIDP(t *testing.T) *httpTestMockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	m := &httpTestMockIDP{key: key, groups: []string{"suar-admins"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.server.URL,
			"authorization_endpoint":                m.server.URL + "/authorize",
			"token_endpoint":                        m.server.URL + "/token",
			"jwks_uri":                              m.server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(m.key.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.key.PublicKey.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		nonce := m.nonce
		groups := append([]string(nil), m.groups...)
		m.mu.Unlock()
		now := time.Now().UTC()
		hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		pay, _ := json.Marshal(map[string]any{
			"iss": m.server.URL, "sub": "http-sub-1", "aud": "suar-http",
			"iat": now.Add(-10 * time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
			"nonce": nonce, "email": "sso-admin@example.com", "preferred_username": "ssoadmin",
			"groups": groups,
		})
		inp := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
		sum := sha256.Sum256([]byte(inp))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, sum[:])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok", "token_type": "Bearer", "expires_in": 300,
			"id_token": inp + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func TestOIDCHTTPFlow_RBAC_AndBreakGlassLocalLogin(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()
	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, nil)
	auditStore := audit.NewStore(db)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	v := vault.New(key)

	// Seed primary bootstrap admin and a regular local operator.
	adminHash, _ := auth.HashPassword("bootstrap-pass-123")
	_, err := authStore.CreateUser(ctx, auth.User{
		Username: "admin", PasswordHash: adminHash, Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	opHash, _ := auth.HashPassword("operator-pass-123")
	_, err = authStore.CreateUser(ctx, auth.User{
		Username: "localop", PasswordHash: opHash, Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}

	idp := newHTTPTestMockIDP(t)
	oidcSvc := oidc.NewService(oidc.ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		HTTPClient:        idp.server.Client(),
		AllowInsecureHTTP: true,
	})
	authSvc.SetLocalLoginPolicy(oidcSvc.LocalLoginDisabled)

	testLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewHandler(Deps{
		Log:        testLog,
		Auth:       authSvc,
		OIDC:       oidcSvc,
		SessionTTL: time.Hour,
	})

	// Helper to login and extract session cookie.
	loginAs := func(username, password string) (*httptest.ResponseRecorder, *http.Cookie) {
		body, _ := json.Marshal(map[string]string{"username": username, "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var sc *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				sc = c
			}
		}
		return rec, sc
	}

	_, adminCookie := loginAs("admin", "bootstrap-pass-123")
	_, opCookie := loginAs("localop", "operator-pass-123")
	if adminCookie == nil || opCookie == nil {
		t.Fatal("failed to login seeded users")
	}

	// 1. Public status works unauthenticated.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}

	// 2. Non-admin gets 403 on settings endpoints.
	reqOp := httptest.NewRequest(http.MethodGet, "/api/v1/settings/oidc", nil)
	reqOp.AddCookie(opCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqOp)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator GET /settings/oidc = %d, want 403", rec.Code)
	}

	// 3. Oversized PUT body rejected with 413.
	bigBody := `{"provider_name":"` + strings.Repeat("a", 70*1024) + `"}`
	reqBig := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", strings.NewReader(bigBody))
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBig)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT = %d, want 413", rec.Code)
	}

	// 4. Unrestricted admin configures OIDC + disable_local_login = true.
	cfgPayload, _ := json.Marshal(oidc.UpdateConfigInput{
		Enabled:           true,
		ProviderName:      "Authentik",
		IssuerURL:         idp.server.URL,
		ClientID:          "suar-http",
		ClientSecret:      "http-secret",
		Scopes:            "openid profile email groups",
		DisableLocalLogin: true,
		Mappings: []oidc.GroupMappingInput{
			{GroupName: "suar-admins", Priority: 10, Role: "admin", ScopeMode: oidc.ScopeModeUnrestricted},
		},
	})
	reqPut := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", bytes.NewReader(cfgPayload))
	reqPut.Header.Set("Content-Type", "application/json")
	reqPut.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqPut)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT /settings/oidc = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// 5. GET /api/v1/settings/oidc masks client_secret and returns callback_url.
	reqGet := httptest.NewRequest(http.MethodGet, "http://suar.local/api/v1/settings/oidc", nil)
	reqGet.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqGet)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "http-secret") {
		t.Fatalf("GET /settings/oidc failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}

	// 6. POST /api/v1/settings/oidc/test succeeds.
	reqTest := httptest.NewRequest(http.MethodPost, "/api/v1/settings/oidc/test", strings.NewReader(`{}`))
	reqTest.Header.Set("Content-Type", "application/json")
	reqTest.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqTest)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("POST /settings/oidc/test = %d %s", rec.Code, rec.Body.String())
	}

	// 7. BREAK-GLASS TEST: regular local user blocked with 403 local_login_disabled; primary bootstrap admin STILL succeeds!
	opRec, _ := loginAs("localop", "operator-pass-123")
	if opRec.Code != http.StatusForbidden || !strings.Contains(opRec.Body.String(), "local_login_disabled") {
		t.Fatalf("expected regular local user blocked with 403 local_login_disabled, got %d %s", opRec.Code, opRec.Body.String())
	}
	bgRec, bgCookie := loginAs("admin", "bootstrap-pass-123")
	if bgRec.Code != http.StatusOK || bgCookie == nil {
		t.Fatalf("expected primary bootstrap admin break-glass login to succeed, got %d %s", bgRec.Code, bgRec.Body.String())
	}

	// 8. Full HTTP OIDC login -> callback flow.
	reqLogin := httptest.NewRequest(http.MethodGet, "http://suar.local/api/v1/auth/oidc/login?return_to=/servers", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqLogin)
	if rec.Code != http.StatusFound {
		t.Fatalf("GET /auth/oidc/login = %d, want 302", rec.Code)
	}
	var stateCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly {
		t.Fatalf("expected HttpOnly state cookie, got %+v", stateCookie)
	}
	authLoc, _ := url.Parse(rec.Header().Get("Location"))
	stateVal := authLoc.Query().Get("state")
	idp.mu.Lock()
	idp.nonce = authLoc.Query().Get("nonce")
	idp.mu.Unlock()

	// Callback without browser-binding cookie redirects to /login?oidc_error=invalid_state.
	reqBadCB := httptest.NewRequest(http.MethodGet, "http://suar.local/api/v1/auth/oidc/callback?state="+url.QueryEscape(stateVal)+"&code=abc", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBadCB)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?oidc_error=invalid_state" {
		t.Fatalf("missing cookie callback = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Valid callback sets Suar session cookie and redirects to /servers.
	reqCB := httptest.NewRequest(http.MethodGet, "http://suar.local/api/v1/auth/oidc/callback?state="+url.QueryEscape(stateVal)+"&code=abc", nil)
	reqCB.AddCookie(stateCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqCB)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/servers" {
		t.Fatalf("valid callback = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	var ssoSession *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			ssoSession = c
		}
	}
	if ssoSession == nil {
		t.Fatal("expected suar_session cookie after OIDC callback")
	}

	// Verify /api/v1/auth/me works with the OIDC-issued session cookie!
	reqMe := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	reqMe.AddCookie(ssoSession)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqMe)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"ssoadmin"`) {
		t.Fatalf("GET /auth/me with OIDC session = %d %s", rec.Code, rec.Body.String())
	}

	// 9. Fail-closed 503 audit_unavailable when audit store is nil.
	noAuditOIDC := oidc.NewService(oidc.ServiceOptions{
		DB: db, Vault: v, Audit: nil, HTTPClient: idp.server.Client(), AllowInsecureHTTP: true,
	})
	noAuditHandler := NewHandler(Deps{Log: testLog, Auth: authSvc, OIDC: noAuditOIDC, SessionTTL: time.Hour})
	reqFailAudit := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", bytes.NewReader(cfgPayload))
	reqFailAudit.Header.Set("Content-Type", "application/json")
	reqFailAudit.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	noAuditHandler.ServeHTTP(rec, reqFailAudit)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit_unavailable") {
		t.Fatalf("expected 503 audit_unavailable, got %d %s", rec.Code, rec.Body.String())
	}

	// 10. Additional error branches on callback, PUT, and POST /test.
	// Provider error param on callback must also clear the OIDC state cookie BEFORE redirect 302.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?error=access_denied", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?oidc_error=provider_error" {
		t.Fatalf("provider error callback = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	var clearedState bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidcStateCookieName && c.MaxAge < 0 {
			clearedState = true
		}
	}
	if !clearedState {
		t.Fatalf("callback 302 redirect did not emit Set-Cookie deletion for %s: %v", oidcStateCookieName, rec.Result().Cookies())
	}
	// Missing state/code on callback.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?oidc_error=invalid_state" {
		t.Fatalf("empty callback = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Mismatched state cookie on callback.
	reqMismatch := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=abc&code=123", nil)
	reqMismatch.AddCookie(&http.Cookie{Name: oidcStateCookieName, Value: "wrong-hash"})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqMismatch)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?oidc_error=invalid_state" {
		t.Fatalf("mismatched cookie callback = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Access denied (unmapped groups) redirects to /login?oidc_error=access_denied.
	reqLoginDeny := httptest.NewRequest(http.MethodGet, "http://suar.local/api/v1/auth/oidc/login", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqLoginDeny)
	var denyCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			denyCookie = c
		}
	}
	denyLoc, _ := url.Parse(rec.Header().Get("Location"))
	idp.mu.Lock()
	idp.nonce = denyLoc.Query().Get("nonce")
	idp.groups = []string{"no-such-group"}
	idp.mu.Unlock()
	reqCBDeny := httptest.NewRequest(http.MethodGet, "http://suar.local/api/v1/auth/oidc/callback?state="+url.QueryEscape(denyLoc.Query().Get("state"))+"&code=abc", nil)
	reqCBDeny.AddCookie(denyCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqCBDeny)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?oidc_error=access_denied" {
		t.Fatalf("access denied callback = %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// PUT invalid config -> 400.
	reqBadPut := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", strings.NewReader(`{"enabled":true,"issuer_url":"","client_id":""}`))
	reqBadPut.Header.Set("Content-Type", "application/json")
	reqBadPut.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBadPut)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT = %d, want 400", rec.Code)
	}

	// POST /test with invalid JSON -> 400, oversized body -> 413, audit unavailable -> 503.
	reqBadTest := httptest.NewRequest(http.MethodPost, "/api/v1/settings/oidc/test", strings.NewReader(`{bad`))
	reqBadTest.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBadTest)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON /test = %d, want 400", rec.Code)
	}
	reqBigTest := httptest.NewRequest(http.MethodPost, "/api/v1/settings/oidc/test", strings.NewReader(`{"issuer_url":"`+strings.Repeat("a", 5000)+`"}`))
	reqBigTest.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBigTest)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /test = %d, want 413", rec.Code)
	}
	reqNoAuditTest := httptest.NewRequest(http.MethodPost, "/api/v1/settings/oidc/test", strings.NewReader(`{}`))
	reqNoAuditTest.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	noAuditHandler.ServeHTTP(rec, reqNoAuditTest)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no-audit /test = %d, want 503", rec.Code)
	}

	// Untrusted peer spoofing X-Forwarded-Proto: https MUST NOT upgrade scheme to https.
	reqUntrusted := httptest.NewRequest(http.MethodGet, "http://suar.example.com/api/v1/settings/oidc", nil)
	reqUntrusted.RemoteAddr = "203.0.113.10:12345"
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	reqUntrusted.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reqUntrusted)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"callback_url":"http://suar.example.com/api/v1/auth/oidc/callback"`) {
		t.Fatalf("untrusted X-Forwarded-Proto callback_url = %d %s", rec.Code, rec.Body.String())
	}

	// Trusted proxy supplying X-Forwarded-Proto: https derives https callback URL; TrustedOrigin takes precedence.
	trustedProxyHandler := NewHandler(Deps{
		Log:            testLog,
		Auth:           authSvc,
		OIDC:           oidcSvc,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		SessionTTL:     time.Hour,
	})
	reqTrustedProxy := httptest.NewRequest(http.MethodGet, "http://suar.example.com/api/v1/settings/oidc", nil)
	reqTrustedProxy.RemoteAddr = "127.0.0.1:43210"
	reqTrustedProxy.Header.Set("X-Forwarded-Proto", "https")
	reqTrustedProxy.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	trustedProxyHandler.ServeHTTP(rec, reqTrustedProxy)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"callback_url":"https://suar.example.com/api/v1/auth/oidc/callback"`) {
		t.Fatalf("trusted proxy https callback_url = %d %s", rec.Code, rec.Body.String())
	}

	trustedOriginHandler := NewHandler(Deps{
		Log:           testLog,
		Auth:          authSvc,
		OIDC:          oidcSvc,
		TrustedOrigin: "https://panel.suar.example",
		SessionTTL:    time.Hour,
	})
	reqOrigin := httptest.NewRequest(http.MethodGet, "http://internal-host:8080/api/v1/settings/oidc", nil)
	reqOrigin.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	trustedOriginHandler.ServeHTTP(rec, reqOrigin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"callback_url":"https://panel.suar.example/api/v1/auth/oidc/callback"`) {
		t.Fatalf("TrustedOrigin callback_url = %d %s", rec.Code, rec.Body.String())
	}
}
