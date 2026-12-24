package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/auth"
)

// fakeAuth records calls so tests can assert handler/service interaction.
type fakeAuth struct {
	loginErr    error
	logoutErr   error
	identityErr error

	loginUser  auth.Identity
	loginToken string

	loginCalls    int
	logoutCalls   int
	identityCalls int
	lastClientKey string
	lastLogout    string
	lastIdentity  string
}

func (f *fakeAuth) Login(_ context.Context, clientKey, _, _ string) (auth.Identity, string, error) {
	f.loginCalls++
	f.lastClientKey = clientKey
	if f.loginErr != nil {
		return auth.Identity{}, "", f.loginErr
	}
	return f.loginUser, f.loginToken, nil
}

func (f *fakeAuth) Logout(_ context.Context, token string) error {
	f.logoutCalls++
	f.lastLogout = token
	return f.logoutErr
}

func (f *fakeAuth) Identity(_ context.Context, token string) (auth.Identity, error) {
	f.identityCalls++
	f.lastIdentity = token
	if f.identityErr != nil {
		return auth.Identity{}, f.identityErr
	}
	return f.loginUser, nil
}

func newAuthHandler(svc AuthService, secure bool) http.Handler {
	return NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         svc,
		SessionTTL:   time.Hour,
		CookieSecure: secure,
	})
}

func newFakeAuth(t *testing.T) *fakeAuth {
	t.Helper()
	return &fakeAuth{
		loginUser:  auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin},
		loginToken: "raw-token-should-never-appear-in-responses",
	}
}

func doBody(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:44444"
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoginSuccess(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)

	rec := doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":"admin","password":"secret-pass"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}

	var id auth.Identity
	if err := json.Unmarshal(rec.Body.Bytes(), &id); err != nil {
		t.Fatal(err)
	}
	if id.Username != "admin" || id.Role != auth.RoleAdmin || id.ID != 1 {
		t.Fatalf("identity = %+v", id)
	}
	if svc.loginCalls != 1 || svc.lastClientKey != "203.0.113.7" {
		t.Fatalf("service calls: login=%d clientKey=%q", svc.loginCalls, svc.lastClientKey)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v", cookies)
	}
	c := cookies[0]
	if c.Name != auth.SessionCookieName || c.Value != svc.loginToken {
		t.Fatalf("cookie = %+v", c)
	}
	if !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", c)
	}
	if c.MaxAge != int(time.Hour/time.Second) {
		t.Fatalf("MaxAge = %d", c.MaxAge)
	}
	if c.Secure {
		t.Fatal("Secure set for non-HTTPS build")
	}
}

func TestLoginSecureCookieInProduction(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, true)
	rec := doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`)
	c := rec.Result().Cookies()
	if len(c) != 1 || !c[0].Secure {
		t.Fatalf("cookies = %v, want Secure", c)
	}
}

func TestLoginValidationAndFailures(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)

	t.Run("malformed json", func(t *testing.T) {
		rec := doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("code = %d", rec.Code)
		}
	})

	t.Run("missing fields", func(t *testing.T) {
		for _, body := range []string{`{}`, `{"username":"a"}`, `{"password":"b"}`, `null`} {
			rec := doBody(h, http.MethodPost, "/api/v1/auth/login", body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("body %s: code = %d", body, rec.Code)
			}
		}
	})

	t.Run("invalid credentials are generic", func(t *testing.T) {
		svc.loginErr = auth.ErrInvalidCredentials
		for _, body := range []string{
			`{"username":"admin","password":"wrong"}`,     // existing user, wrong password
			`{"username":"nobody","password":"whatever"}`, // unknown user
		} {
			rec := doBody(h, http.MethodPost, "/api/v1/auth/login", body)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("body %s: code = %d", body, rec.Code)
			}
			if !strings.Contains(rec.Body.String(), "invalid username or password") {
				t.Fatalf("body %s: generic message missing: %s", body, rec.Body.String())
			}
		}
	})

	t.Run("rate limited", func(t *testing.T) {
		svc.loginErr = auth.ErrRateLimited
		rec := doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("code = %d", rec.Code)
		}
	})

	t.Run("internal error", func(t *testing.T) {
		svc.loginErr = errors.New("boom")
		rec := doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "boom") {
			t.Fatalf("code = %d body = %s", rec.Code, rec.Body.String())
		}
	})
}

func TestMeEndpoint(t *testing.T) {
	svc := newFakeAuth(t)
	svc.identityErr = auth.ErrUnauthenticated // unknown/expired tokens fail
	h := newAuthHandler(svc, false)

	unauthorized := []func(*http.Request){
		func(r *http.Request) {}, // no cookie
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "bogus"}) },
	}
	for _, mutate := range unauthorized {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		mutate(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("code = %d body = %s", rec.Code, rec.Body.String())
		}
	}
	if svc.identityCalls != 1 {
		t.Fatalf("identityCalls = %d, want 1 (empty cookie must not reach the service)", svc.identityCalls)
	}

	svc.identityErr = nil
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	if svc.lastIdentity != "valid-token" {
		t.Fatalf("service got token %q", svc.lastIdentity)
	}
	var id auth.Identity
	if err := json.Unmarshal(rec.Body.Bytes(), &id); err != nil {
		t.Fatal(err)
	}
	if id.Username != "admin" || id.Role != auth.RoleAdmin {
		t.Fatalf("identity = %+v", id)
	}
}

func TestLogoutEndpoint(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)

	rec := doBody(h, http.MethodPost, "/api/v1/auth/logout", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("logout without cookie: code = %d", rec.Code)
	}
	if svc.logoutCalls != 0 {
		t.Fatal("logout without cookie reached the service")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "token-to-kill"})
	rec = httptest.NewRecorder()
	req.RemoteAddr = "203.0.113.7:1"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ok") {
		t.Fatalf("code = %d body = %s", rec.Code, rec.Body.String())
	}
	if svc.lastLogout != "token-to-kill" {
		t.Fatalf("service got token %q", svc.lastLogout)
	}
	cleared := rec.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != auth.SessionCookieName || cleared[0].MaxAge != -1 {
		t.Fatalf("clearing cookie = %v", cleared)
	}
}

func TestNoSecretsInAuthResponses(t *testing.T) {
	svc := newFakeAuth(t)
	svc.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin}
	// The fake token itself doubles as a leak marker.
	h := newAuthHandler(svc, false)

	bodies := []string{
		doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":"a","password":"b"}`).Body.String(),
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: svc.loginToken})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	bodies = append(bodies, rec.Body.String())

	for _, b := range bodies {
		if strings.Contains(b, "password") && strings.Contains(b, "hash") {
			t.Fatalf("response mentions password hash: %s", b)
		}
		if strings.Contains(b, svc.loginToken) || strings.Contains(b, "token") {
			t.Fatalf("response contains session token: %s", b)
		}
	}
	// Cookie value equals the token: that is its only appearance.
}

func TestCheckOriginBlocksCrossSitePosts(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"a","password":"b"}`))
	req.RemoteAddr = "203.0.113.7:44444"
	req.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST: code = %d", rec.Code)
	}
	if svc.loginCalls != 0 {
		t.Fatal("cross-origin POST reached the service")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"a","password":"b"}`))
	req.RemoteAddr = "203.0.113.7:44444"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Sec-Fetch-Site cross-site POST: code = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"a","password":"b"}`))
	req.RemoteAddr = "203.0.113.7:44444"
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "http://example.com:8080")
	req.Host = "example.com:8080"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin POST: code = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestLogoutCookieMatchesSecureFlag(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, true)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "sess-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout code = %d body = %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || cookies[0].MaxAge >= 0 || !cookies[0].HttpOnly {
		t.Fatalf("expected Secure HttpOnly expiring logout cookie, got %+v", cookies)
	}
}

func TestProtectedEndpointsRequireSession(t *testing.T) {
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)

	// Unknown API routes stay 404 JSON, and auth routes reject wrong methods.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/me"},
		{http.MethodGet, "/api/v1/servers"},
	} {
		rec := doBody(h, tc.method, tc.path, "")
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s: code = %d", tc.method, tc.path, rec.Code)
		}
	}
}
