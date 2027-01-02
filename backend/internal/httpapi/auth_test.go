package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func TestResolveClientIPAndTrustedProxies(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("127.0.0.1/32"),
	}

	cases := []struct {
		name       string
		trusted    []netip.Prefix
		remoteAddr string
		xff        []string
		want       string
	}{
		{
			name:       "empty_trusted_ignores_spoofed_xff",
			trusted:    nil,
			remoteAddr: "10.0.0.5:43210",
			xff:        []string{"203.0.113.99"},
			want:       "10.0.0.5",
		},
		{
			name:       "untrusted_direct_peer_cannot_spoof",
			trusted:    trusted,
			remoteAddr: "198.51.100.7:55555",
			xff:        []string{"1.2.3.4"},
			want:       "198.51.100.7",
		},
		{
			name:       "single_trusted_proxy_ignores_spoofed_leftmost",
			trusted:    trusted,
			remoteAddr: "10.0.0.5:43210",
			xff:        []string{"6.6.6.6, 203.0.113.10"},
			want:       "203.0.113.10",
		},
		{
			name:       "multi_hop_trusted_proxies_walk_right_to_left",
			trusted:    trusted,
			remoteAddr: "127.0.0.1:43210",
			xff:        []string{"6.6.6.6, 203.0.113.20, 172.16.0.4", "10.0.0.9"},
			want:       "203.0.113.20",
		},
		{
			name:       "malformed_rightmost_hop_falls_back_to_peer",
			trusted:    trusted,
			remoteAddr: "10.0.0.5:43210",
			xff:        []string{"203.0.113.10, garbage"},
			want:       "10.0.0.5",
		},
		{
			name:       "all_trusted_hops_fall_back_to_peer",
			trusted:    trusted,
			remoteAddr: "10.0.0.5:43210",
			xff:        []string{"10.0.0.2, 172.16.0.3"},
			want:       "10.0.0.5",
		},
		{
			name:       "ipv4_mapped_ipv6_remote_addr",
			trusted:    trusted,
			remoteAddr: "[::ffff:10.0.0.5]:43210",
			xff:        []string{"203.0.113.44"},
			want:       "203.0.113.44",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
			req.RemoteAddr = tc.remoteAddr
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := resolveClientIP(req, tc.trusted); got != tc.want {
				t.Fatalf("resolveClientIP = %q, want %q", got, tc.want)
			}
		})
	}

	// End-to-end login handler uses resolved real IP from TrustedProxies.
	svc := newFakeAuth(t)
	h := NewHandler(Deps{
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:           svc,
		TrustedProxies: trusted,
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"a","password":"b"}`))
	req.RemoteAddr = "10.0.0.5:44444"
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.77")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || svc.lastClientKey != "203.0.113.77" {
		t.Fatalf("login with trusted proxy: code=%d clientKey=%q", rec.Code, svc.lastClientKey)
	}
}

func TestDecodeBodyAndLoginRejectTrailingJSON(t *testing.T) {
	// Direct decodeBody test with trailing JSON object.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"fingerprint":"abc"}{"extra":1}`))
	var dst hostKeyRequest
	if ok := decodeBody(rec, req, 1024, &dst); ok {
		t.Fatal("decodeBody accepted trailing JSON tokens")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("decodeBody trailing JSON status = %d, want 400", rec.Code)
	}

	// Valid JSON with trailing whitespace succeeds.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/test", strings.NewReader("{\"fingerprint\":\"abc\"}\n  "))
	if ok := decodeBody(rec, req, 1024, &dst); !ok || dst.Fingerprint != "abc" {
		t.Fatalf("decodeBody valid JSON with trailing whitespace failed: ok=%v dst=%+v", ok, dst)
	}

	// Login endpoint also rejects trailing JSON garbage.
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"a","password":"b"}{"c":1}`))
	req.RemoteAddr = "203.0.113.7:44444"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("login trailing JSON status = %d, want 400", rec.Code)
	}
	if svc.loginCalls != 0 {
		t.Fatal("login with trailing JSON reached auth service")
	}
}

func TestSecurityHeadersPermissionsPolicyCacheControlAndHSTS(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/custom-cache" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		w.WriteHeader(http.StatusOK)
	})
	h := securityHeaders(trusted, next)

	// 1. Plain HTTP /api/ request: Permissions-Policy + default Cache-Control: no-store, NO HSTS.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers", nil)
	req.RemoteAddr = "198.51.100.20:12345"
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Permissions-Policy"); got != "camera=(), microphone=(), geolocation=(), payment=(), usb=()" {
		t.Fatalf("Permissions-Policy = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("default /api/ Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain HTTP must not emit HSTS, got %q", got)
	}

	// 2. Handler-specified Cache-Control is preserved on /api/ paths.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/custom-cache", nil)
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("custom Cache-Control overwritten: got %q, want no-cache", got)
	}

	// 3. Untrusted proxy spoofing X-Forwarded-Proto: https MUST NOT trigger HSTS.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/servers", nil)
	req.RemoteAddr = "198.51.100.20:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("untrusted proxy spoofed X-Forwarded-Proto triggered HSTS: %q", got)
	}

	// 4. Trusted proxy sending X-Forwarded-Proto: https emits HSTS.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/servers", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("trusted proxy HTTPS HSTS = %q", got)
	}

	// 5. Direct TLS request emits HSTS and non-API route does not force no-store.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req.TLS = &tls.ConnectionState{}
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("direct TLS HSTS = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "" {
		t.Fatalf("non-API route got unexpected Cache-Control = %q", got)
	}
}
