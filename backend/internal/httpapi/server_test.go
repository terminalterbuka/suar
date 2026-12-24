package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"suar/internal/health"
	"suar/internal/version"
)

type fakeHealth struct{ status string }

func (f fakeHealth) Check(context.Context) health.Report {
	return health.Report{Status: f.status, Checks: map[string]health.CheckResult{"database": {Status: f.status}}}
}

func newTestHandler(t *testing.T, h HealthChecker, webDir string) http.Handler {
	t.Helper()
	return NewHandler(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Health: h, WebDir: webDir})
}

func do(h http.Handler, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestHealthEndpoint(t *testing.T) {
	for _, tc := range []struct {
		status string
		code   int
	}{
		{health.StatusOK, http.StatusOK},
		{health.StatusUnavailable, http.StatusServiceUnavailable},
	} {
		rec := do(newTestHandler(t, fakeHealth{tc.status}, ""), http.MethodGet, "/api/v1/health")
		if rec.Code != tc.code {
			t.Fatalf("status %q: code = %d, want %d", tc.status, rec.Code, tc.code)
		}
		var body health.Report
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Status != tc.status {
			t.Fatalf("body status = %q", body.Status)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("content-type = %q", ct)
		}
	}
}

func TestVersionEndpoint(t *testing.T) {
	old := version.Version
	version.Version = "9.9.9-test"
	t.Cleanup(func() { version.Version = old })

	rec := do(newTestHandler(t, fakeHealth{health.StatusOK}, ""), http.MethodGet, "/api/v1/version")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var info version.Info
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.Name != "Suar" || info.Version != "9.9.9-test" {
		t.Fatalf("info = %+v", info)
	}
}

func TestUnknownAPIRouteReturnsJSONError(t *testing.T) {
	rec := do(newTestHandler(t, fakeHealth{health.StatusOK}, ""), http.MethodGet, "/api/v1/nope")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("code = %d", rec.Code)
	}
	var body ErrorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Code != "not_found" {
		t.Fatalf("body = %s, err = %v", rec.Body.String(), err)
	}
}

func TestWrongMethodIsRejected(t *testing.T) {
	rec := do(newTestHandler(t, fakeHealth{health.StatusOK}, ""), http.MethodPost, "/api/v1/health")
	if rec.Code == http.StatusOK {
		t.Fatalf("POST /api/v1/health should not succeed")
	}
}

func TestSecurityHeaders(t *testing.T) {
	apiRec := do(newTestHandler(t, fakeHealth{health.StatusOK}, ""), http.MethodGet, "/api/v1/version")
	if apiRec.Header().Get("X-Content-Type-Options") != "nosniff" || apiRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %v", apiRec.Header())
	}
	if got := apiRec.Header().Get("Content-Security-Policy"); got != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("api CSP = %q", got)
	}
	if got := apiRec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("unexpected default HSTS header: %q", got)
	}

	htmlRec := do(newTestHandler(t, fakeHealth{health.StatusOK}, ""), http.MethodGet, "/")
	if got := htmlRec.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'none'; object-src 'none'; base-uri 'self'" {
		t.Fatalf("html CSP = %q", got)
	}
	if got := htmlRec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("unexpected default HSTS header on HTML: %q", got)
	}
}

type panicHealth struct{}

func (panicHealth) Check(context.Context) health.Report { panic("boom") }

func TestPanicIsRecoveredWithoutLeakingDetails(t *testing.T) {
	rec := do(newTestHandler(t, panicHealth{}, ""), http.MethodGet, "/api/v1/health")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("code = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Fatal("panic value leaked to client")
	}
}

func TestSPAServing(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>shell</html>"), 0o644))
	must(os.MkdirAll(filepath.Join(dir, "_app", "immutable"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "_app", "immutable", "app.js"), []byte("js"), 0o644))

	h := newTestHandler(t, fakeHealth{health.StatusOK}, dir)

	rec := do(h, http.MethodGet, "/_app/immutable/app.js")
	if rec.Code != http.StatusOK || rec.Body.String() != "js" {
		t.Fatalf("asset: %d %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset cache-control = %q", rec.Header().Get("Cache-Control"))
	}

	for _, p := range []string{"/", "/servers/123"} {
		rec = do(h, http.MethodGet, p)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "shell") {
			t.Fatalf("%s: %d %q", p, rec.Code, rec.Body.String())
		}
	}

	// Traversal attempts never reach files outside the web directory.
	rec = do(h, http.MethodGet, "/../../etc/passwd")
	if strings.Contains(rec.Body.String(), "root:") {
		t.Fatal("path traversal escaped web dir")
	}

	// API routes must not fall through to the SPA.
	if rec = do(h, http.MethodGet, "/api/v1/missing"); rec.Code != http.StatusNotFound {
		t.Fatalf("api fallthrough: %d", rec.Code)
	}
}

func TestSPAFaviconServedWithoutAuth(t *testing.T) {
	dir := t.TempDir()
	svg := `<svg xmlns="http://www.w3.org/2000/svg"></svg>`
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>shell</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "favicon.svg"), []byte(svg), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, fakeHealth{health.StatusOK}, dir)

	for _, p := range []string{"/favicon.svg", "/favicon.ico"} {
		rec := do(h, http.MethodGet, p)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", p, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "image/svg+xml" {
			t.Fatalf("%s: content-type %q, want image/svg+xml", p, ct)
		}
		if strings.Contains(rec.Body.String(), "shell") || rec.Body.String() != svg {
			t.Fatalf("%s: unexpected body %q", p, rec.Body.String())
		}
	}
}
