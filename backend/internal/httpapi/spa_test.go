package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSPAHandlerAllowlistAndTraversal(t *testing.T) {
	dir := t.TempDir()
	indexHTML := "<!doctype html><html><body>SPA INDEX</body></html>"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(indexHTML), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('ok');"), 0o600); err != nil {
		t.Fatalf("write app.js: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "favicon.svg"), []byte("<svg></svg>"), 0o600); err != nil {
		t.Fatalf("write favicon.svg: %v", err)
	}
	immDir := filepath.Join(dir, "_app", "immutable")
	if err := os.MkdirAll(immDir, 0o700); err != nil {
		t.Fatalf("mkdir immutable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(immDir, "chunk.js"), []byte("export const x = 1;"), 0o600); err != nil {
		t.Fatalf("write chunk.js: %v", err)
	}

	handler := newSPAHandler(dir)

	cases := []struct {
		name            string
		target          string
		wantCode        int
		wantBody        string
		wantCacheHeader string
		wantContentType string
	}{
		{
			name:     "valid static file",
			target:   "/app.js",
			wantCode: http.StatusOK,
			wantBody: "console.log('ok');",
		},
		{
			name:            "immutable asset cache header",
			target:          "/_app/immutable/chunk.js",
			wantCode:        http.StatusOK,
			wantBody:        "export const x = 1;",
			wantCacheHeader: "public, max-age=31536000, immutable",
		},
		{
			name:            "favicon ico aliased to svg",
			target:          "/favicon.ico",
			wantCode:        http.StatusOK,
			wantBody:        "<svg></svg>",
			wantContentType: "image/svg+xml",
		},
		{
			name:            "root serves index html",
			target:          "/",
			wantCode:        http.StatusOK,
			wantBody:        "SPA INDEX",
			wantCacheHeader: "no-cache",
		},
		{
			name:            "spa fallback route",
			target:          "/fleet/123",
			wantCode:        http.StatusOK,
			wantBody:        "SPA INDEX",
			wantCacheHeader: "no-cache",
		},
		{
			name:     "traversal dotdot",
			target:   "/../etc/passwd",
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "encoded traversal",
			target:   "/%2e%2e/secret",
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "backslash traversal",
			target:   `/\..\secret`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			body := rec.Body.String()
			if tc.wantBody != "" && !strings.Contains(body, tc.wantBody) {
				t.Fatalf("body = %q, want substring %q", body, tc.wantBody)
			}
			if tc.wantCacheHeader != "" && rec.Header().Get("Cache-Control") != tc.wantCacheHeader {
				t.Fatalf("Cache-Control = %q, want %q", rec.Header().Get("Cache-Control"), tc.wantCacheHeader)
			}
			if tc.wantContentType != "" && !strings.Contains(rec.Header().Get("Content-Type"), tc.wantContentType) {
				t.Fatalf("Content-Type = %q, want substring %q", rec.Header().Get("Content-Type"), tc.wantContentType)
			}
			if strings.Contains(body, "root:") {
				t.Fatalf("unexpected secret leak in body: %q", body)
			}
		})
	}
}
