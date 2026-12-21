package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSPAHandlerPathTraversal(t *testing.T) {
	dir := t.TempDir()
	indexHTML := "<!doctype html><html><body>SPA INDEX</body></html>"
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(indexHTML), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('ok');"), 0o600); err != nil {
		t.Fatalf("write app.js: %v", err)
	}

	handler := newSPAHandler(dir)

	cases := []struct {
		name     string
		target   string
		wantCode int
		wantBody string
	}{
		{name: "valid static file", target: "/app.js", wantCode: http.StatusOK, wantBody: "console.log('ok');"},
		{name: "traversal dotdot", target: "/../etc/passwd", wantCode: http.StatusBadRequest, wantBody: ""},
		{name: "encoded traversal", target: "/%2e%2e/secret", wantCode: http.StatusBadRequest, wantBody: ""},
		{name: "backslash traversal", target: `/\..\secret`, wantCode: http.StatusBadRequest, wantBody: ""},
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
			if strings.Contains(body, "root:") {
				t.Fatalf("unexpected secret leak in body: %q", body)
			}
		})
	}
}
