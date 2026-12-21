package httpapi

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGzipMiddlewareCompressesJSONAndBypassesBinaryAndWS(t *testing.T) {
	payload := strings.Repeat(`{"server":"app-01","status":"online"},`, 40)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/radar/snapshot":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(payload))
		case "/api/v1/servers/1/files/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("raw-binary"))
		case "/api/v1/servers/1/terminal":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ws-path"))
		}
	})

	h := gzipMiddleware(inner)

	// JSON response is compressed when Accept-Encoding: gzip is present.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/radar/snapshot", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gr.Close()
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	if string(decoded) != payload {
		t.Fatalf("decoded payload mismatch: len %d vs %d", len(decoded), len(payload))
	}

	// Binary download is bypassed.
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/files/download", nil)
	dlReq.Header.Set("Accept-Encoding", "gzip")
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("binary download must bypass gzip, got %q", dlRec.Header().Get("Content-Encoding"))
	}
	if dlRec.Body.String() != "raw-binary" {
		t.Fatalf("binary download body = %q", dlRec.Body.String())
	}

	// WebSocket upgrade is bypassed.
	wsReq := httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/terminal", nil)
	wsReq.Header.Set("Accept-Encoding", "gzip")
	wsReq.Header.Set("Upgrade", "websocket")
	wsRec := httptest.NewRecorder()
	h.ServeHTTP(wsRec, wsReq)
	if wsRec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("websocket upgrade must bypass gzip, got %q", wsRec.Header().Get("Content-Encoding"))
	}
}

func TestGzipMiddlewareWithSPAStaticJS(t *testing.T) {
	dir := t.TempDir()
	assetDir := filepath.Join(dir, "_app", "immutable")
	if err := os.MkdirAll(assetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	js := strings.Repeat("export const ok = true;\n", 80)
	if err := os.WriteFile(filepath.Join(assetDir, "app.js"), []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}

	h := gzipMiddleware(newSPAHandler(dir))
	req := httptest.NewRequest(http.MethodGet, "/_app/immutable/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("expected Vary: Accept-Encoding, got %q", rec.Header().Get("Vary"))
	}
	if rec.Header().Get("Content-Length") != "" {
		t.Fatalf("expected raw Content-Length to be deleted, got %q", rec.Header().Get("Content-Length"))
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable cache-control, got %q", rec.Header().Get("Cache-Control"))
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != js {
		t.Fatalf("decoded JS mismatch: len %d vs %d", len(decoded), len(js))
	}
}
