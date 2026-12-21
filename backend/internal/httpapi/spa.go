package httpapi

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

// newSPAHandler serves the built SvelteKit frontend from dir. Existing files
// are indexed once at startup into an allowlist map so request paths never
// reach the filesystem directly; any other path falls back to index.html so
// client-side routing works.
func newSPAHandler(dir string) http.Handler {
	fsys := os.DirFS(dir)
	validFiles := make(map[string]string)

	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "." {
			return nil
		}
		clean := strings.TrimPrefix(path.Clean("/"+p), "/")
		if fs.ValidPath(clean) {
			validFiles[clean] = clean
		}
		return nil
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := r.URL.Path
		if strings.ContainsRune(rawPath, '\\') || strings.Contains(rawPath, "..") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}

		requested := strings.TrimPrefix(path.Clean("/"+rawPath), "/")

		// Browsers request /favicon.ico implicitly; alias it to the SVG icon
		// instead of letting it fall through to index.html (text/html).
		if requested == "favicon.ico" {
			if _, ok := validFiles["favicon.ico"]; !ok {
				if _, svgOk := validFiles["favicon.svg"]; svgOk {
					requested = "favicon.svg"
				}
			}
		}

		if safePath, ok := validFiles[requested]; ok {
			if strings.HasPrefix(safePath, "_app/immutable/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			if strings.HasSuffix(safePath, ".svg") {
				w.Header().Set("Content-Type", "image/svg+xml")
			}
			http.ServeFileFS(w, r, fsys, safePath)
			return
		}

		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, fsys, "index.html")
	})
}
