package httpapi

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

// newSPAHandler serves the built SvelteKit frontend from dir. Existing files
// are served directly; any other path falls back to index.html so client-side
// routing works.
func newSPAHandler(dir string) http.Handler {
	fsys := os.DirFS(dir)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := r.URL.Path
		name := strings.TrimPrefix(path.Clean("/"+rawPath), "/")
		if strings.ContainsRune(rawPath, '\\') || strings.Contains(rawPath, "..") || !fs.ValidPath(name) {
			name = ""
		}

		// Browsers request /favicon.ico implicitly; alias it to the SVG icon
		// instead of letting it fall through to index.html (text/html).
		if name == "favicon.ico" {
			if _, err := fs.Stat(fsys, name); err != nil {
				if _, svgErr := fs.Stat(fsys, "favicon.svg"); svgErr == nil {
					name = "favicon.svg"
				}
			}
		}

		if name != "" {
			if info, err := fs.Stat(fsys, name); err == nil && !info.IsDir() {
				if strings.HasPrefix(name, "_app/immutable/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				if strings.HasSuffix(name, ".svg") {
					w.Header().Set("Content-Type", "image/svg+xml")
				}
				http.ServeFileFS(w, r, fsys, name)
				return
			}
		}

		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, fsys, "index.html")
	})
}
