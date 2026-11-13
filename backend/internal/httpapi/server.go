// Package httpapi is the HTTP transport layer. Handlers stay thin: they
// parse requests, call application services and format responses.
package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"suar/internal/health"
	"suar/internal/version"
)

// HealthChecker is the application service consumed by the health endpoint.
type HealthChecker interface {
	Check(ctx context.Context) health.Report
}

// Deps are the collaborators required by the HTTP layer.
type Deps struct {
	Log    *slog.Logger
	Health HealthChecker
	// Auth, if non-nil, enables the authentication endpoints and middleware.
	Auth AuthService
	// SessionTTL is the lifetime of issued session cookies; it must match
	// the session expiry the auth service applies.
	SessionTTL time.Duration
	// CookieSecure sets the Secure flag on session cookies (true in
	// production HTTPS deployments, false for plain-HTTP development).
	CookieSecure bool
	// WebDir, if non-empty, is served as the single-page frontend.
	WebDir string
}

// NewHandler builds the root HTTP handler.
func NewHandler(d Deps) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", handleHealth(d.Health))
	mux.HandleFunc("GET /api/v1/version", handleVersion)
	if d.Auth != nil {
		mux.HandleFunc("POST /api/v1/auth/login", handleLogin(d))
		mux.HandleFunc("POST /api/v1/auth/logout", requireAuth(d.Auth, handleLogout(d.Auth)))
		mux.HandleFunc("GET /api/v1/auth/me", requireAuth(d.Auth, handleMe()))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	})

	if d.WebDir != "" {
		mux.Handle("/", newSPAHandler(d.WebDir))
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Suar API. Frontend not bundled in this build.", http.StatusNotFound)
		})
	}

	var h http.Handler = mux
	if d.Auth != nil {
		h = checkOrigin(h)
	}
	h = securityHeaders(h)
	h = logRequests(d.Log, h)
	h = recoverPanics(d.Log, h)
	return h
}

func handleHealth(svc HealthChecker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		report := svc.Check(r.Context())
		status := http.StatusOK
		if !report.Healthy() {
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, report)
	}
}

func handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, version.Get())
}
