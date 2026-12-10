package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"suar/internal/auth"
	"suar/internal/authz"
)

// AuthService is the application service consumed by the auth endpoints.
type AuthService interface {
	Login(ctx context.Context, clientKey, username, password string) (auth.Identity, string, error)
	Logout(ctx context.Context, token string) error
	Identity(ctx context.Context, token string) (auth.Identity, error)
}

// maxAuthBody bounds request bodies for the auth endpoints.
const maxAuthBody = 4 << 10

type identityKey struct{}

// IdentityFrom returns the authenticated identity attached by requireAuth.
// It returns ok=false for unauthenticated requests.
func IdentityFrom(ctx context.Context) (auth.Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(auth.Identity)
	return id, ok
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// requireAuth resolves the session cookie and attaches the identity to the
// request context, rejecting unauthenticated or expired sessions. It is the
// single gate for protected endpoints; handlers stay thin.
func requireAuth(svc AuthService, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(auth.SessionCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		id, err := svc.Identity(r.Context(), c.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	}
}

// checkOrigin blocks cross-site state-changing requests when the browser
// declares one. Combined with SameSite cookies and JSON-only bodies this is
// the CSRF defence for the API; see docs/SECURITY.md.
func checkOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		if origin != "" {
			u, err := url.Parse(origin)
			if err != nil || r.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				writeError(w, http.StatusForbidden, "forbidden", "cross-origin request rejected")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// handleLogin authenticates credentials and issues the session cookie.
func handleLogin(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
		dec := json.NewDecoder(r.Body)
		var req loginRequest
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		if req.Username == "" || req.Password == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
			return
		}

		user, token, err := d.Auth.Login(r.Context(), clientKey(r), req.Username, req.Password)
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts, try again later")
			return
		case errors.Is(err, auth.ErrInvalidCredentials):
			// Generic on purpose: no difference between an unknown username
			// and a wrong password.
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		setSessionCookie(w, d, token)
		writeJSON(w, http.StatusOK, user)
	}
}

// handleLogout invalidates the server-side session, kills and reaps
// every terminal session of the user, and clears the cookie. The
// success response is sent only after all sessions are closed and the
// audit bookkeeping is final (FINAL-4 §3).
func handleLogout(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(auth.SessionCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if err := d.Auth.Logout(r.Context(), c.Value); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		// The auth session is already invalidated, so no new terminal or
		// log stream session can be reserved while the existing ones
		// are reaped.
		if id, ok := IdentityFrom(r.Context()); ok {
			if d.Terminal != nil {
				d.Terminal.Registry.KillUser(id.ID)
			}
			if d.Logs != nil && d.Logs.Registry != nil {
				d.Logs.Registry.KillUser(id.ID)
			}
		}
		clearSessionCookie(w)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// checkPermission is the authorization half of requirePermission, applied
// once requireAuth has attached the identity. It reads the role exclusively
// from the authenticated identity; role or permission values supplied by the
// client (body, query, headers) are never consulted.
func checkPermission(perm authz.Permission, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			// Unreachable behind requireAuth; kept as a fail-closed guard.
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if !authz.HasPermission(id.Role, perm) {
			writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions")
			return
		}
		next(w, r)
	}
}

// requirePermission is the reusable gate for permission-controlled
// endpoints. Authentication stays in requireAuth (401); the permission
// decision (403) is separate and reads only the authenticated identity.
// No production endpoint carries a permission yet; the first Server
// Management routes will register with it.
func requirePermission(perm authz.Permission, svc AuthService, next http.HandlerFunc) http.HandlerFunc {
	return requireAuth(svc, checkPermission(perm, next))
}

// meResponse extends the identity with the effective permissions computed
// from the authenticated user's current role. The values are derived
// server-side on every request and cannot be influenced by the client.
type meResponse struct {
	auth.Identity
	Permissions []authz.Permission `json:"permissions"`
}

// handleMe returns the authenticated identity (never the password hash)
// plus its effective permissions.
func handleMe() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		writeJSON(w, http.StatusOK, meResponse{Identity: id, Permissions: authz.PermissionsForRole(id.Role)})
	}
}

func setSessionCookie(w http.ResponseWriter, d Deps, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(d.SessionTTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   d.CookieSecure,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
