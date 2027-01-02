package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"suar/internal/auth"
	"suar/internal/oidc"
)

const (
	oidcStateCookieName = "suar_oidc_state"
	oidcCallbackPath    = "/api/v1/auth/oidc/callback"
	maxOIDCConfigBody   = 64 << 10
	maxOIDCTestBody     = 4 << 10
)

// OIDCService is the application service consumed by OIDC auth and settings endpoints.
type OIDCService interface {
	PublicStatus(ctx context.Context) (oidc.PublicStatus, error)
	GetSettings(ctx context.Context) (oidc.SettingsResponse, error)
	UpdateSettings(ctx context.Context, actorID int64, in oidc.UpdateConfigInput) (oidc.SettingsResponse, error)
	TestDiscovery(ctx context.Context, actorID int64, issuerOverride string) (oidc.DiscoveryTestResult, error)
	BeginAuth(ctx context.Context, callbackURL, returnTo string) (oidc.AuthStartResult, error)
	HandleCallback(ctx context.Context, state, code, callbackURL string) (oidc.CallbackResult, error)
}

type oidcSessionIssuer interface {
	IssueSessionForUser(ctx context.Context, userID int64) (auth.Identity, string, error)
}

type oidcSettingsGetResponse struct {
	Config      oidc.Config         `json:"config"`
	Mappings    []oidc.GroupMapping `json:"mappings"`
	CallbackURL string              `json:"callback_url"`
}

type oidcTestRequest struct {
	IssuerURL string `json:"issuer_url"`
}

func registerOIDCRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/auth/oidc/status", handleOIDCStatus(d))
	mux.HandleFunc("GET /api/v1/auth/oidc/login", handleOIDCLogin(d))
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", handleOIDCCallback(d))

	if d.Auth != nil {
		mux.HandleFunc("GET /api/v1/settings/oidc", requireAuth(d.Auth, requireUnrestrictedAdmin(handleOIDCSettingsGet(d))))
		mux.HandleFunc("PUT /api/v1/settings/oidc", requireAuth(d.Auth, requireUnrestrictedAdmin(handleOIDCSettingsPut(d))))
		mux.HandleFunc("POST /api/v1/settings/oidc/test", requireAuth(d.Auth, requireUnrestrictedAdmin(handleOIDCSettingsTest(d))))
	}
}

func requireUnrestrictedAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if id.Role != auth.RoleAdmin || !id.ScopeFilter().Unrestricted {
			writeError(w, http.StatusForbidden, "forbidden", "unrestricted administrator access required")
			return
		}
		next(w, r)
	}
}

func deriveOIDCCallbackURL(d Deps, r *http.Request, configuredRedirectURI string) string {
	if uri := strings.TrimSpace(configuredRedirectURI); uri != "" {
		return uri
	}
	trustedOrigin := strings.TrimSpace(d.TrustedOrigin)
	if trustedOrigin == "" && d.Terminal != nil {
		trustedOrigin = strings.TrimSpace(d.Terminal.TrustedOrigin)
	}
	if trustedOrigin != "" {
		return strings.TrimRight(trustedOrigin, "/") + oidcCallbackPath
	}
	scheme := "http"
	if r.TLS != nil || (isTrustedProxyRequest(r, d.TrustedProxies) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")) {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host + oidcCallbackPath
}

func redirectOIDCError(w http.ResponseWriter, r *http.Request, code string) {
	q := url.Values{}
	q.Set("oidc_error", code)
	http.Redirect(w, r, "/login?"+q.Encode(), http.StatusFound)
}

func handleOIDCStatus(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status, err := d.OIDC.PublicStatus(r.Context())
		if err != nil {
			if d.Log != nil {
				d.Log.ErrorContext(r.Context(), "oidc status error", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, status)
	}
}

func handleOIDCLogin(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		returnTo := r.URL.Query().Get("return_to")
		res, err := d.OIDC.BeginAuth(r.Context(), deriveOIDCCallbackURL(d, r, ""), returnTo)
		if err != nil {
			if d.Log != nil && !errors.Is(err, oidc.ErrDisabled) {
				d.Log.WarnContext(r.Context(), "oidc login start failed", "error", err)
			}
			redirectOIDCError(w, r, "unavailable")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    res.StateHash,
			Path:     oidcCallbackPath,
			HttpOnly: true,
			Secure:   d.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   600,
		})
		http.Redirect(w, r, res.AuthURL, http.StatusFound)
	}
}

func clearOIDCStateCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     oidcCallbackPath,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func handleOIDCCallback(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Always clear the single-use OIDC state cookie BEFORE writing headers/redirect.
		clearOIDCStateCookie(w, d.CookieSecure)

		if strings.TrimSpace(r.URL.Query().Get("error")) != "" {
			redirectOIDCError(w, r, "provider_error")
			return
		}

		state := strings.TrimSpace(r.URL.Query().Get("state"))
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if state == "" || code == "" {
			redirectOIDCError(w, r, "invalid_state")
			return
		}

		cookie, err := r.Cookie(oidcStateCookieName)
		if err != nil || cookie.Value == "" {
			redirectOIDCError(w, r, "invalid_state")
			return
		}
		expectedHash := oidc.HashState(state)
		if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(expectedHash)) != 1 {
			redirectOIDCError(w, r, "invalid_state")
			return
		}

		issuer, ok := d.Auth.(oidcSessionIssuer)
		if !ok || issuer == nil {
			redirectOIDCError(w, r, "unavailable")
			return
		}

		res, err := d.OIDC.HandleCallback(r.Context(), state, code, deriveOIDCCallbackURL(d, r, ""))
		if err != nil {
			if d.Log != nil {
				d.Log.WarnContext(r.Context(), "oidc callback failed", "error", err)
			}
			switch {
			case errors.Is(err, oidc.ErrAccessDenied):
				redirectOIDCError(w, r, "access_denied")
			case errors.Is(err, oidc.ErrUserDisabled):
				redirectOIDCError(w, r, "user_disabled")
			case errors.Is(err, oidc.ErrInvalidState):
				redirectOIDCError(w, r, "invalid_state")
			case errors.Is(err, oidc.ErrInvalidNonce):
				redirectOIDCError(w, r, "invalid_nonce")
			case errors.Is(err, oidc.ErrTokenVerify):
				redirectOIDCError(w, r, "token_error")
			default:
				redirectOIDCError(w, r, "unavailable")
			}
			return
		}

		loginCtx := auth.WithSessionMeta(r.Context(), auth.SessionMeta{
			IPAddress: clientKeyFor(d, r),
			UserAgent: r.UserAgent(),
		})
		_, token, err := issuer.IssueSessionForUser(loginCtx, res.UserID)
		if err != nil {
			if d.Log != nil {
				d.Log.ErrorContext(r.Context(), "oidc session issue failed", "error", err)
			}
			redirectOIDCError(w, r, "unavailable")
			return
		}

		setSessionCookie(w, d, token)
		http.Redirect(w, r, oidc.SanitizeReturnTo(res.RedirectAfter), http.StatusFound)
	}
}

func handleOIDCSettingsGet(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, err := d.OIDC.GetSettings(r.Context())
		if err != nil {
			if d.Log != nil {
				d.Log.ErrorContext(r.Context(), "oidc settings get error", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, oidcSettingsGetResponse{
			Config:      settings.Config,
			Mappings:    settings.Mappings,
			CallbackURL: deriveOIDCCallbackURL(d, r, settings.Config.RedirectURI),
		})
	}
}

func handleOIDCSettingsPut(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFrom(r.Context())
		var req oidc.UpdateConfigInput
		if !decodeBody(w, r, maxOIDCConfigBody, &req) {
			return
		}

		updated, err := d.OIDC.UpdateSettings(r.Context(), id.ID, req)
		if err != nil {
			switch {
			case errors.Is(err, oidc.ErrInvalidConfig):
				writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			case errors.Is(err, oidc.ErrVaultUnavailable):
				writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
			case errors.Is(err, oidc.ErrAuditUnavailable):
				writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			default:
				if d.Log != nil {
					d.Log.ErrorContext(r.Context(), "oidc settings update error", "error", err)
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			}
			return
		}
		writeJSON(w, http.StatusOK, updated)
	}
}

func handleOIDCSettingsTest(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFrom(r.Context())
		var req oidcTestRequest
		r.Body = http.MaxBytesReader(w, r.Body, maxOIDCTestBody)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds size limit")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}

		res, err := d.OIDC.TestDiscovery(r.Context(), id.ID, req.IssuerURL)
		if err != nil {
			switch {
			case errors.Is(err, oidc.ErrInvalidConfig):
				writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			case errors.Is(err, oidc.ErrAuditUnavailable):
				writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			default:
				if d.Log != nil {
					d.Log.ErrorContext(r.Context(), "oidc discovery test error", "error", err)
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			}
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}
