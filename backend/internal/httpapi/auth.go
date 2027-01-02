package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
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

// SessionService is the optional application service consumed by idle-timeout
// enforcement and active session management endpoints.
type SessionService interface {
	AuthenticateSession(ctx context.Context, token string, touchActivity bool) (auth.Identity, auth.SessionInfo, error)
	KeepaliveSession(ctx context.Context, token string) (auth.SessionInfo, error)
	ListActiveSessions(ctx context.Context, userID int64, currentTokenHash string) ([]auth.SessionInfo, error)
	RevokeOwnSession(ctx context.Context, userID, sessionID int64, currentTokenHash string) (string, error)
	RevokeOtherSessions(ctx context.Context, userID int64, currentTokenHash string) (int64, error)
	IdleTimeout() time.Duration
}

// TwoFactorService is the optional application service consumed by the
// two-factor authentication login and self-service enrollment endpoints.
type TwoFactorService interface {
	LoginStep1(ctx context.Context, clientKey, username, password string) (auth.LoginResult, error)
	VerifyLoginTwoFactor(ctx context.Context, clientKey, challengeToken, code string) (auth.Identity, string, error)
	TwoFactorStatus(ctx context.Context, userID int64) (auth.TwoFactorStatus, error)
	SetupTwoFactor(ctx context.Context, userID int64, currentPassword string) (auth.TwoFactorSetup, error)
	ConfirmTwoFactor(ctx context.Context, userID int64, currentTokenHash, code string) (auth.TwoFactorConfirmResult, error)
	DisableTwoFactor(ctx context.Context, userID int64, currentPassword, code string) error
	RegenerateRecoveryCodes(ctx context.Context, userID int64, currentPassword, code string) ([]string, error)
}

// maxAuthBody bounds request bodies for the auth endpoints.
const maxAuthBody = 4 << 10

type identityKey struct{}
type sessionInfoKey struct{}

// IdentityFrom returns the authenticated identity attached by requireAuth.
// It returns ok=false for unauthenticated requests.
func IdentityFrom(ctx context.Context) (auth.Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(auth.Identity)
	return id, ok
}

// SessionInfoFrom returns the authenticated session metadata attached by
// requireAuth when the auth service implements SessionService.
func SessionInfoFrom(ctx context.Context) (auth.SessionInfo, bool) {
	info, ok := ctx.Value(sessionInfoKey{}).(auth.SessionInfo)
	return info, ok
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginSuccessResponse struct {
	auth.Identity
	MFARequired bool          `json:"mfaRequired"`
	User        auth.Identity `json:"user"`
}

type loginChallengeResponse struct {
	MFARequired    bool   `json:"mfaRequired"`
	ChallengeToken string `json:"challengeToken"`
	ExpiresAt      string `json:"expiresAt"`
}

type verifyTwoFactorLoginRequest struct {
	ChallengeToken string `json:"challengeToken"`
	Code           string `json:"code"`
}

type twoFactorStatusResponse struct {
	Enabled                bool    `json:"enabled"`
	EnrolledAt             *string `json:"enrolledAt"`
	RecoveryCodesRemaining int     `json:"recoveryCodesRemaining"`
}

type twoFactorSetupRequest struct {
	CurrentPassword string `json:"currentPassword"`
}

type twoFactorConfirmRequest struct {
	Code string `json:"code"`
}

type twoFactorConfirmResponse struct {
	Enabled       bool     `json:"enabled"`
	EnrolledAt    string   `json:"enrolledAt"`
	RecoveryCodes []string `json:"recoveryCodes"`
}

type twoFactorDisableRequest struct {
	CurrentPassword string `json:"currentPassword"`
	Code            string `json:"code"`
}

type twoFactorRegenerateRequest struct {
	CurrentPassword string `json:"currentPassword"`
	Code            string `json:"code"`
}

type twoFactorRecoveryCodesResponse struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

func twoFactorSvc(d Deps) TwoFactorService {
	if d.TwoFactor != nil {
		return d.TwoFactor
	}
	if svc, ok := d.Auth.(TwoFactorService); ok {
		return svc
	}
	return nil
}

func sessionSvc(d Deps) SessionService {
	if svc, ok := d.Auth.(SessionService); ok {
		return svc
	}
	return nil
}

// requireAuth resolves the session cookie and attaches the identity to the
// request context, rejecting unauthenticated or expired sessions. It is the
// single gate for protected endpoints; handlers stay thin.
//
// Requests carrying a suar_mcp_ token (in Authorization Bearer or cookie) are
// strictly rejected: MCP tokens are never valid for dashboard REST, WebSSH, or
// SFTP endpoints.
func requireAuth(svc AuthService, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hasMCPBearerToken(r) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "dashboard session required")
			return
		}
		c, err := r.Cookie(auth.SessionCookieName)
		if err != nil || c.Value == "" || strings.HasPrefix(c.Value, "suar_mcp_") {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		ctx := r.Context()
		var id auth.Identity
		if ss, ok := svc.(SessionService); ok {
			touchActivity := strings.TrimSpace(r.Header.Get("X-Suar-Background")) != "1"
			var info auth.SessionInfo
			id, info, err = ss.AuthenticateSession(ctx, c.Value, touchActivity)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			ctx = context.WithValue(ctx, sessionInfoKey{}, info)
		} else {
			id, err = svc.Identity(ctx, c.Value)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
		}
		ctx = context.WithValue(ctx, identityKey{}, id)
		ctx = auth.WithScopeFilter(ctx, id.ScopeFilter())
		next(w, r.WithContext(ctx))
	}
}

func hasMCPBearerToken(r *http.Request) bool {
	authzHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authzHeader) < len("Bearer ") {
		return false
	}
	if !strings.EqualFold(authzHeader[:len("Bearer ")], "Bearer ") {
		return false
	}
	token := strings.TrimSpace(authzHeader[len("Bearer "):])
	return strings.HasPrefix(token, "suar_mcp_")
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
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
			writeError(w, http.StatusForbidden, "forbidden", "cross-origin request rejected")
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

func clientKeyFor(d Deps, r *http.Request) string {
	return resolveClientIP(r, d.TrustedProxies)
}

func isTrustedProxyAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	if !addr.IsValid() || len(trusted) == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range trusted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isTrustedProxyRequest(r *http.Request, trusted []netip.Prefix) bool {
	if r == nil || len(trusted) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	remoteAddr, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		return false
	}
	return isTrustedProxyAddr(remoteAddr, trusted)
}

// resolveClientIP returns the real client IP for rate limiting and session/audit
// metadata. When trustedProxies is empty or the direct peer (RemoteAddr) is not
// within trustedProxies, X-Forwarded-For is completely ignored. When RemoteAddr
// is trusted, X-Forwarded-For is walked right-to-left and the first valid IP
// outside trustedProxies is returned; malformed or all-trusted headers fall back
// safely to the direct peer IP.
func resolveClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	remoteAddr, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		return host
	}
	remoteAddr = remoteAddr.Unmap()
	if !isTrustedProxyAddr(remoteAddr, trustedProxies) {
		return remoteAddr.String()
	}

	xffHeaders := r.Header.Values("X-Forwarded-For")
	if len(xffHeaders) == 0 {
		return remoteAddr.String()
	}
	var hops []string
	for _, hdr := range xffHeaders {
		for _, part := range strings.Split(hdr, ",") {
			s := strings.TrimSpace(part)
			if s != "" {
				hops = append(hops, s)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip, ipErr := netip.ParseAddr(hops[i])
		if ipErr != nil {
			// Stop walking on malformed hop so client-controlled data to the
			// left can never be trusted.
			return remoteAddr.String()
		}
		ip = ip.Unmap()
		if !isTrustedProxyAddr(ip, trustedProxies) {
			return ip.String()
		}
	}
	return remoteAddr.String()
}

// handleLogin authenticates credentials and issues either a session cookie or
// a step-2 two-factor challenge when 2FA is enabled.
func handleLogin(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
		dec := json.NewDecoder(r.Body)
		var req loginRequest
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		if req.Username == "" || req.Password == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
			return
		}

		ip := clientKeyFor(d, r)
		loginCtx := auth.WithSessionMeta(r.Context(), auth.SessionMeta{
			IPAddress: ip,
			UserAgent: r.UserAgent(),
		})
		if tf := twoFactorSvc(d); tf != nil {
			res, err := tf.LoginStep1(loginCtx, ip, req.Username, req.Password)
			switch {
			case errors.Is(err, auth.ErrRateLimited):
				writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts, try again later")
				return
			case errors.Is(err, auth.ErrLocalLoginDisabled):
				writeError(w, http.StatusForbidden, "local_login_disabled", "local password login is disabled; sign in with SSO")
				return
			case errors.Is(err, auth.ErrInvalidCredentials):
				writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
				return
			case err != nil:
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			if res.MFARequired {
				writeJSON(w, http.StatusOK, loginChallengeResponse{
					MFARequired:    true,
					ChallengeToken: res.ChallengeToken,
					ExpiresAt:      timeString(res.ExpiresAt),
				})
				return
			}
			id := normalizeIdentityForJSON(res.Identity)
			setSessionCookie(w, d, res.SessionToken)
			writeJSON(w, http.StatusOK, loginSuccessResponse{
				Identity:    id,
				MFARequired: false,
				User:        id,
			})
			return
		}

		user, token, err := d.Auth.Login(loginCtx, ip, req.Username, req.Password)
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts, try again later")
			return
		case errors.Is(err, auth.ErrLocalLoginDisabled):
			writeError(w, http.StatusForbidden, "local_login_disabled", "local password login is disabled; sign in with SSO")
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

		user = normalizeIdentityForJSON(user)
		setSessionCookie(w, d, token)
		writeJSON(w, http.StatusOK, loginSuccessResponse{
			Identity:    user,
			MFARequired: false,
			User:        user,
		})
	}
}

func writeTwoFactorError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, auth.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts, try again later")
	case errors.Is(err, auth.ErrChallengeExpired):
		writeError(w, http.StatusUnauthorized, "challenge_expired", "two-factor challenge expired or exhausted")
	case errors.Is(err, auth.ErrInvalidTwoFactorCode):
		writeError(w, http.StatusUnauthorized, "invalid_2fa_code", "invalid two-factor verification code")
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "current password is incorrect")
	case errors.Is(err, auth.ErrTwoFactorAlreadyEnabled):
		writeError(w, http.StatusConflict, "two_factor_already_enabled", "two-factor authentication is already enabled")
	case errors.Is(err, auth.ErrTwoFactorNotEnabled):
		writeError(w, http.StatusConflict, "two_factor_not_enabled", "two-factor authentication is not enabled")
	case errors.Is(err, auth.ErrTwoFactorSetupMissing):
		writeError(w, http.StatusConflict, "two_factor_setup_missing", "two-factor setup has not been started")
	case errors.Is(err, auth.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
	case errors.Is(err, auth.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, auth.ErrNoUser), errors.Is(err, auth.ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
	default:
		if log != nil {
			log.Error("two-factor auth error", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func handleLoginTwoFactor(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tf := twoFactorSvc(d)
		if tf == nil {
			writeError(w, http.StatusServiceUnavailable, "two_factor_unavailable", "two-factor authentication unavailable")
			return
		}
		var req verifyTwoFactorLoginRequest
		if !decodeBody(w, r, maxAuthBody, &req) {
			return
		}
		if strings.TrimSpace(req.ChallengeToken) == "" || strings.TrimSpace(req.Code) == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "challengeToken and code are required")
			return
		}

		ip := clientKeyFor(d, r)
		loginCtx := auth.WithSessionMeta(r.Context(), auth.SessionMeta{
			IPAddress: ip,
			UserAgent: r.UserAgent(),
		})
		user, token, err := tf.VerifyLoginTwoFactor(loginCtx, ip, req.ChallengeToken, req.Code)
		if writeTwoFactorError(w, d.Log, err) {
			return
		}
		user = normalizeIdentityForJSON(user)
		setSessionCookie(w, d, token)
		writeJSON(w, http.StatusOK, loginSuccessResponse{
			Identity:    user,
			MFARequired: false,
			User:        user,
		})
	}
}

func handleTwoFactorStatus(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tf := twoFactorSvc(d)
		if tf == nil {
			writeError(w, http.StatusServiceUnavailable, "two_factor_unavailable", "two-factor authentication unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		status, err := tf.TwoFactorStatus(r.Context(), id.ID)
		if writeTwoFactorError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, twoFactorStatusResponse{
			Enabled:                status.Enabled,
			EnrolledAt:             timeOrNilTime(status.EnrolledAt),
			RecoveryCodesRemaining: status.RecoveryCodesRemaining,
		})
	}
}

func handleTwoFactorSetup(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tf := twoFactorSvc(d)
		if tf == nil {
			writeError(w, http.StatusServiceUnavailable, "two_factor_unavailable", "two-factor authentication unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req twoFactorSetupRequest
		if !decodeBody(w, r, maxAuthBody, &req) {
			return
		}
		if req.CurrentPassword == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "currentPassword is required")
			return
		}
		setup, err := tf.SetupTwoFactor(r.Context(), id.ID, req.CurrentPassword)
		if writeTwoFactorError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, setup)
	}
}

func handleTwoFactorConfirm(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tf := twoFactorSvc(d)
		if tf == nil {
			writeError(w, http.StatusServiceUnavailable, "two_factor_unavailable", "two-factor authentication unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req twoFactorConfirmRequest
		if !decodeBody(w, r, maxAuthBody, &req) {
			return
		}
		if strings.TrimSpace(req.Code) == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "code is required")
			return
		}
		res, err := tf.ConfirmTwoFactor(r.Context(), id.ID, currentSessionTokenHash(r), req.Code)
		if writeTwoFactorError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, twoFactorConfirmResponse{
			Enabled:       res.Enabled,
			EnrolledAt:    timeString(res.EnrolledAt),
			RecoveryCodes: res.RecoveryCodes,
		})
	}
}

func handleTwoFactorDisable(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tf := twoFactorSvc(d)
		if tf == nil {
			writeError(w, http.StatusServiceUnavailable, "two_factor_unavailable", "two-factor authentication unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req twoFactorDisableRequest
		if !decodeBody(w, r, maxAuthBody, &req) {
			return
		}
		if req.CurrentPassword == "" || strings.TrimSpace(req.Code) == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "currentPassword and code are required")
			return
		}
		if err := tf.DisableTwoFactor(r.Context(), id.ID, req.CurrentPassword, req.Code); writeTwoFactorError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			OK      bool `json:"ok"`
			Enabled bool `json:"enabled"`
		}{OK: true, Enabled: false})
	}
}

func handleTwoFactorRegenerate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tf := twoFactorSvc(d)
		if tf == nil {
			writeError(w, http.StatusServiceUnavailable, "two_factor_unavailable", "two-factor authentication unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req twoFactorRegenerateRequest
		if !decodeBody(w, r, maxAuthBody, &req) {
			return
		}
		if req.CurrentPassword == "" || strings.TrimSpace(req.Code) == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "currentPassword and code are required")
			return
		}
		codes, err := tf.RegenerateRecoveryCodes(r.Context(), id.ID, req.CurrentPassword, req.Code)
		if writeTwoFactorError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, twoFactorRecoveryCodesResponse{RecoveryCodes: codes})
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
		// The auth session is already invalidated, so no new terminal, SSE, or
		// log stream session can be reserved while existing ones are reaped.
		logoutHash := auth.HashToken(c.Value)
		if d.Notifications != nil && d.Notifications.Hub != nil {
			d.Notifications.Hub.KillSession(logoutHash)
		}
		if id, ok := IdentityFrom(r.Context()); ok {
			if d.Terminal != nil && d.Terminal.Registry != nil {
				d.Terminal.Registry.KillUser(id.ID)
			}
			if d.Logs != nil && d.Logs.Registry != nil {
				d.Logs.Registry.KillUser(id.ID)
			}
			invalidateFilesUser(d.Files, id.ID)
		}
		clearSessionCookie(w, d)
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
	Permissions        []authz.Permission `json:"permissions"`
	SessionID          int64              `json:"session_id,omitempty"`
	SessionExpiresAt   string             `json:"session_expires_at,omitempty"`
	LastActivityAt     string             `json:"last_activity_at,omitempty"`
	IdleTimeoutSeconds *int64             `json:"idle_timeout_seconds,omitempty"`
}

func normalizeIdentityForJSON(id auth.Identity) auth.Identity {
	if id.AccessScope == "" {
		id.AccessScope = auth.AccessScopeAll
	}
	if id.AllowedGroups == nil {
		id.AllowedGroups = []auth.ScopeRef{}
	}
	if id.AllowedTags == nil {
		id.AllowedTags = []auth.ScopeRef{}
	}
	return id
}

// handleMe returns the authenticated identity (never the password hash)
// plus its effective permissions and current session metadata when available.
func handleMe(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		resp := meResponse{
			Identity:    normalizeIdentityForJSON(id),
			Permissions: authz.PermissionsForRole(id.Role),
		}
		if info, hasInfo := SessionInfoFrom(r.Context()); hasInfo {
			resp.SessionID = info.ID
			resp.SessionExpiresAt = timeString(info.ExpiresAt)
			resp.LastActivityAt = timeString(info.LastActivityAt)
			if ss := sessionSvc(d); ss != nil {
				secs := int64(ss.IdleTimeout() / time.Second)
				resp.IdleTimeoutSeconds = &secs
			}
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

type sessionKeepaliveResponse struct {
	SessionID          int64  `json:"session_id"`
	LastActivityAt     string `json:"last_activity_at"`
	SessionExpiresAt   string `json:"session_expires_at"`
	IdleTimeoutSeconds int64  `json:"idle_timeout_seconds"`
}

type activeSessionDTO struct {
	ID             int64  `json:"id"`
	IsCurrent      bool   `json:"is_current"`
	IPAddress      string `json:"ip_address"`
	UserAgent      string `json:"user_agent"`
	CreatedAt      string `json:"created_at"`
	LastActivityAt string `json:"last_activity_at"`
	ExpiresAt      string `json:"expires_at"`
}

type activeSessionsListResponse struct {
	Sessions           []activeSessionDTO `json:"sessions"`
	IdleTimeoutSeconds int64              `json:"idle_timeout_seconds"`
}

func handleSessionKeepalive(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := sessionSvc(d)
		if ss == nil {
			writeError(w, http.StatusServiceUnavailable, "session_management_unavailable", "session management unavailable")
			return
		}
		c, err := r.Cookie(auth.SessionCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		info, err := ss.KeepaliveSession(r.Context(), c.Value)
		if errors.Is(err, auth.ErrUnauthenticated) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if err != nil {
			if d.Log != nil {
				d.Log.Error("session keepalive failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, sessionKeepaliveResponse{
			SessionID:          info.ID,
			LastActivityAt:     timeString(info.LastActivityAt),
			SessionExpiresAt:   timeString(info.ExpiresAt),
			IdleTimeoutSeconds: int64(ss.IdleTimeout() / time.Second),
		})
	}
}

func handleListSessions(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := sessionSvc(d)
		if ss == nil {
			writeError(w, http.StatusServiceUnavailable, "session_management_unavailable", "session management unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		sessions, err := ss.ListActiveSessions(r.Context(), id.ID, currentSessionTokenHash(r))
		if err != nil {
			if d.Log != nil {
				d.Log.Error("list active sessions failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		out := make([]activeSessionDTO, 0, len(sessions))
		for _, s := range sessions {
			out = append(out, activeSessionDTO{
				ID:             s.ID,
				IsCurrent:      s.IsCurrent,
				IPAddress:      s.IPAddress,
				UserAgent:      s.UserAgent,
				CreatedAt:      timeString(s.CreatedAt),
				LastActivityAt: timeString(s.LastActivityAt),
				ExpiresAt:      timeString(s.ExpiresAt),
			})
		}
		writeJSON(w, http.StatusOK, activeSessionsListResponse{
			Sessions:           out,
			IdleTimeoutSeconds: int64(ss.IdleTimeout() / time.Second),
		})
	}
}

func handleRevokeSession(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := sessionSvc(d)
		if ss == nil {
			writeError(w, http.StatusServiceUnavailable, "session_management_unavailable", "session management unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		sessionID, ok := parseID(w, r)
		if !ok {
			return
		}
		currentHash := currentSessionTokenHash(r)
		revokedHash, err := ss.RevokeOwnSession(r.Context(), id.ID, sessionID, currentHash)
		switch {
		case errors.Is(err, auth.ErrNoSession):
			writeError(w, http.StatusNotFound, "not_found", "session not found")
			return
		case errors.Is(err, auth.ErrAuditUnavailable):
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		case err != nil:
			if d.Log != nil {
				d.Log.Error("revoke session failed", "session_id", sessionID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if d.Terminal != nil && d.Terminal.Registry != nil {
			d.Terminal.Registry.KillSession(id.ID, revokedHash)
		}
		if d.Notifications != nil && d.Notifications.Hub != nil {
			d.Notifications.Hub.KillSession(revokedHash)
		}
		invalidateFilesUser(d.Files, id.ID)
		if currentHash != "" && revokedHash == currentHash {
			if d.Logs != nil && d.Logs.Registry != nil {
				d.Logs.Registry.KillUser(id.ID)
			}
			clearSessionCookie(w, d)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                 true,
			"revoked_session_id": sessionID,
		})
	}
}

func handleRevokeOtherSessions(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := sessionSvc(d)
		if ss == nil {
			writeError(w, http.StatusServiceUnavailable, "session_management_unavailable", "session management unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		currentHash := currentSessionTokenHash(r)
		revokedCount, err := ss.RevokeOtherSessions(r.Context(), id.ID, currentHash)
		switch {
		case errors.Is(err, auth.ErrAuditUnavailable):
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		case errors.Is(err, auth.ErrUnauthenticated):
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		case err != nil:
			if d.Log != nil {
				d.Log.Error("revoke other sessions failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if d.Terminal != nil && d.Terminal.Registry != nil {
			d.Terminal.Registry.KillOtherSessions(id.ID, currentHash)
		}
		if d.Notifications != nil && d.Notifications.Hub != nil {
			d.Notifications.Hub.KillOtherSessions(id.ID, currentHash)
		}
		invalidateFilesUser(d.Files, id.ID)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"revoked_count": revokedCount,
		})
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

func clearSessionCookie(w http.ResponseWriter, d Deps) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   d.CookieSecure,
	})
}
