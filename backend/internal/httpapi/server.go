// Package httpapi is the HTTP transport layer. Handlers stay thin: they
// parse requests, call application services and format responses.
package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"suar/internal/authz"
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
	// OIDC, if non-nil, enables OIDC/SSO login and admin settings endpoints.
	OIDC OIDCService
	// TwoFactor, if non-nil, handles 2FA login and self-service enrollment;
	// defaults to type-asserting Auth when nil.
	TwoFactor TwoFactorService
	// SessionTTL is the lifetime of issued session cookies; it must match
	// the session expiry the auth service applies.
	SessionTTL time.Duration
	// CookieSecure sets the Secure flag on session cookies (true in
	// production HTTPS deployments, false for plain-HTTP development).
	CookieSecure bool
	// TrustedOrigin is the canonical externally reachable origin (scheme+host)
	// configured via SUAR_TRUSTED_ORIGIN (used for OIDC callback URLs and WS origin checks).
	TrustedOrigin string
	// TrustedProxies lists reverse proxy IP/CIDR prefixes permitted to supply
	// X-Forwarded-For / X-Forwarded-Proto. Empty ignores forwarded headers completely.
	TrustedProxies []netip.Prefix
	// WebDir, if non-empty, is served as the single-page frontend.
	WebDir string
	// Servers, if non-nil, enables the server inventory endpoints. Every
	// one of them sits behind requirePermission.
	Servers ServerService
	// Organization, if non-nil, enables group, tag and membership endpoints.
	Organization OrganizationService
	// Monitoring, if non-nil (and Auth is set), enables the on-demand
	// monitoring refresh endpoint.
	Monitoring MonitoringService
	// PollerStatus, if non-nil, supplies actual collector status and polling
	// cadence for GET /api/v1/radar/snapshot.
	PollerStatus func() RadarPollerStatus
	// Fleet, if non-nil (and Auth is set), enables the fleet, server
	// overview and monitoring read endpoints.
	Fleet FleetService
	// Terminal, if non-nil (and Servers is set), enables the interactive
	// terminal WebSocket endpoint with its own origin policy and
	// lifecycle.
	Terminal *TerminalDeps
	// Logs, if non-nil (and Servers and Auth are set), enables server log
	// target discovery, snapshot reads, and live WebSocket streaming.
	Logs *LogsDeps
	// Files, if non-nil (and Auth is set), enables SFTP file management.
	Files FilesService
	// Users, if non-nil (and Auth is set), enables administrative user
	// management and self-service password updates.
	Users UsersService
	// AuditQuery, if non-nil (and Auth is set), enables audit log queries.
	AuditQuery AuditQueryService
	// Alerts, if non-nil (and Auth is set), enables alerting endpoints.
	Alerts AlertsService
	// Maintenance, if non-nil (and Auth is set), enables scheduled maintenance
	// window endpoints and Fleet/Server Detail in_maintenance enrichment.
	Maintenance MaintenanceService
	// Forensics, if non-nil (and Auth is set), enables alert event forensics,
	// incident postmortem CRUD, and Markdown export endpoints.
	Forensics *ForensicsDeps
	// Watchlist, if non-nil (and Auth is set), enables service/container watchlist endpoints
	// and batch watchlistSummary enrichment on Fleet overview.
	Watchlist WatchlistService
	// Runtime, if non-nil (and Auth is set), enables runtime inspection and
	// service/container control endpoints.
	Runtime RuntimeService
	// Runbooks, if non-nil (and Auth is set), enables fleet runbook CRUD
	// and parameterized execution endpoints.
	Runbooks RunbooksService
	// SSHKeys, if non-nil (and Auth is set), enables central SSH key vault endpoints.
	SSHKeys SSHKeyService
	// Certificates, if non-nil (and Auth is set), enables SSL/TLS certificate monitoring endpoints.
	Certificates CertificatesService
	// Probes, if non-nil (and Auth is set), enables active endpoint & TLS probe endpoints.
	Probes *ProbesDeps
	// Storage, if non-nil (and Auth is set), enables storage health endpoints.
	Storage *StorageDeps
	// Network, if non-nil (and Auth is set), enables network exposure & firewall endpoints.
	Network *NetworkDeps
	// Security, if non-nil (and Auth is set), enables server security posture & waiver endpoints.
	Security *SecurityDeps
	// AuthWatch, if non-nil (and Auth is set), enables server auth & login anomaly watch endpoints.
	AuthWatch *AuthWatchDeps
	// Approvals, if non-nil (and Auth is set), enables JIT access, HITL approvals,
	// and WebSSH/SFTP/Runbooks/MCP guardrail enforcement.
	Approvals *ApprovalsDeps
	// ServerBulk, if non-nil (and Auth is set), enables atomic bulk server actions.
	ServerBulk *ServerBulkDeps
	// Triage, if non-nil (and Auth is set), enables diagnostics triage endpoints.
	Triage TriageService
	// ScopeChecker, if non-nil, enforces per-server access scope for restricted users.
	ScopeChecker ServerScopeChecker
	// MCP, if non-nil (and Auth is set), enables MCP status and token management endpoints.
	MCP MCPService
	// Backup enables Admin-only portable configuration backup & restore endpoints.
	// When nil, those endpoints return 503 Service Unavailable.
	Backup BackupService
	// BackupStepUp verifies the active admin's password (+ TOTP if enabled)
	// before backup export or restore executes. Nil fails closed with 503.
	BackupStepUp BackupStepUpVerifier
	// BackupNow overrides the clock used by the backup rate limiter (tests only).
	BackupNow func() time.Time
	// Notifications, if non-nil (and Auth is set), enables the Notification Center
	// REST and SSE endpoints.
	Notifications *NotificationsDeps
	// Updates, if non-nil (and Auth is set), enables offline release notes
	// and admin-only update checker endpoints.
	Updates *UpdatesDeps
}

// NewHandler builds the root HTTP handler.
func NewHandler(d Deps) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", handleHealth(d.Health))
	mux.HandleFunc("GET /api/v1/version", handleVersion)
	if d.Auth != nil {
		mux.HandleFunc("POST /api/v1/auth/login", handleLogin(d))
		mux.HandleFunc("POST /api/v1/auth/login/2fa", handleLoginTwoFactor(d))
		mux.HandleFunc("POST /api/v1/auth/logout", requireAuth(d.Auth, handleLogout(d)))
		mux.HandleFunc("GET /api/v1/auth/me", requireAuth(d.Auth, handleMe(d)))
		mux.HandleFunc("POST /api/v1/auth/session/keepalive", requireAuth(d.Auth, handleSessionKeepalive(d)))
		mux.HandleFunc("GET /api/v1/auth/sessions", requireAuth(d.Auth, handleListSessions(d)))
		mux.HandleFunc("DELETE /api/v1/auth/sessions", requireAuth(d.Auth, handleRevokeOtherSessions(d)))
		mux.HandleFunc("POST /api/v1/auth/sessions/revoke-others", requireAuth(d.Auth, handleRevokeOtherSessions(d)))
		mux.HandleFunc("DELETE /api/v1/auth/sessions/{id}", requireAuth(d.Auth, handleRevokeSession(d)))
		mux.HandleFunc("GET /api/v1/auth/2fa/status", requireAuth(d.Auth, handleTwoFactorStatus(d)))
		mux.HandleFunc("POST /api/v1/auth/2fa/setup", requireAuth(d.Auth, handleTwoFactorSetup(d)))
		mux.HandleFunc("POST /api/v1/auth/2fa/confirm", requireAuth(d.Auth, handleTwoFactorConfirm(d)))
		mux.HandleFunc("POST /api/v1/auth/2fa/disable", requireAuth(d.Auth, handleTwoFactorDisable(d)))
		mux.HandleFunc("POST /api/v1/auth/2fa/recovery-codes/regenerate", requireAuth(d.Auth, handleTwoFactorRegenerate(d)))
	}
	if d.OIDC != nil {
		registerOIDCRoutes(mux, d)
	}
	if d.Servers != nil && d.Auth != nil {
		registerServerRoutes(mux, d)
	}
	if d.Organization != nil && d.Auth != nil {
		registerOrganizationRoutes(mux, d)
	}
	if d.Monitoring != nil && d.Auth != nil {
		registerMonitoringRoutes(mux, d)
	}
	if d.Fleet != nil && d.Auth != nil {
		registerFleetRoutes(mux, d)
	}
	if d.Logs != nil && d.Servers != nil && d.Auth != nil {
		registerLogsRoutes(mux, d)
	}
	if d.Files != nil && d.Auth != nil {
		registerFilesRoutes(mux, d)
	}
	if d.Users != nil && d.Auth != nil {
		registerUserRoutes(mux, d)
	}
	if d.AuditQuery != nil && d.Auth != nil {
		registerAuditRoutes(mux, d)
	}
	if d.Alerts != nil && d.Auth != nil {
		registerAlertRoutes(mux, d)
	}
	if d.Maintenance != nil && d.Auth != nil {
		registerMaintenanceRoutes(mux, d)
	}
	if d.Forensics != nil && d.Auth != nil {
		registerForensicsRoutes(mux, d)
	}
	if d.Watchlist != nil && d.Auth != nil {
		registerWatchlistRoutes(mux, d)
	}
	if d.Runtime != nil && d.Auth != nil {
		registerRuntimeRoutes(mux, d)
	}
	if d.Runbooks != nil && d.Auth != nil {
		registerRunbookRoutes(mux, d)
	}
	if d.SSHKeys != nil && d.Auth != nil {
		registerSSHKeyRoutes(mux, d)
	}
	if d.Certificates != nil && d.Auth != nil {
		registerCertificateRoutes(mux, d)
	}
	if d.Probes != nil && d.Auth != nil {
		registerProbeRoutes(mux, d)
	}
	if d.Storage != nil && d.Auth != nil {
		registerStorageRoutes(mux, d)
	}
	if d.Network != nil && d.Auth != nil {
		registerNetworkRoutes(mux, d)
	}
	if d.Security != nil && d.Auth != nil {
		registerSecurityRoutes(mux, d)
	}
	if d.AuthWatch != nil && d.Auth != nil {
		registerAuthWatchRoutes(mux, d)
	}
	if d.Approvals != nil && d.Auth != nil {
		registerApprovalRoutes(mux, d)
	}
	if d.ServerBulk != nil && d.Auth != nil {
		registerServerBulkRoutes(mux, d)
	}
	if d.Triage != nil && d.Auth != nil {
		registerTriageRoutes(mux, d)
	}
	if d.MCP != nil {
		registerMCPEndpoint(mux, d)
		if d.Auth != nil {
			registerMCPTokenRoutes(mux, d)
		}
	}
	if d.Auth != nil {
		registerBackupRoutes(mux, d)
	}
	if d.Notifications != nil && d.Auth != nil {
		registerNotificationRoutes(mux, d)
	}
	if d.Updates != nil && d.Auth != nil {
		registerUpdatesRoutes(mux, d)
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
	h = gzipMiddleware(h)
	if d.Auth != nil {
		h = checkOrigin(h)
	}
	h = securityHeaders(d.TrustedProxies, h)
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

// registerServerRoutes wires the server inventory endpoints. The
// permission for every route is part of the API contract (docs/API.md):
//
//	GET    /servers            servers.read
//	POST   /servers            servers.create
//	GET    /servers/{id}       servers.read
//	PATCH  /servers/{id}       servers.update
//	DELETE /servers/{id}       servers.delete
//	POST   /servers/{id}/scan          servers.connect
//	POST   /servers/{id}/host-key      servers.update
//	DELETE /servers/{id}/host-key      servers.update
//	POST   /servers/{id}/test          servers.connect
//	GET    /servers/{id}/capabilities  servers.read
//	GET    /servers/{id}/terminal      servers.connect (WebSocket)
func registerServerRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/servers", requirePermission(authz.ServersRead, d.Auth, handleListServers(d)))
	mux.HandleFunc("POST /api/v1/servers", requirePermission(authz.ServersCreate, d.Auth, handleCreateServer(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}", requirePermission(authz.ServersRead, d.Auth, handleGetServer(d)))
	mux.HandleFunc("PATCH /api/v1/servers/{id}", requirePermission(authz.ServersUpdate, d.Auth, handleUpdateServer(d)))
	mux.HandleFunc("PATCH /api/v1/servers/{id}/visibility", requirePermission(authz.ServersUpdate, d.Auth, handleSetServerVisibility(d)))
	mux.HandleFunc("DELETE /api/v1/servers/{id}", requirePermission(authz.ServersDelete, d.Auth, handleDeleteServer(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/scan", requirePermission(authz.ServersConnect, d.Auth, handleScanHostKey(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/host-key", requirePermission(authz.ServersUpdate, d.Auth, handleTrustHostKey(d)))
	mux.HandleFunc("DELETE /api/v1/servers/{id}/host-key", requirePermission(authz.ServersUpdate, d.Auth, handleRevokeHostKey(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/test", requirePermission(authz.ServersConnect, d.Auth, handleTestServer(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/capabilities", requirePermission(authz.ServersRead, d.Auth, handleServerCapabilities(d)))
	if d.Terminal != nil {
		// The terminal applies its own gate order — authentication,
		// Origin policy, then RBAC — so it bypasses
		// requirePermission and composes the middleware by hand.
		mux.HandleFunc("GET /api/v1/servers/{id}/terminal",
			requireAuth(d.Auth, wsOriginGate(d.Terminal.originPolicy(), checkPermission(authz.ServersConnect, handleTerminal(d)))))
	}
}
