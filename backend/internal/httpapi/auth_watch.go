package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authwatch"
	"suar/internal/authz"
)

const maxAuthWatchBody = 8 * 1024

// AuthWatchRunner is the narrow interface the HTTP layer uses to trigger
// manual auth watch scans and prune cooldown state on server deletion.
type AuthWatchRunner interface {
	ScanServerManual(ctx context.Context, serverID int64) (authwatch.ServerAuthSnapshot, error)
	PruneServerState(serverID int64)
}

// AuthWatchDeps configures the Auth & Login Anomaly Watch HTTP endpoints.
type AuthWatchDeps struct {
	DB                *sql.DB
	Store             *authwatch.Store
	Runner            AuthWatchRunner
	Audit             *audit.Store
	OnAuthWatchResult func(ctx context.Context, snap authwatch.ServerAuthSnapshot)
	Now               func() time.Time
}

func (a *AuthWatchDeps) clock() time.Time {
	if a != nil && a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *AuthWatchDeps) store() *authwatch.Store {
	if a == nil {
		return nil
	}
	if a.Store != nil {
		return a.Store
	}
	if a.DB != nil {
		return authwatch.NewStore(a.DB)
	}
	return nil
}

// ServerAuthWatchResponse is the JSON payload for GET/POST /api/v1/servers/{id}/security/auth-watch*.
type ServerAuthWatchResponse struct {
	ServerID      int64                         `json:"server_id"`
	Audited       bool                          `json:"audited"`
	Snapshot      *authwatch.ServerAuthSnapshot `json:"snapshot"`
	KnownLoginIPs []authwatch.KnownLoginIP      `json:"known_login_ips"`
}

type trustedCIDRsListResponse struct {
	CIDRs []authwatch.TrustedCIDR `json:"cidrs"`
}

type createTrustedCIDRRequest struct {
	CIDR  string `json:"cidr"`
	Label string `json:"label"`
}

type createTrustedCIDRResponse struct {
	CIDR              authwatch.TrustedCIDR `json:"cidr"`
	AffectedServerIDs []int64               `json:"affected_server_ids"`
}

type deleteTrustedCIDRResponse struct {
	ID      int64 `json:"id"`
	Deleted bool  `json:"deleted"`
}

func registerAuthWatchRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/security/auth-watch",
		requirePermission(authz.ServersRead, d.Auth, handleGetFleetAuthWatch(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/security/auth-watch",
		requirePermission(authz.ServersRead, d.Auth, handleGetServerAuthWatch(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/security/auth-watch/scan",
		requirePermission(authz.ServersConnect, d.Auth, handleScanServerAuthWatch(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/security/auth-watch/ack",
		requirePermission(authz.ServersUpdate, d.Auth, handleAckServerAuthWatch(d)))
	mux.HandleFunc("GET /api/v1/security/trusted-cidrs",
		requirePermission(authz.ServersRead, d.Auth, handleListTrustedCIDRs(d)))
	mux.HandleFunc("POST /api/v1/security/trusted-cidrs",
		requirePermission(authz.ServersUpdate, d.Auth, handleCreateTrustedCIDR(d)))
	mux.HandleFunc("DELETE /api/v1/security/trusted-cidrs/{id}",
		requirePermission(authz.ServersUpdate, d.Auth, handleDeleteTrustedCIDR(d)))
}

func handleGetFleetAuthWatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		awStore := d.AuthWatch.store()
		if awStore == nil || d.AuthWatch.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch store unavailable")
			return
		}

		filter := auth.ScopeFilterFrom(r.Context())
		var allowedIDs []int64
		if !filter.Unrestricted {
			if filter.IsEmpty() {
				allowedIDs = []int64{}
			} else {
				ids, err := listScopedServerIDs(r.Context(), d.AuthWatch.DB, filter)
				if err != nil {
					writeAuthWatchInternalError(w, d, "list scoped servers for auth watch failed", err)
					return
				}
				allowedIDs = ids
			}
		}

		res, err := awStore.ListFleetAuthWatch(r.Context(), allowedIDs)
		if err != nil {
			writeAuthWatchInternalError(w, d, "list fleet auth watch failed", err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleGetServerAuthWatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.AuthWatch.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch store unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.AuthWatch.DB, serverID) {
			return
		}

		awStore := d.AuthWatch.store()
		snap, err := awStore.GetServerAuthSnapshot(r.Context(), serverID)
		if errors.Is(err, authwatch.ErrNotFound) {
			writeJSON(w, http.StatusOK, ServerAuthWatchResponse{
				ServerID:      serverID,
				Audited:       false,
				Snapshot:      nil,
				KnownLoginIPs: []authwatch.KnownLoginIP{},
			})
			return
		}
		if err != nil {
			writeAuthWatchInternalError(w, d, "get server auth snapshot failed", err)
			return
		}
		writeJSON(w, http.StatusOK, makeServerAuthWatchResponse(serverID, &snap))
	}
}

func handleScanServerAuthWatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.AuthWatch.DB == nil || d.AuthWatch.Runner == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch runner unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.AuthWatch.DB, serverID) {
			return
		}
		if !decodeOptionalEmptyObject(w, r, maxAuthWatchBody) {
			return
		}
		if d.AuthWatch.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		snap, err := d.AuthWatch.Runner.ScanServerManual(r.Context(), serverID)
		if err != nil {
			var cooldownErr *authwatch.ScanCooldownError
			if errors.As(err, &cooldownErr) {
				secs := int(math.Ceil(cooldownErr.RetryAfter.Seconds()))
				if secs < 1 {
					secs = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "server auth watch scan cooldown active", secs)
				return
			}
			if errors.Is(err, authwatch.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "server not found")
				return
			}
			if errors.Is(err, authwatch.ErrSSHExecution) || errors.Is(err, authwatch.ErrInvalidOutput) {
				if d.Log != nil {
					d.Log.WarnContext(r.Context(), "manual server auth watch ssh failed", "server_id", serverID, "error", err)
				}
				writeError(w, http.StatusBadGateway, "ssh_audit_failed", "unable to collect auth watch telemetry from target server")
				return
			}
			writeAuthWatchInternalError(w, d, "manual server auth watch scan failed", err)
			return
		}

		tx, err := d.AuthWatch.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeAuthWatchInternalError(w, d, "begin auth watch scan audit tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		srvID := serverID
		if err := d.AuthWatch.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionServerAuthWatchScanned,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &srvID,
			Outcome:      audit.OutcomeSuccess,
			Metadata: map[string]any{
				"log_source":       snap.LogSource,
				"failed_logins_1h": snap.FailedLogins1h,
				"anomaly_detected": snap.AnomalyDetected,
				"anomalies_count":  len(snap.Anomalies),
			},
			CreatedAt: d.AuthWatch.clock(),
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("audit insert failed for auth watch scan", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeAuthWatchInternalError(w, d, "commit auth watch scan audit tx failed", err)
			return
		}

		writeJSON(w, http.StatusOK, makeServerAuthWatchResponse(serverID, &snap))
	}
}

func handleAckServerAuthWatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.AuthWatch.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch store unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.AuthWatch.DB, serverID) {
			return
		}
		if !decodeOptionalEmptyObject(w, r, maxAuthWatchBody) {
			return
		}
		if d.AuthWatch.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.AuthWatch.clock()
		tx, err := d.AuthWatch.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeAuthWatchInternalError(w, d, "begin auth watch ack tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		acked, err := authwatch.AcknowledgeServerAuthWatchTx(r.Context(), tx, serverID, now)
		if errors.Is(err, authwatch.ErrNotFound) {
			writeError(w, http.StatusConflict, "not_audited", "server has not been scanned for auth watch yet")
			return
		}
		if err != nil {
			writeAuthWatchInternalError(w, d, "acknowledge server auth watch failed", err)
			return
		}

		srvID := serverID
		if err := d.AuthWatch.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionServerAuthWatchAcknowledged,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &srvID,
			Outcome:      audit.OutcomeSuccess,
			Metadata: map[string]any{
				"known_login_ips_count": len(acked.KnownLoginIPs),
				"known_users_count":     len(acked.KnownPasswdUsers),
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("audit insert failed for auth watch ack", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeAuthWatchInternalError(w, d, "commit auth watch ack tx failed", err)
			return
		}

		if d.AuthWatch.OnAuthWatchResult != nil {
			d.AuthWatch.OnAuthWatchResult(r.Context(), acked)
		}

		writeJSON(w, http.StatusOK, makeServerAuthWatchResponse(serverID, &acked))
	}
}

func handleListTrustedCIDRs(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		awStore := d.AuthWatch.store()
		if awStore == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch store unavailable")
			return
		}
		cidrs, err := awStore.ListTrustedCIDRs(r.Context())
		if err != nil {
			writeAuthWatchInternalError(w, d, "list trusted CIDRs failed", err)
			return
		}
		if cidrs == nil {
			cidrs = []authwatch.TrustedCIDR{}
		}
		writeJSON(w, http.StatusOK, trustedCIDRsListResponse{CIDRs: cidrs})
	}
}

func handleCreateTrustedCIDR(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		if !auth.ScopeFilterFrom(r.Context()).Unrestricted {
			writeError(w, http.StatusForbidden, "forbidden", "unrestricted server scope is required to manage global trusted CIDRs")
			return
		}
		if d.AuthWatch.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch store unavailable")
			return
		}

		var req createTrustedCIDRRequest
		if !decodeBody(w, r, maxAuthWatchBody, &req) {
			return
		}
		if _, _, err := authwatch.ValidateTrustedCIDRInput(req.CIDR, req.Label); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if d.AuthWatch.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.AuthWatch.clock()
		tx, err := d.AuthWatch.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeAuthWatchInternalError(w, d, "begin create trusted CIDR tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		created, affectedIDs, err := authwatch.CreateTrustedCIDRTx(r.Context(), tx, req.CIDR, req.Label, &actorID)
		if errors.Is(err, authwatch.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if errors.Is(err, authwatch.ErrDuplicateCIDR) {
			writeError(w, http.StatusConflict, "duplicate_cidr", "trusted CIDR already exists")
			return
		}
		if err != nil {
			writeAuthWatchInternalError(w, d, "create trusted CIDR failed", err)
			return
		}
		if affectedIDs == nil {
			affectedIDs = []int64{}
		}

		cidrID := created.ID
		if err := d.AuthWatch.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionSecurityTrustedCIDRCreated,
			ResourceType: audit.ResourceTypeTrustedCIDR,
			ResourceID:   &cidrID,
			Outcome:      audit.OutcomeSuccess,
			Metadata: map[string]any{
				"cidr":             created.CIDR,
				"label":            created.Label,
				"affected_servers": len(affectedIDs),
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("audit insert failed for create trusted CIDR", "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeAuthWatchInternalError(w, d, "commit create trusted CIDR tx failed", err)
			return
		}

		if d.AuthWatch.OnAuthWatchResult != nil && len(affectedIDs) > 0 {
			awStore := d.AuthWatch.store()
			for _, sid := range affectedIDs {
				if snap, sErr := awStore.GetServerAuthSnapshot(r.Context(), sid); sErr == nil {
					d.AuthWatch.OnAuthWatchResult(r.Context(), snap)
				}
			}
		}

		writeJSON(w, http.StatusCreated, createTrustedCIDRResponse{
			CIDR:              created,
			AffectedServerIDs: affectedIDs,
		})
	}
}

func handleDeleteTrustedCIDR(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		if !auth.ScopeFilterFrom(r.Context()).Unrestricted {
			writeError(w, http.StatusForbidden, "forbidden", "unrestricted server scope is required to manage global trusted CIDRs")
			return
		}
		cidrID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.AuthWatch.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "auth watch store unavailable")
			return
		}
		if d.AuthWatch.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.AuthWatch.clock()
		tx, err := d.AuthWatch.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeAuthWatchInternalError(w, d, "begin delete trusted CIDR tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		if err := authwatch.DeleteTrustedCIDRTx(r.Context(), tx, cidrID); err != nil {
			if errors.Is(err, authwatch.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "trusted CIDR not found")
				return
			}
			if errors.Is(err, authwatch.ErrInvalidInput) {
				writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			writeAuthWatchInternalError(w, d, "delete trusted CIDR failed", err)
			return
		}

		idCopy := cidrID
		if err := d.AuthWatch.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionSecurityTrustedCIDRDeleted,
			ResourceType: audit.ResourceTypeTrustedCIDR,
			ResourceID:   &idCopy,
			Outcome:      audit.OutcomeSuccess,
			Metadata: map[string]any{
				"cidr_id": cidrID,
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("audit insert failed for delete trusted CIDR", "cidr_id", cidrID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeAuthWatchInternalError(w, d, "commit delete trusted CIDR tx failed", err)
			return
		}

		writeJSON(w, http.StatusOK, deleteTrustedCIDRResponse{
			ID:      cidrID,
			Deleted: true,
		})
	}
}

func makeServerAuthWatchResponse(serverID int64, snap *authwatch.ServerAuthSnapshot) ServerAuthWatchResponse {
	if snap == nil {
		return ServerAuthWatchResponse{
			ServerID:      serverID,
			Audited:       false,
			Snapshot:      nil,
			KnownLoginIPs: []authwatch.KnownLoginIP{},
		}
	}
	known := snap.KnownLoginIPs
	if known == nil {
		known = []authwatch.KnownLoginIP{}
	}
	return ServerAuthWatchResponse{
		ServerID:      serverID,
		Audited:       true,
		Snapshot:      snap,
		KnownLoginIPs: known,
	}
}

func writeAuthWatchInternalError(w http.ResponseWriter, d Deps, msg string, err error) {
	if d.Log != nil {
		d.Log.Error(msg, "error", err)
	}
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}
