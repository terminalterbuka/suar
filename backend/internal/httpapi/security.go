package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/hardening"
)

const maxSecurityBody = 16 << 10

// SecurityAuditRunner runs on-demand server hardening audits and prunes state
// on server deletion.
type SecurityAuditRunner interface {
	AuditServerManual(ctx context.Context, serverID int64) (hardening.ServerSecuritySnapshot, error)
	PruneServerState(serverID int64)
}

// SecurityAuditWriter persists security audit & waiver events inside a write
// transaction (fail-closed).
type SecurityAuditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// SecurityDeps configures the server security posture & waiver HTTP endpoints.
type SecurityDeps struct {
	DB               *sql.DB
	Store            *hardening.Store
	Runner           SecurityAuditRunner
	Audit            SecurityAuditWriter
	OnSecurityResult hardening.ResultObserver
	Now              func() time.Time
}

func (s *SecurityDeps) clock() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *SecurityDeps) store() *hardening.Store {
	if s != nil && s.Store != nil {
		return s.Store
	}
	if s != nil && s.DB != nil {
		return hardening.NewStore(s.DB)
	}
	return nil
}

// ServerSecurityResponse is the API response contract for
// GET /api/v1/servers/{id}/security, POST .../audit, POST .../waivers,
// and DELETE .../waivers/{code}.
type ServerSecurityResponse struct {
	ServerID int64                             `json:"server_id"`
	Audited  bool                              `json:"audited"`
	Snapshot *hardening.ServerSecuritySnapshot `json:"snapshot"`
	Waivers  []hardening.Waiver                `json:"waivers"`
}

type upsertServerSecurityWaiverRequest struct {
	FindingCode string     `json:"finding_code"`
	Reason      string     `json:"reason"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

func registerSecurityRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/security/posture",
		requirePermission(authz.ServersRead, d.Auth, handleGetFleetSecurityPosture(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/security",
		requirePermission(authz.ServersRead, d.Auth, handleGetServerSecurity(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/security/audit",
		requirePermission(authz.ServersConnect, d.Auth, handleRunServerSecurityAudit(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/security/waivers",
		requirePermission(authz.ServersUpdate, d.Auth, handleUpsertServerSecurityWaiver(d)))
	mux.HandleFunc("DELETE /api/v1/servers/{id}/security/waivers/{code}",
		requirePermission(authz.ServersUpdate, d.Auth, handleDeleteServerSecurityWaiver(d)))
}

func handleGetFleetSecurityPosture(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secStore := d.Security.store()
		if secStore == nil || d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}

		filter := auth.ScopeFilterFrom(r.Context())
		var allowedIDs []int64
		if !filter.Unrestricted {
			if filter.IsEmpty() {
				allowedIDs = []int64{}
			} else {
				ids, err := listScopedServerIDs(r.Context(), d.Security.DB, filter)
				if err != nil {
					writeSecurityInternalError(w, d, "list scoped servers for security posture failed", err)
					return
				}
				allowedIDs = ids
			}
		}

		posture, err := secStore.ListFleetSecurityPosture(r.Context(), allowedIDs)
		if err != nil {
			writeSecurityInternalError(w, d, "list fleet security posture failed", err)
			return
		}
		writeJSON(w, http.StatusOK, posture)
	}
}

func handleGetServerSecurity(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.Security.DB, serverID) {
			return
		}

		secStore := d.Security.store()
		snap, err := secStore.GetServerSecuritySnapshot(r.Context(), serverID)
		if errors.Is(err, hardening.ErrServerSecuritySnapshotNotFound) {
			waivers, wErr := secStore.ListActiveWaivers(r.Context(), serverID)
			if wErr != nil {
				writeSecurityInternalError(w, d, "list active server security waivers failed", wErr)
				return
			}
			if waivers == nil {
				waivers = []hardening.Waiver{}
			}
			writeJSON(w, http.StatusOK, ServerSecurityResponse{
				ServerID: serverID,
				Audited:  false,
				Snapshot: nil,
				Waivers:  waivers,
			})
			return
		}
		if err != nil {
			writeSecurityInternalError(w, d, "get server security snapshot failed", err)
			return
		}
		writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, &snap, snap.Waivers))
	}
}

func handleRunServerSecurityAudit(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.Security.DB == nil || d.Security.Runner == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security audit runner unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.Security.DB, serverID) {
			return
		}
		if !decodeOptionalEmptyObject(w, r, maxSecurityBody) {
			return
		}
		if d.Security.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		snap, err := d.Security.Runner.AuditServerManual(r.Context(), serverID)
		if err != nil {
			var cooldownErr *hardening.AuditCooldownError
			if errors.As(err, &cooldownErr) {
				secs := int(math.Ceil(cooldownErr.RetryAfter.Seconds()))
				if secs < 1 {
					secs = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "server security audit cooldown active", secs)
				return
			}
			if errors.Is(err, hardening.ErrServerNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "server not found")
				return
			}
			if errors.Is(err, hardening.ErrSSHExecution) || errors.Is(err, hardening.ErrMalformedCollectorOutput) {
				if d.Log != nil {
					d.Log.WarnContext(r.Context(), "manual server security audit ssh failed", "server_id", serverID, "error", err)
				}
				writeError(w, http.StatusBadGateway, "ssh_audit_failed", "unable to collect security posture from target server")
				return
			}
			writeSecurityInternalError(w, d, "manual server security audit failed", err)
			return
		}

		tx, err := d.Security.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeSecurityInternalError(w, d, "begin audit tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		sid := serverID
		if err := d.Security.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionServerSecurityAuditTriggered,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &sid,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata: map[string]any{
				"server_id": serverID,
				"grade":     snap.Grade,
				"score":     snap.Score,
			},
			CreatedAt: d.Security.clock(),
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("server security audit log insert failed", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeSecurityInternalError(w, d, "commit security audit log failed", err)
			return
		}

		writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, &snap, snap.Waivers))
	}
}

func handleUpsertServerSecurityWaiver(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.Security.DB, serverID) {
			return
		}

		var req upsertServerSecurityWaiverRequest
		if !decodeBody(w, r, maxSecurityBody, &req) {
			return
		}

		now := d.Security.clock()
		if req.ExpiresAt != nil && !req.ExpiresAt.UTC().After(now) {
			writeError(w, http.StatusBadRequest, "invalid_request", "expires_at must be in the future")
			return
		}

		waiverInput := hardening.Waiver{
			ServerID:    serverID,
			FindingCode: req.FindingCode,
			Reason:      req.Reason,
			CreatedBy:   &actorID,
			ExpiresAt:   req.ExpiresAt,
		}
		if _, err := hardening.ValidateWaiverInput(waiverInput); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}

		if d.Security.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		tx, err := d.Security.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeSecurityInternalError(w, d, "begin waiver upsert tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		savedWaiver, updatedSnap, err := hardening.UpsertServerSecurityWaiverTx(r.Context(), tx, waiverInput, now)
		if errors.Is(err, hardening.ErrInvalidWaiver) {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if errors.Is(err, hardening.ErrServerNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "server not found")
			return
		}
		if err != nil {
			writeSecurityInternalError(w, d, "upsert server security waiver failed", err)
			return
		}

		meta := map[string]any{
			"server_id":    serverID,
			"finding_code": savedWaiver.FindingCode,
		}
		if savedWaiver.ExpiresAt != nil {
			meta["expires_at"] = savedWaiver.ExpiresAt.UTC().Format(time.RFC3339)
		}
		sid := serverID
		if err := d.Security.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionServerSecurityWaiverSet,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &sid,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata:     meta,
			CreatedAt:    now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("server security waiver audit log insert failed", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeSecurityInternalError(w, d, "commit waiver upsert tx failed", err)
			return
		}

		if updatedSnap != nil {
			if d.Security.OnSecurityResult != nil {
				d.Security.OnSecurityResult(r.Context(), *updatedSnap)
			}
			writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, updatedSnap, updatedSnap.Waivers))
			return
		}

		waivers, err := d.Security.store().ListActiveWaivers(r.Context(), serverID)
		if err != nil {
			writeSecurityInternalError(w, d, "list active waivers after upsert failed", err)
			return
		}
		writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, nil, waivers))
	}
}

func handleDeleteServerSecurityWaiver(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.Security.DB, serverID) {
			return
		}

		code := strings.TrimSpace(r.PathValue("code"))
		if code == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "finding code is required")
			return
		}

		if d.Security.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.Security.clock()
		tx, err := d.Security.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeSecurityInternalError(w, d, "begin waiver delete tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		updatedSnap, err := hardening.DeleteServerSecurityWaiverTx(r.Context(), tx, serverID, code, now)
		if errors.Is(err, hardening.ErrServerNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "server not found")
			return
		}
		if errors.Is(err, hardening.ErrWaiverNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "server security waiver not found")
			return
		}
		if err != nil {
			writeSecurityInternalError(w, d, "delete server security waiver failed", err)
			return
		}

		sid := serverID
		if err := d.Security.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionServerSecurityWaiverRemoved,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &sid,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata: map[string]any{
				"server_id":    serverID,
				"finding_code": code,
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("server security waiver delete audit log insert failed", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeSecurityInternalError(w, d, "commit waiver delete tx failed", err)
			return
		}

		if updatedSnap != nil {
			if d.Security.OnSecurityResult != nil {
				d.Security.OnSecurityResult(r.Context(), *updatedSnap)
			}
			writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, updatedSnap, updatedSnap.Waivers))
			return
		}

		waivers, err := d.Security.store().ListActiveWaivers(r.Context(), serverID)
		if err != nil {
			writeSecurityInternalError(w, d, "list active waivers after delete failed", err)
			return
		}
		writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, nil, waivers))
	}
}

func makeServerSecurityResponse(serverID int64, snap *hardening.ServerSecuritySnapshot, waivers []hardening.Waiver) ServerSecurityResponse {
	if waivers == nil {
		waivers = []hardening.Waiver{}
	}
	return ServerSecurityResponse{
		ServerID: serverID,
		Audited:  snap != nil,
		Snapshot: snap,
		Waivers:  waivers,
	}
}

// decodeOptionalEmptyObject accepts an empty request body or strictly `{}`
// while rejecting unknown fields, non-object JSON, or trailing tokens.
func decodeOptionalEmptyObject(w http.ResponseWriter, r *http.Request, limit int64) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return false
	}
	if strings.TrimSpace(string(raw)) == "" {
		return true
	}
	var empty struct{}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&empty); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "expected empty body or {}")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
}

func writeSecurityInternalError(w http.ResponseWriter, d Deps, msg string, err error) {
	if d.Log != nil {
		d.Log.Error(msg, "error", err)
	}
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}
