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
	"unicode/utf8"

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

type acceptServerSecurityBaselineRequest struct {
	Scope string `json:"scope"`
}

type upsertKnownSSHKeyRequest struct {
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	Label             string `json:"label"`
	Owner             string `json:"owner"`
	Status            string `json:"status"`
	Notes             string `json:"notes"`
}

type knownSSHKeyMutationResponse struct {
	Key               hardening.KnownSSHKey `json:"key"`
	AffectedServerIDs []int64               `json:"affected_server_ids"`
}

type knownSSHKeyDeleteResponse struct {
	FingerprintSHA256 string  `json:"fingerprint_sha256"`
	Deleted           bool    `json:"deleted"`
	AffectedServerIDs []int64 `json:"affected_server_ids"`
}

func registerSecurityRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/security/posture",
		requirePermission(authz.ServersRead, d.Auth, handleGetFleetSecurityPosture(d)))
	mux.HandleFunc("GET /api/v1/security/authorized-keys",
		requirePermission(authz.ServersRead, d.Auth, handleListFleetAuthorizedKeys(d)))
	mux.HandleFunc("PUT /api/v1/security/authorized-keys",
		requirePermission(authz.ServersUpdate, d.Auth, handleUpsertKnownSSHKey(d)))
	mux.HandleFunc("DELETE /api/v1/security/authorized-keys",
		requirePermission(authz.ServersUpdate, d.Auth, handleDeleteKnownSSHKey(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/security",
		requirePermission(authz.ServersRead, d.Auth, handleGetServerSecurity(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/security/audit",
		requirePermission(authz.ServersConnect, d.Auth, handleRunServerSecurityAudit(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/security/baseline",
		requirePermission(authz.ServersUpdate, d.Auth, handleAcceptServerSecurityBaseline(d)))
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

func handleAcceptServerSecurityBaseline(d Deps) http.HandlerFunc {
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

		var req acceptServerSecurityBaselineRequest
		if !decodeOptionalJSONBody(w, r, maxSecurityBody, &req) {
			return
		}
		scope, err := hardening.ValidateBaselineScope(req.Scope)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}

		if d.Security.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.Security.clock()
		tx, err := d.Security.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeSecurityInternalError(w, d, "begin baseline accept tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		updatedSnap, err := hardening.AcceptServerSecurityBaselineTx(r.Context(), tx, serverID, scope, now)
		if errors.Is(err, hardening.ErrServerNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "server not found")
			return
		}
		if errors.Is(err, hardening.ErrServerSecuritySnapshotNotFound) {
			writeError(w, http.StatusConflict, "conflict", "server has no security posture snapshot yet")
			return
		}
		if errors.Is(err, hardening.ErrInvalidBaselineScope) {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err != nil {
			writeSecurityInternalError(w, d, "accept server security baseline failed", err)
			return
		}

		sid := serverID
		if err := d.Security.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionServerSecurityBaselineAccepted,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &sid,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata: map[string]any{
				"server_id":     serverID,
				"scope":         scope,
				"baseline_hash": updatedSnap.BaselineHash,
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("server security baseline audit log insert failed", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeSecurityInternalError(w, d, "commit baseline accept tx failed", err)
			return
		}

		if d.Security.OnSecurityResult != nil {
			d.Security.OnSecurityResult(r.Context(), updatedSnap)
		}

		writeJSON(w, http.StatusOK, makeServerSecurityResponse(serverID, &updatedSnap, updatedSnap.Waivers))
	}
}

func handleListFleetAuthorizedKeys(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secStore := d.Security.store()
		if secStore == nil || d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}

		q := r.URL.Query()
		status := strings.ToLower(strings.TrimSpace(q.Get("status")))
		switch status {
		case "", hardening.KeyStatusTrusted, hardening.KeyStatusRevoked, hardening.KeyStatusUnclassified:
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "status must be trusted, revoked, or unclassified")
			return
		}

		rootOnly, ok := parseOptionalBoolQuery(w, "root_only", q.Get("root_only"))
		if !ok {
			return
		}
		weakOnly, ok := parseOptionalBoolQuery(w, "weak_only", q.Get("weak_only"))
		if !ok {
			return
		}

		searchQ := strings.TrimSpace(q.Get("q"))
		if utf8.RuneCountInString(searchQ) > 128 {
			runes := []rune(searchQ)
			searchQ = string(runes[:128])
		}

		filter := auth.ScopeFilterFrom(r.Context())
		var allowedIDs []int64
		if !filter.Unrestricted {
			if filter.IsEmpty() {
				allowedIDs = []int64{}
			} else {
				ids, err := listScopedServerIDs(r.Context(), d.Security.DB, filter)
				if err != nil {
					writeSecurityInternalError(w, d, "list scoped servers for authorized keys failed", err)
					return
				}
				allowedIDs = ids
			}
		}

		res, err := secStore.ListFleetAuthorizedKeys(r.Context(), hardening.FleetAuthorizedKeysFilter{
			AllowedServerIDs: allowedIDs,
			Status:           status,
			RootOnly:         rootOnly,
			WeakOnly:         weakOnly,
			Query:            searchQ,
		})
		if err != nil {
			writeSecurityInternalError(w, d, "list fleet authorized keys failed", err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleUpsertKnownSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		if !auth.ScopeFilterFrom(r.Context()).Unrestricted {
			writeError(w, http.StatusForbidden, "forbidden", "unrestricted server scope is required to classify global SSH keys")
			return
		}
		if d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}

		var req upsertKnownSSHKeyRequest
		if !decodeBody(w, r, maxSecurityBody, &req) {
			return
		}

		input := hardening.KnownSSHKey{
			FingerprintSHA256: req.FingerprintSHA256,
			Label:             req.Label,
			Owner:             req.Owner,
			Status:            req.Status,
			Notes:             req.Notes,
			UpdatedBy:         &actorID,
		}
		if _, err := hardening.ValidateKnownSSHKeyInput(input); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}

		if d.Security.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.Security.clock()
		tx, err := d.Security.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeSecurityInternalError(w, d, "begin known ssh key upsert tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		savedKey, affectedIDs, err := hardening.UpsertKnownSSHKeyTx(r.Context(), tx, input, now)
		if errors.Is(err, hardening.ErrInvalidKnownKey) {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err != nil {
			writeSecurityInternalError(w, d, "upsert known ssh key failed", err)
			return
		}
		if affectedIDs == nil {
			affectedIDs = []int64{}
		}

		if err := d.Security.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionSecuritySSHKeyClassified,
			ResourceType: audit.ResourceTypeSSHKey,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata: map[string]any{
				"fingerprint_sha256": savedKey.FingerprintSHA256,
				"status":             savedKey.Status,
				"label":              savedKey.Label,
				"affected_servers":   len(affectedIDs),
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("known ssh key classify audit log insert failed", "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeSecurityInternalError(w, d, "commit known ssh key upsert tx failed", err)
			return
		}

		notifyAffectedServersAfterKnownKeyChange(r.Context(), d, affectedIDs)

		writeJSON(w, http.StatusOK, knownSSHKeyMutationResponse{
			Key:               savedKey,
			AffectedServerIDs: affectedIDs,
		})
	}
}

func handleDeleteKnownSSHKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		if !auth.ScopeFilterFrom(r.Context()).Unrestricted {
			writeError(w, http.StatusForbidden, "forbidden", "unrestricted server scope is required to unclassify global SSH keys")
			return
		}
		if d.Security.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "security posture store unavailable")
			return
		}

		fp := strings.TrimSpace(r.URL.Query().Get("fingerprint"))
		if !strings.HasPrefix(fp, "SHA256:") || len(fp) < 16 || len(fp) > 128 || strings.ContainsAny(fp, " \t\r\n") {
			writeError(w, http.StatusBadRequest, "invalid_request", "fingerprint query parameter must be a valid SHA256:... value")
			return
		}

		if d.Security.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		now := d.Security.clock()
		tx, err := d.Security.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeSecurityInternalError(w, d, "begin known ssh key delete tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		affectedIDs, err := hardening.DeleteKnownSSHKeyTx(r.Context(), tx, fp, now)
		if errors.Is(err, hardening.ErrKnownKeyNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "ssh key classification not found")
			return
		}
		if err != nil {
			writeSecurityInternalError(w, d, "delete known ssh key failed", err)
			return
		}
		if affectedIDs == nil {
			affectedIDs = []int64{}
		}

		if err := d.Security.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionSecuritySSHKeyUnclassified,
			ResourceType: audit.ResourceTypeSSHKey,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata: map[string]any{
				"fingerprint_sha256": fp,
				"affected_servers":   len(affectedIDs),
			},
			CreatedAt: now,
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("known ssh key unclassify audit log insert failed", "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeSecurityInternalError(w, d, "commit known ssh key delete tx failed", err)
			return
		}

		notifyAffectedServersAfterKnownKeyChange(r.Context(), d, affectedIDs)

		writeJSON(w, http.StatusOK, knownSSHKeyDeleteResponse{
			FingerprintSHA256: fp,
			Deleted:           true,
			AffectedServerIDs: affectedIDs,
		})
	}
}

func notifyAffectedServersAfterKnownKeyChange(ctx context.Context, d Deps, serverIDs []int64) {
	if d.Security == nil || d.Security.OnSecurityResult == nil || len(serverIDs) == 0 {
		return
	}
	secStore := d.Security.store()
	if secStore == nil {
		return
	}
	for _, srvID := range serverIDs {
		snap, err := secStore.GetServerSecuritySnapshot(ctx, srvID)
		if err != nil {
			if d.Log != nil {
				d.Log.WarnContext(ctx, "reload affected server snapshot after known key change failed", "server_id", srvID, "error", err)
			}
			continue
		}
		d.Security.OnSecurityResult(ctx, snap)
	}
}

func parseOptionalBoolQuery(w http.ResponseWriter, name, raw string) (bool, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "false", "0":
		return false, true
	case "true", "1":
		return true, true
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", name+" must be true or false")
		return false, false
	}
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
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
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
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
