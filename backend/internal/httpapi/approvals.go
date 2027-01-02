package httpapi

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/mcp"
	"suar/internal/notifications"
	"suar/internal/runbooks"
	"suar/internal/secposture"
)

const (
	maxApprovalBody = 16 << 10

	sqlSelectServerJITPolicy = `
		SELECT name, jit_approval_required, jit_max_duration_minutes, jit_enforce_for_admins
		FROM servers
		WHERE id = $1`

	sqlSelectRequesterUser = `
		SELECT username, role, access_scope, disabled_at
		FROM users
		WHERE id = $1`

	sqlSelectUserGroupIDs = `
		SELECT group_id
		FROM user_server_groups
		WHERE user_id = $1`

	sqlSelectUserTagIDs = `
		SELECT tag_id
		FROM user_server_tags
		WHERE user_id = $1`
)

// MCPApprovedActionExecutor is optionally implemented by d.MCP to verify and
// execute human-approved mcp_action requests.
type MCPApprovedActionExecutor interface {
	VerifyApprovedActionDigest(ctx context.Context, req approvals.ApprovalRequest) (string, error)
	ExecuteApprovedAction(ctx context.Context, req approvals.ApprovalRequest) (string, map[string]any, error)
}

// ApprovalAuditWriter persists approval and JIT audit events (fail-closed).
type ApprovalAuditWriter interface {
	Insert(ctx context.Context, e audit.Event) error
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// ApprovalsDeps wires the JIT access and HITL approval subsystem into HTTP handlers.
type ApprovalsDeps struct {
	DB       *sql.DB
	Store    *approvals.Store
	Sessions *approvals.SessionRegistry
	Audit    ApprovalAuditWriter
	Cipher   approvals.PayloadCipher
	Now      func() time.Time
}

func (a *ApprovalsDeps) clock() time.Time {
	if a != nil && a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *ApprovalsDeps) store() *approvals.Store {
	if a == nil {
		return nil
	}
	if a.Store != nil {
		return a.Store
	}
	if a.DB != nil {
		return approvals.NewStore(a.DB)
	}
	return nil
}

func registerApprovalRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/approvals", requireAuth(d.Auth, handleListApprovals(d)))
	mux.HandleFunc("GET /api/v1/approvals/{id}", requireAuth(d.Auth, handleGetApproval(d)))
	mux.HandleFunc("POST /api/v1/approvals/jit", requireAuth(d.Auth, handleRequestJITApproval(d)))
	mux.HandleFunc("POST /api/v1/approvals/{id}/approve", requireHumanSessionOnly(requireAuth(d.Auth, handleApproveRequest(d))))
	mux.HandleFunc("POST /api/v1/approvals/{id}/reject", requireHumanSessionOnly(requireAuth(d.Auth, handleRejectRequest(d))))
	mux.HandleFunc("POST /api/v1/approvals/{id}/cancel", requireHumanSessionOnly(requireAuth(d.Auth, handleCancelRequest(d))))
	mux.HandleFunc("POST /api/v1/approvals/{id}/revoke", requireHumanSessionOnly(requireAuth(d.Auth, handleRevokeGrant(d))))
}

// requireHumanSessionOnly rejects MCP bearer tokens, arbitrary Bearer tokens,
// and API-key headers with 403 human_session_required before requireAuth runs.
func requireHumanSessionOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if hasMCPBearerToken(r) || hasBearerOrAPIKeyHeader(r) {
			writeError(w, http.StatusForbidden, "human_session_required", "human dashboard session is required for approval decisions")
			return
		}
		if c, err := r.Cookie(auth.SessionCookieName); err == nil && strings.HasPrefix(c.Value, "suar_mcp_") {
			writeError(w, http.StatusForbidden, "human_session_required", "human dashboard session is required for approval decisions")
			return
		}
		next(w, r)
	}
}

func hasBearerOrAPIKeyHeader(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("X-API-Key")) != "" {
		return true
	}
	authzHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authzHeader) >= len("Bearer ") && strings.EqualFold(authzHeader[:len("Bearer ")], "Bearer ") {
		return true
	}
	return false
}

type jitDeniedResponse struct {
	Error              string `json:"error"`
	Code               string `json:"code"`
	ServerID           int64  `json:"server_id"`
	Capability         string `json:"capability"`
	MaxDurationMinutes int    `json:"max_duration_minutes"`
}

// checkServerJITAccess enforces server-level JIT approval for WebSSH and SFTP
// write endpoints. Returns (grant, true) when allowed, or writes 403
// jit_approval_required (after fail-closed audit logging) and returns (nil, false).
func checkServerJITAccess(
	w http.ResponseWriter,
	r *http.Request,
	d Deps,
	serverID int64,
	capability string,
) (*approvals.ApprovalRequest, bool) {
	if d.Approvals == nil || d.Approvals.DB == nil {
		return nil, true
	}
	store := d.Approvals.store()
	if store == nil {
		return nil, true
	}
	identity, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return nil, false
	}

	var (
		srvName string
		policy  approvals.ServerJITPolicy
	)
	err := d.Approvals.DB.QueryRowContext(r.Context(), sqlSelectServerJITPolicy, serverID).Scan(
		&srvName,
		&policy.JITApprovalRequired,
		&policy.JITMaxDurationMinutes,
		&policy.JITEnforceForAdmins,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, true
	}
	if err != nil {
		if d.Log != nil {
			d.Log.Error("load server jit policy failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return nil, false
	}

	if !approvals.RequiresJITForActor(policy, string(identity.Role)) {
		return nil, true
	}

	hasGrant, grant, err := store.HasActiveJITGrant(r.Context(), identity.ID, serverID, capability)
	if err != nil {
		if d.Log != nil {
			d.Log.Error("check active jit grant failed", "server_id", serverID, "user_id", identity.ID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return nil, false
	}
	if hasGrant {
		return grant, true
	}

	// Fail-closed audit of denied JIT access.
	if d.Approvals.Audit == nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return nil, false
	}
	corr, err := newApprovalCorrelationID()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return nil, false
	}
	uid := identity.ID
	sid := serverID
	if err := d.Approvals.Audit.Insert(r.Context(), audit.Event{
		UserID:        &uid,
		Action:        audit.ActionJITAccessDenied,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &sid,
		Outcome:       audit.OutcomeDenied,
		CorrelationID: corr,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"server_id":     serverID,
			"server_name":   srvName,
			"capability":    capability,
			"actor_user_id": identity.ID,
		},
		CreatedAt: d.Approvals.clock(),
	}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return nil, false
	}

	maxMins := policy.JITMaxDurationMinutes
	if maxMins < approvals.MinJITDurationMins {
		maxMins = approvals.DefaultJITDurationMins
	}
	writeJSON(w, http.StatusForbidden, jitDeniedResponse{
		Error:              "just-in-time approval is required for this server",
		Code:               "jit_approval_required",
		ServerID:           serverID,
		Capability:         capability,
		MaxDurationMinutes: maxMins,
	})
	return nil, false
}

// PublishApprovalNotification persists an in-app notification and broadcasts it
// non-blockingly over the SSE hub with deep-link /security?tab=approvals&request={id}.
func PublishApprovalNotification(ctx context.Context, d Deps, req approvals.ApprovalRequest) {
	if d.Notifications == nil || d.Notifications.Store == nil {
		return
	}
	title := "Approval Requested"
	switch req.Kind {
	case approvals.KindJITAccess:
		title = "JIT Access Approval Requested"
	case approvals.KindRunbookExec:
		title = "Runbook Approval Requested"
	case approvals.KindMCPAction:
		title = "MCP Action Approval Requested"
	}
	var srvID *int64
	if len(req.TargetServerIDs) == 1 && req.TargetServerIDs[0] > 0 {
		v := req.TargetServerIDs[0]
		srvID = &v
	}
	saved, err := d.Notifications.Store.Insert(ctx, notifications.Notification{
		Kind:     notifications.KindSystemInfo,
		Severity: notifications.SeverityWarning,
		Title:    title,
		Body:     secposture.SanitizeSingleLine(req.Reason, 240),
		ServerID: srvID,
		LinkPath: fmt.Sprintf("/security?tab=approvals&request=%d", req.ID),
	})
	if err != nil {
		if d.Log != nil {
			d.Log.WarnContext(ctx, "insert approval notification failed", "approval_id", req.ID, "error", err)
		}
		return
	}
	if d.Notifications.Hub != nil {
		d.Notifications.Hub.Publish(saved)
	}
}

type approvalsSummaryDTO struct {
	PendingCount      int `json:"pending_count"`
	ActiveGrantsCount int `json:"active_grants_count"`
}

type approvalsListResponse struct {
	Requests []approvals.ApprovalRequest `json:"requests"`
	Summary  approvalsSummaryDTO         `json:"summary"`
}

type approvalSingleResponse struct {
	Request approvals.ApprovalRequest `json:"request"`
}

type approvalRevokeResponse struct {
	Request              approvals.ApprovalRequest `json:"request"`
	DisconnectedSessions int                       `json:"disconnected_sessions"`
}

type requestJITApprovalBody struct {
	ServerID        int64    `json:"server_id"`
	Capabilities    []string `json:"capabilities"`
	DurationMinutes int      `json:"duration_minutes"`
	Reason          string   `json:"reason"`
}

type approvalDecisionBody struct {
	DecisionNote string `json:"decision_note"`
}

func decodeOptionalDecisionBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return "", true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxApprovalBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
			return "", false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return "", false
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", true
	}
	var body approvalDecisionBody
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return "", false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return "", false
	}
	clean, err := approvals.ValidateDecisionNote(body.DecisionNote)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return "", false
	}
	return clean, true
}

func resolveAdminAllowedServers(ctx context.Context, d Deps) ([]int64, error) {
	filter := auth.ScopeFilterFrom(ctx)
	if filter.Unrestricted {
		return nil, nil
	}
	if filter.IsEmpty() || d.Approvals == nil || d.Approvals.DB == nil {
		return []int64{}, nil
	}
	return listScopedServerIDs(ctx, d.Approvals.DB, filter)
}

func adminCanAccessApproval(ctx context.Context, d Deps, req approvals.ApprovalRequest) (bool, error) {
	allowed, err := resolveAdminAllowedServers(ctx, d)
	if err != nil {
		return false, err
	}
	if allowed == nil {
		return true, nil
	}
	if len(allowed) == 0 || len(req.TargetServerIDs) == 0 {
		return false, nil
	}
	for _, sid := range req.TargetServerIDs {
		if !slices.Contains(allowed, sid) {
			return false, nil
		}
	}
	return true, nil
}

func handleListApprovals(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := d.Approvals.store()
		if store == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		q := r.URL.Query()
		filter := approvals.ListFilter{
			Status: strings.TrimSpace(q.Get("status")),
			Kind:   strings.TrimSpace(q.Get("kind")),
		}
		if filter.Status != "" && !approvals.IsValidStatus(filter.Status) {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid status filter")
			return
		}
		if filter.Kind != "" && !approvals.IsValidKind(filter.Kind) {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid kind filter")
			return
		}
		if raw := strings.TrimSpace(q.Get("server_id")); raw != "" {
			sid, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || sid <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid server_id")
				return
			}
			filter.ServerID = &sid
		}
		if raw := strings.TrimSpace(q.Get("active_grants")); raw != "" {
			v, err := strconv.ParseBool(raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid active_grants parameter")
				return
			}
			filter.ActiveGrantsOnly = v
		}
		if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 200 {
				writeError(w, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
				return
			}
			filter.Limit = v
		}
		if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "offset must be non-negative")
				return
			}
			filter.Offset = v
		}

		baseFilter := approvals.ListFilter{Limit: 200}
		if identity.Role == auth.RoleAdmin {
			allowed, err := resolveAdminAllowedServers(r.Context(), d)
			if err != nil {
				writeApprovalInternalError(w, d, "resolve scoped servers for approvals failed", err)
				return
			}
			filter.AllowedServerIDs = allowed
			baseFilter.AllowedServerIDs = allowed
		} else {
			uid := identity.ID
			filter.RequesterOnlyUserID = &uid
			baseFilter.RequesterOnlyUserID = &uid
		}

		items, err := store.ListRequests(r.Context(), filter)
		if err != nil {
			writeApprovalInternalError(w, d, "list approval requests failed", err)
			return
		}

		counts, err := store.CountSummary(r.Context(), baseFilter)
		if err != nil {
			writeApprovalInternalError(w, d, "count approvals summary failed", err)
			return
		}

		writeJSON(w, http.StatusOK, approvalsListResponse{
			Requests: items,
			Summary: approvalsSummaryDTO{
				PendingCount:      counts.PendingCount,
				ActiveGrantsCount: counts.ActiveGrantsCount,
			},
		})
	}
}

func handleGetApproval(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := d.Approvals.store()
		if store == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		reqID, ok := parseID(w, r)
		if !ok {
			return
		}

		req, err := store.GetRequest(r.Context(), reqID)
		if errors.Is(err, approvals.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}
		if err != nil {
			writeApprovalInternalError(w, d, "get approval request failed", err)
			return
		}

		if identity.Role == auth.RoleAdmin {
			allowed, err := adminCanAccessApproval(r.Context(), d, req)
			if err != nil {
				writeApprovalInternalError(w, d, "check approval scope failed", err)
				return
			}
			if !allowed {
				writeError(w, http.StatusNotFound, "not_found", "approval request not found")
				return
			}
		} else if req.RequesterUserID == nil || *req.RequesterUserID != identity.ID {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}

		writeJSON(w, http.StatusOK, approvalSingleResponse{Request: req})
	}
}

func handleRequestJITApproval(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Approvals == nil || d.Approvals.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		if d.Approvals.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if identity.Role != auth.RoleAdmin && identity.Role != auth.RoleOperator {
			writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions")
			return
		}

		var body requestJITApprovalBody
		if !decodeBody(w, r, maxApprovalBody, &body) {
			return
		}
		if body.ServerID <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "server_id must be positive")
			return
		}
		if !ensureScopedServerAccess(w, r, d, d.Approvals.DB, body.ServerID) {
			return
		}

		var (
			srvName string
			policy  approvals.ServerJITPolicy
		)
		if err := d.Approvals.DB.QueryRowContext(r.Context(), sqlSelectServerJITPolicy, body.ServerID).Scan(
			&srvName, &policy.JITApprovalRequired, &policy.JITMaxDurationMinutes, &policy.JITEnforceForAdmins,
		); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusNotFound, "not_found", "server not found")
				return
			}
			writeApprovalInternalError(w, d, "load server for jit request failed", err)
			return
		}

		maxMins := policy.JITMaxDurationMinutes
		if maxMins < approvals.MinJITDurationMins {
			maxMins = approvals.DefaultJITDurationMins
		}
		if body.DurationMinutes < approvals.MinJITDurationMins || body.DurationMinutes > maxMins {
			writeError(w, http.StatusBadRequest, "invalid_request",
				fmt.Sprintf("duration_minutes must be between %d and %d", approvals.MinJITDurationMins, maxMins))
			return
		}

		uid := identity.ID
		now := d.Approvals.clock()
		tx, err := d.Approvals.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeApprovalInternalError(w, d, "begin jit approval tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		created, err := approvals.CreateRequestTx(r.Context(), tx, approvals.CreateRequestInput{
			Kind:                     approvals.KindJITAccess,
			RequesterUserID:          &uid,
			TargetServerIDs:          []int64{body.ServerID},
			Capabilities:             body.Capabilities,
			Reason:                   body.Reason,
			RequestedDurationMinutes: body.DurationMinutes,
			PayloadSummary: map[string]any{
				"server_id":          body.ServerID,
				"server_name":        srvName,
				"requester_username": identity.Username,
				"duration_minutes":   body.DurationMinutes,
			},
		}, now)
		if err != nil {
			if errors.Is(err, approvals.ErrInvalidInput) {
				writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			writeApprovalInternalError(w, d, "create jit approval request failed", err)
			return
		}

		if err := writeApprovalAuditTx(r.Context(), d.Approvals.Audit, tx, uid, audit.ActionApprovalRequested, created.ID, audit.OutcomeSuccess, map[string]any{
			"kind":             created.Kind,
			"server_id":        body.ServerID,
			"server_name":      srvName,
			"capabilities":     created.Capabilities,
			"duration_minutes": created.RequestedDurationMinutes,
		}, now); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		if err := tx.Commit(); err != nil {
			writeApprovalInternalError(w, d, "commit jit approval tx failed", err)
			return
		}

		PublishApprovalNotification(r.Context(), d, created)
		writeJSON(w, http.StatusCreated, approvalSingleResponse{Request: created})
	}
}

func handleApproveRequest(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := d.Approvals.store()
		if store == nil || d.Approvals == nil || d.Approvals.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		if d.Approvals.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if identity.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "administrator role required")
			return
		}
		reqID, ok := parseID(w, r)
		if !ok {
			return
		}
		note, ok := decodeOptionalDecisionBody(w, r)
		if !ok {
			return
		}

		existing, err := store.GetRequest(r.Context(), reqID)
		if errors.Is(err, approvals.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}
		if err != nil {
			writeApprovalInternalError(w, d, "load approval request for approve failed", err)
			return
		}
		allowed, err := adminCanAccessApproval(r.Context(), d, existing)
		if err != nil {
			writeApprovalInternalError(w, d, "check approval scope failed", err)
			return
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}
		if existing.RequesterUserID != nil && *existing.RequesterUserID == identity.ID {
			writeError(w, http.StatusForbidden, "self_approval_forbidden", "requester cannot approve their own request")
			return
		}
		if existing.Status != approvals.StatusPending {
			writeError(w, http.StatusConflict, "not_pending", "approval request is no longer pending")
			return
		}

		// Anti-TOCTOU & live requester verification BEFORE mutating state.
		encPayload := existing.PayloadEnc
		var (
			expectedDigest      string
			runbookExecID       int64
			runbookParams       map[string]string
			expectedScript      string
			expectedInterpreter string
			reqUsername         string
			reqRole             auth.Role
			reqScope            auth.AccessScopeFilter
		)
		switch existing.Kind {
		case approvals.KindRunbookExec:
			if d.Runbooks == nil {
				writeError(w, http.StatusServiceUnavailable, "service_unavailable", "runbooks service unavailable")
				return
			}
			rbID, summaryParams, okParse := parseRunbookApprovalSummary(existing.PayloadSummary)
			if !okParse {
				writeError(w, http.StatusConflict, "payload_modified", "runbook payload metadata is invalid or modified")
				return
			}
			rb, rbErr := d.Runbooks.Get(r.Context(), rbID)
			if errors.Is(rbErr, runbooks.ErrNotFound) {
				writeError(w, http.StatusConflict, "payload_modified", "runbook no longer exists")
				return
			}
			if rbErr != nil {
				writeApprovalInternalError(w, d, "reload runbook for approval verification failed", rbErr)
				return
			}
			if sumInterp, ok := existing.PayloadSummary["interpreter"].(string); ok && sumInterp != "" && sumInterp != rb.Interpreter {
				writeError(w, http.StatusConflict, "payload_modified", "runbook interpreter changed since request was submitted")
				return
			}

			params := summaryParams
			if encPayload != "" {
				if d.Approvals.Cipher == nil || !d.Approvals.Cipher.Available() {
					writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
					return
				}
				plainParams, decErr := d.Approvals.Cipher.Decrypt(encPayload, approvals.PayloadAAD(approvals.KindRunbookExec, existing.PayloadDigest))
				if decErr != nil {
					writeError(w, http.StatusConflict, "payload_modified", "encrypted runbook parameters could not be verified")
					return
				}
				decoded := map[string]string{}
				if uErr := json.Unmarshal(plainParams, &decoded); uErr != nil {
					writeError(w, http.StatusConflict, "payload_modified", "encrypted runbook parameters are malformed")
					return
				}
				params = decoded
			} else {
				for _, p := range rb.Parameters {
					if p.Secret {
						writeError(w, http.StatusConflict, "payload_modified", "runbook secret parameters require encrypted approval payload")
						return
					}
				}
			}

			actualDigest := approvals.ComputeRunbookDigest(rb.ID, rb.Script, existing.TargetServerIDs, params)
			if !approvals.VerifyDigest(existing.PayloadDigest, actualDigest) {
				writeError(w, http.StatusConflict, "payload_modified", "runbook script or parameters changed since request was submitted")
				return
			}

			// Re-verify live requester status, permission, and target server scope.
			if existing.RequesterUserID == nil || *existing.RequesterUserID <= 0 {
				writeError(w, http.StatusForbidden, "forbidden", "requester account is unavailable")
				return
			}
			var reqActive bool
			reqUsername, reqRole, reqScope, reqActive, err = loadLiveRequesterForRunbook(r.Context(), d.Approvals.DB, *existing.RequesterUserID)
			if err != nil {
				writeApprovalInternalError(w, d, "reload requester for runbook approval failed", err)
				return
			}
			if !reqActive {
				writeError(w, http.StatusForbidden, "forbidden", "requester is disabled or lacks runbook execution permission")
				return
			}
			if !reqScope.Unrestricted {
				if reqScope.IsEmpty() {
					writeError(w, http.StatusForbidden, "forbidden", "requester no longer has scope access to target servers")
					return
				}
				reqAllowed, sErr := listScopedServerIDs(r.Context(), d.Approvals.DB, reqScope)
				if sErr != nil {
					writeApprovalInternalError(w, d, "resolve requester server scope failed", sErr)
					return
				}
				for _, sid := range existing.TargetServerIDs {
					if !slices.Contains(reqAllowed, sid) {
						writeError(w, http.StatusForbidden, "forbidden", "requester no longer has scope access to all target servers")
						return
					}
				}
			}

			expectedDigest = actualDigest
			runbookExecID = rb.ID
			runbookParams = params
			expectedScript = rb.Script
			expectedInterpreter = rb.Interpreter

		case approvals.KindMCPAction:
			mcpExec, okMCP := d.MCP.(MCPApprovedActionExecutor)
			if !okMCP || mcpExec == nil {
				writeError(w, http.StatusServiceUnavailable, "service_unavailable", "mcp executor unavailable")
				return
			}
			actualDigest, vErr := mcpExec.VerifyApprovedActionDigest(r.Context(), existing)
			if errors.Is(vErr, mcp.ErrVaultUnavailable) {
				writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
				return
			}
			if errors.Is(vErr, approvals.ErrPayloadModified) {
				writeError(w, http.StatusConflict, "payload_modified", "mcp action payload changed since request was submitted")
				return
			}
			if vErr != nil {
				writeApprovalInternalError(w, d, "verify mcp approval digest failed", vErr)
				return
			}
			expectedDigest = actualDigest
		}

		now := d.Approvals.clock()
		tx, err := d.Approvals.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeApprovalInternalError(w, d, "begin approve tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		approved, err := approvals.ApproveRequestTx(r.Context(), tx, reqID, identity.ID, note, expectedDigest, "", now)
		if err != nil {
			switch {
			case errors.Is(err, approvals.ErrNotFound):
				writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			case errors.Is(err, approvals.ErrSelfApprovalForbidden):
				writeError(w, http.StatusForbidden, "self_approval_forbidden", "requester cannot approve their own request")
			case errors.Is(err, approvals.ErrPayloadModified):
				writeError(w, http.StatusConflict, "payload_modified", "approved payload digest mismatch")
			case errors.Is(err, approvals.ErrNotPending):
				writeError(w, http.StatusConflict, "not_pending", "approval request is no longer pending")
			default:
				writeApprovalInternalError(w, d, "approve request tx failed", err)
			}
			return
		}

		if err := writeApprovalAuditTx(r.Context(), d.Approvals.Audit, tx, identity.ID, audit.ActionApprovalApproved, approved.ID, audit.OutcomeSuccess, map[string]any{
			"kind":              approved.Kind,
			"target_server_ids": approved.TargetServerIDs,
			"decision_note":     approved.DecisionNote,
		}, now); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		if err := tx.Commit(); err != nil {
			writeApprovalInternalError(w, d, "commit approve tx failed", err)
			return
		}

		// Trigger approved post-commit execution for runbook_exec or mcp_action.
		switch approved.Kind {
		case approvals.KindRunbookExec:
			actor := runbooks.Actor{
				ID:       *approved.RequesterUserID,
				Username: reqUsername,
				Role:     reqRole,
			}
			execCtx := auth.WithScopeFilter(r.Context(), reqScope)
			expScript := expectedScript
			expInterp := expectedInterpreter
			runDet, execErr := d.Runbooks.Execute(execCtx, actor, runbookExecID, runbooks.ExecuteRequest{
				ScopeType:           runbooks.ScopeCustom,
				ServerIDs:           approved.TargetServerIDs,
				ParameterValues:     runbookParams,
				ExpectedScript:      &expScript,
				ExpectedInterpreter: &expInterp,
			})
			if execErr != nil {
				if d.Log != nil {
					d.Log.Error("approved runbook execution failed", "approval_id", approved.ID, "runbook_id", runbookExecID, "error", execErr)
				}
				if updated, rErr := store.RecordExecutionOutcome(r.Context(), approved.ID, "", map[string]any{
					"status": "failed",
					"error":  secposture.SanitizeSingleLine(execErr.Error(), 240),
				}); rErr == nil {
					approved = updated
				}
			} else {
				refID := fmt.Sprintf("runbook_run:%d", runDet.Run.ID)
				if updated, rErr := store.RecordExecutionOutcome(r.Context(), approved.ID, refID, map[string]any{
					"status":       runDet.Run.Status,
					"run_id":       runDet.Run.ID,
					"target_count": runDet.Run.TargetCount,
				}); rErr == nil {
					approved = updated
				}
			}

		case approvals.KindMCPAction:
			if mcpExec, okMCP := d.MCP.(MCPApprovedActionExecutor); okMCP && mcpExec != nil {
				execReq := approved
				execReq.PayloadEnc = encPayload
				refID, execSummary, execErr := mcpExec.ExecuteApprovedAction(r.Context(), execReq)
				if execErr != nil {
					if d.Log != nil {
						d.Log.Error("approved mcp action execution failed", "approval_id", approved.ID, "error", execErr)
					}
					if updated, rErr := store.RecordExecutionOutcome(r.Context(), approved.ID, "", map[string]any{
						"status": "failed",
						"error":  secposture.SanitizeSingleLine(execErr.Error(), 240),
					}); rErr == nil {
						approved = updated
					}
				} else {
					if updated, rErr := store.RecordExecutionOutcome(r.Context(), approved.ID, refID, execSummary); rErr == nil {
						approved = updated
					}
				}
			}
		}

		writeJSON(w, http.StatusOK, approvalSingleResponse{Request: approved})
	}
}

func handleRejectRequest(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := d.Approvals.store()
		if store == nil || d.Approvals == nil || d.Approvals.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		if d.Approvals.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if identity.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "administrator role required")
			return
		}
		reqID, ok := parseID(w, r)
		if !ok {
			return
		}
		note, ok := decodeOptionalDecisionBody(w, r)
		if !ok {
			return
		}

		existing, err := store.GetRequest(r.Context(), reqID)
		if errors.Is(err, approvals.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}
		if err != nil {
			writeApprovalInternalError(w, d, "load approval request for reject failed", err)
			return
		}
		allowed, err := adminCanAccessApproval(r.Context(), d, existing)
		if err != nil {
			writeApprovalInternalError(w, d, "check approval scope failed", err)
			return
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}

		now := d.Approvals.clock()
		tx, err := d.Approvals.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeApprovalInternalError(w, d, "begin reject tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		rejected, err := approvals.RejectRequestTx(r.Context(), tx, reqID, identity.ID, note, now)
		if err != nil {
			switch {
			case errors.Is(err, approvals.ErrNotFound):
				writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			case errors.Is(err, approvals.ErrSelfApprovalForbidden):
				writeError(w, http.StatusForbidden, "self_approval_forbidden", "requester cannot decide their own request")
			case errors.Is(err, approvals.ErrNotPending):
				writeError(w, http.StatusConflict, "not_pending", "approval request is no longer pending")
			default:
				writeApprovalInternalError(w, d, "reject approval request failed", err)
			}
			return
		}

		if err := writeApprovalAuditTx(r.Context(), d.Approvals.Audit, tx, identity.ID, audit.ActionApprovalRejected, rejected.ID, audit.OutcomeSuccess, map[string]any{
			"kind":              rejected.Kind,
			"target_server_ids": rejected.TargetServerIDs,
			"decision_note":     rejected.DecisionNote,
		}, now); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		if err := tx.Commit(); err != nil {
			writeApprovalInternalError(w, d, "commit reject tx failed", err)
			return
		}

		writeJSON(w, http.StatusOK, approvalSingleResponse{Request: rejected})
	}
}

func handleCancelRequest(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Approvals == nil || d.Approvals.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		if d.Approvals.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		reqID, ok := parseID(w, r)
		if !ok {
			return
		}

		now := d.Approvals.clock()
		tx, err := d.Approvals.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeApprovalInternalError(w, d, "begin cancel tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		cancelled, err := approvals.CancelRequestTx(r.Context(), tx, reqID, identity.ID, now)
		if err != nil {
			switch {
			case errors.Is(err, approvals.ErrNotFound):
				writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			case errors.Is(err, approvals.ErrForbidden):
				writeError(w, http.StatusForbidden, "forbidden", "only the requester may cancel this request")
			case errors.Is(err, approvals.ErrNotPending):
				writeError(w, http.StatusConflict, "not_pending", "approval request is no longer pending")
			default:
				writeApprovalInternalError(w, d, "cancel approval request failed", err)
			}
			return
		}

		if err := writeApprovalAuditTx(r.Context(), d.Approvals.Audit, tx, identity.ID, audit.ActionApprovalCancelled, cancelled.ID, audit.OutcomeSuccess, map[string]any{
			"kind":              cancelled.Kind,
			"target_server_ids": cancelled.TargetServerIDs,
		}, now); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		if err := tx.Commit(); err != nil {
			writeApprovalInternalError(w, d, "commit cancel tx failed", err)
			return
		}

		writeJSON(w, http.StatusOK, approvalSingleResponse{Request: cancelled})
	}
}

func handleRevokeGrant(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		store := d.Approvals.store()
		if store == nil || d.Approvals == nil || d.Approvals.DB == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "approvals store unavailable")
			return
		}
		if d.Approvals.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if identity.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "administrator role required")
			return
		}
		reqID, ok := parseID(w, r)
		if !ok {
			return
		}
		note, ok := decodeOptionalDecisionBody(w, r)
		if !ok {
			return
		}

		existing, err := store.GetRequest(r.Context(), reqID)
		if errors.Is(err, approvals.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}
		if err != nil {
			writeApprovalInternalError(w, d, "load approval grant for revoke failed", err)
			return
		}
		allowed, err := adminCanAccessApproval(r.Context(), d, existing)
		if err != nil {
			writeApprovalInternalError(w, d, "check approval scope failed", err)
			return
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			return
		}

		now := d.Approvals.clock()
		tx, err := d.Approvals.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeApprovalInternalError(w, d, "begin revoke tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		revoked, err := approvals.RevokeGrantTx(r.Context(), tx, reqID, identity.ID, note, now)
		if err != nil {
			switch {
			case errors.Is(err, approvals.ErrNotFound):
				writeError(w, http.StatusNotFound, "not_found", "approval request not found")
			case errors.Is(err, approvals.ErrNotRevocable):
				writeError(w, http.StatusConflict, "not_revocable", "approval grant is not active or revocable")
			default:
				writeApprovalInternalError(w, d, "revoke approval grant failed", err)
			}
			return
		}

		if err := writeApprovalAuditTx(r.Context(), d.Approvals.Audit, tx, identity.ID, audit.ActionApprovalRevoked, revoked.ID, audit.OutcomeSuccess, map[string]any{
			"kind":              revoked.Kind,
			"target_server_ids": revoked.TargetServerIDs,
			"decision_note":     revoked.DecisionNote,
		}, now); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		if err := tx.Commit(); err != nil {
			writeApprovalInternalError(w, d, "commit revoke tx failed", err)
			return
		}

		// Disconnect live WebSSH sessions ONLY AFTER revocation & audit have committed.
		disconnected := 0
		if d.Approvals.Sessions != nil && revoked.RequesterUserID != nil {
			for _, sid := range revoked.TargetServerIDs {
				disconnected += d.Approvals.Sessions.RevokeUserServerSessions(*revoked.RequesterUserID, sid)
			}
		}

		writeJSON(w, http.StatusOK, approvalRevokeResponse{
			Request:              revoked,
			DisconnectedSessions: disconnected,
		})
	}
}

func parseRunbookApprovalSummary(summary map[string]any) (int64, map[string]string, bool) {
	if summary == nil {
		return 0, nil, false
	}
	var rbID int64
	switch v := summary["runbook_id"].(type) {
	case float64:
		rbID = int64(v)
	case int64:
		rbID = v
	case int:
		rbID = int64(v)
	}
	if rbID <= 0 {
		return 0, nil, false
	}
	params := map[string]string{}
	if rawParams, ok := summary["parameters"].(map[string]any); ok {
		for k, v := range rawParams {
			if s, ok := v.(string); ok {
				params[k] = s
			}
		}
	}
	return rbID, params, true
}

func loadLiveRequesterForRunbook(ctx context.Context, db *sql.DB, userID int64) (string, auth.Role, auth.AccessScopeFilter, bool, error) {
	var (
		username    string
		roleStr     string
		accessScope string
		disabledAt  sql.NullTime
	)
	err := db.QueryRowContext(ctx, sqlSelectRequesterUser, userID).Scan(&username, &roleStr, &accessScope, &disabledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", auth.AccessScopeFilter{}, false, nil
	}
	if err != nil {
		return "", "", auth.AccessScopeFilter{}, false, err
	}
	if disabledAt.Valid {
		return "", "", auth.AccessScopeFilter{}, false, nil
	}
	role := auth.Role(roleStr)
	if !authz.HasPermission(role, authz.RunbooksExecute) {
		return "", "", auth.AccessScopeFilter{}, false, nil
	}
	if role == auth.RoleAdmin || accessScope != auth.AccessScopeRestricted {
		return username, role, auth.AccessScopeFilter{Unrestricted: true}, true, nil
	}

	gRows, err := db.QueryContext(ctx, sqlSelectUserGroupIDs, userID)
	if err != nil {
		return "", "", auth.AccessScopeFilter{}, false, err
	}
	defer gRows.Close()
	var gIDs []int64
	for gRows.Next() {
		var gid int64
		if err := gRows.Scan(&gid); err != nil {
			return "", "", auth.AccessScopeFilter{}, false, err
		}
		gIDs = append(gIDs, gid)
	}
	if err := gRows.Err(); err != nil {
		return "", "", auth.AccessScopeFilter{}, false, err
	}

	tRows, err := db.QueryContext(ctx, sqlSelectUserTagIDs, userID)
	if err != nil {
		return "", "", auth.AccessScopeFilter{}, false, err
	}
	defer tRows.Close()
	var tIDs []int64
	for tRows.Next() {
		var tid int64
		if err := tRows.Scan(&tid); err != nil {
			return "", "", auth.AccessScopeFilter{}, false, err
		}
		tIDs = append(tIDs, tid)
	}
	if err := tRows.Err(); err != nil {
		return "", "", auth.AccessScopeFilter{}, false, err
	}

	return username, role, auth.AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     gIDs,
		TagIDs:       tIDs,
	}, true, nil
}

func newApprovalCorrelationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func writeApprovalAuditTx(
	ctx context.Context,
	auditStore ApprovalAuditWriter,
	tx *sql.Tx,
	actorID int64,
	action string,
	approvalID int64,
	outcome string,
	metadata map[string]any,
	at time.Time,
) error {
	if auditStore == nil {
		return errors.New("audit unavailable")
	}
	corr, err := newApprovalCorrelationID()
	if err != nil {
		return err
	}
	uid := actorID
	rid := approvalID
	return auditStore.InsertTx(ctx, tx, audit.Event{
		UserID:        &uid,
		Action:        action,
		ResourceType:  audit.ResourceTypeApprovalRequest,
		ResourceID:    &rid,
		Outcome:       outcome,
		CorrelationID: corr,
		Source:        audit.SourceWeb,
		Metadata:      metadata,
		CreatedAt:     at.UTC(),
	})
}

func writeApprovalInternalError(w http.ResponseWriter, d Deps, msg string, err error) {
	if d.Log != nil {
		d.Log.Error(msg, "error", err)
	}
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}
