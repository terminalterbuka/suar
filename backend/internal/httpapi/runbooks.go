package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/runbooks"
	"suar/internal/secposture"
)

// RunbooksService is the API-facing contract for fleet runbooks and
// parameterized bulk execution runs.
type RunbooksService interface {
	List(ctx context.Context) (runbooks.ListResponse, error)
	Get(ctx context.Context, id int64) (runbooks.Runbook, error)
	Create(ctx context.Context, actor runbooks.Actor, req runbooks.CreateRequest) (runbooks.Runbook, error)
	Update(ctx context.Context, actor runbooks.Actor, id int64, req runbooks.UpdateRequest) (runbooks.Runbook, error)
	Delete(ctx context.Context, actor runbooks.Actor, id int64) error
	Execute(ctx context.Context, actor runbooks.Actor, runbookID int64, req runbooks.ExecuteRequest) (runbooks.RunDetail, error)
	ListRuns(ctx context.Context, filter runbooks.RunListFilter) (runbooks.RunListPage, error)
	GetRun(ctx context.Context, runID int64) (runbooks.RunDetail, error)
	CancelRun(ctx context.Context, actor runbooks.Actor, runID int64) (runbooks.RunDetail, error)
	ListSchedules(ctx context.Context, filter runbooks.ScheduleListFilter) ([]runbooks.RunbookSchedule, error)
	GetSchedule(ctx context.Context, id int64) (runbooks.ScheduleDetail, error)
	CreateSchedule(ctx context.Context, actor runbooks.Actor, req runbooks.ScheduleCreateRequest) (runbooks.RunbookSchedule, error)
	UpdateSchedule(ctx context.Context, actor runbooks.Actor, id int64, req runbooks.ScheduleUpdateRequest) (runbooks.RunbookSchedule, error)
	DeleteSchedule(ctx context.Context, actor runbooks.Actor, id int64) error
	PreviewSchedule(ctx context.Context, req runbooks.SchedulePreviewRequest) (runbooks.SchedulePreviewResponse, error)
	RunNowSchedule(ctx context.Context, actor runbooks.Actor, id int64) (runbooks.RunDetail, error)
}

const maxRunbooksBody = 256 << 10

type updateRunbookRequest struct {
	Name             *string                  `json:"name"`
	Description      *string                  `json:"description"`
	Script           *string                  `json:"script"`
	Interpreter      *string                  `json:"interpreter"`
	TimeoutSeconds   *int                     `json:"timeoutSeconds"`
	MaxConcurrency   *int                     `json:"maxConcurrency"`
	DefaultScopeType *string                  `json:"defaultScopeType"`
	DefaultScopeID   optionalInt64            `json:"defaultScopeId"`
	Parameters       *[]runbooks.ParameterDef `json:"parameters"`
	MCPAllowed       *bool                    `json:"mcp_allowed"`
	RequireApproval  *bool                    `json:"require_approval"`
}

type runbookPreflighter interface {
	PreflightExecute(ctx context.Context, runbookID int64, req runbooks.ExecuteRequest) (runbooks.ExecutePreflight, error)
}

func registerRunbookRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.RunbooksRead, d.Auth, h)
	}
	execPerm := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.RunbooksExecute, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.RunbooksManage, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/runbooks", read(handleListRunbooks(d)))
	mux.HandleFunc("POST /api/v1/runbooks", manage(handleCreateRunbook(d)))
	mux.HandleFunc("GET /api/v1/runbooks/runs", read(handleListRunbookRuns(d)))
	mux.HandleFunc("GET /api/v1/runbooks/runs/{runId}", read(handleGetRunbookRun(d)))
	mux.HandleFunc("POST /api/v1/runbooks/runs/{runId}/cancel", execPerm(handleCancelRunbookRun(d)))
	mux.HandleFunc("GET /api/v1/runbooks/{id}", read(handleGetRunbook(d)))
	mux.HandleFunc("PATCH /api/v1/runbooks/{id}", manage(handleUpdateRunbook(d)))
	mux.HandleFunc("DELETE /api/v1/runbooks/{id}", manage(handleDeleteRunbook(d)))
	mux.HandleFunc("POST /api/v1/runbooks/{id}/execute", execPerm(handleExecuteRunbook(d)))

	mux.HandleFunc("GET /api/v1/runbook-schedules", read(handleListRunbookSchedules(d)))
	mux.HandleFunc("POST /api/v1/runbook-schedules", manage(handleCreateRunbookSchedule(d)))
	mux.HandleFunc("POST /api/v1/runbook-schedules/preview", read(handlePreviewRunbookSchedule(d)))
	mux.HandleFunc("GET /api/v1/runbook-schedules/{id}", read(handleGetRunbookSchedule(d)))
	mux.HandleFunc("PUT /api/v1/runbook-schedules/{id}", manage(handleUpdateRunbookSchedule(d)))
	mux.HandleFunc("PATCH /api/v1/runbook-schedules/{id}", manage(handleUpdateRunbookSchedule(d)))
	mux.HandleFunc("DELETE /api/v1/runbook-schedules/{id}", manage(handleDeleteRunbookSchedule(d)))
	mux.HandleFunc("POST /api/v1/runbook-schedules/{id}/run-now", execPerm(handleRunNowRunbookSchedule(d)))
}

func decodeRunbookJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRunbooksBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum size")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	return true
}

func parseRunbookPathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid "+name)
		return 0, false
	}
	return id, true
}

func runbookActor(w http.ResponseWriter, r *http.Request) (runbooks.Actor, bool) {
	identity, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return runbooks.Actor{}, false
	}
	return runbooks.Actor{ID: identity.ID, Username: identity.Username, Role: identity.Role}, true
}

func writeRunbooksError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, runbooks.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, runbooks.ErrApprovalRequired):
		writeError(w, http.StatusForbidden, "approval_required", "runbook execution requires human or JIT approval")
	case errors.Is(err, runbooks.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
	case errors.Is(err, runbooks.ErrPayloadModified):
		writeError(w, http.StatusConflict, "payload_modified", "runbook payload changed after approval")
	case errors.Is(err, runbooks.ErrAlreadyExists):
		writeError(w, http.StatusConflict, "already_exists", "runbook name already exists")
	case errors.Is(err, runbooks.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "runbook state conflict")
	case errors.Is(err, runbooks.ErrInvalidInput), errors.Is(err, runbooks.ErrInvalidReference):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request")
	case errors.Is(err, runbooks.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, runbooks.ErrShuttingDown):
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "server is shutting down")
	default:
		if log != nil {
			log.Error("runbooks service error", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func handleListRunbooks(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		res, err := d.Runbooks.List(r.Context())
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleGetRunbook(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		rb, err := d.Runbooks.Get(r.Context(), id)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, rb)
	}
}

func handleCreateRunbook(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req runbooks.CreateRequest
		if !decodeRunbookJSON(w, r, &req) {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		if req.MCPAllowed {
			id, hasID := IdentityFrom(r.Context())
			if !hasID || id.Role != auth.RoleAdmin {
				writeError(w, http.StatusForbidden, "forbidden", "only administrators may enable mcp_allowed on runbooks")
				return
			}
		}
		rb, err := d.Runbooks.Create(r.Context(), actor, req)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, rb)
	}
}

func handleUpdateRunbook(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		var req updateRunbookRequest
		if !decodeRunbookJSON(w, r, &req) {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		if req.MCPAllowed != nil {
			identity, hasID := IdentityFrom(r.Context())
			if !hasID || identity.Role != auth.RoleAdmin {
				writeError(w, http.StatusForbidden, "forbidden", "only administrators may modify mcp_allowed on runbooks")
				return
			}
		}
		rb, err := d.Runbooks.Update(r.Context(), actor, id, runbooks.UpdateRequest{
			Name:              req.Name,
			Description:       req.Description,
			Script:            req.Script,
			Interpreter:       req.Interpreter,
			TimeoutSeconds:    req.TimeoutSeconds,
			MaxConcurrency:    req.MaxConcurrency,
			DefaultScopeType:  req.DefaultScopeType,
			DefaultScopeIDSet: req.DefaultScopeID.Set,
			DefaultScopeID:    req.DefaultScopeID.Value,
			Parameters:        req.Parameters,
			MCPAllowed:        req.MCPAllowed,
			RequireApproval:   req.RequireApproval,
		})
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, rb)
	}
}

func handleDeleteRunbook(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		if err := d.Runbooks.Delete(r.Context(), actor, id); !writeRunbooksError(w, d.Log, err) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func handleExecuteRunbook(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		var req runbooks.ExecuteRequest
		if !decodeRunbookJSON(w, r, &req) {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		if d.Approvals != nil && d.Approvals.DB != nil {
			if preflighter, hasPreflight := d.Runbooks.(runbookPreflighter); hasPreflight {
				if queued := maybeQueueRunbookApproval(w, r, d, preflighter, actor, id, req); queued {
					return
				}
			}
		}
		run, err := d.Runbooks.Execute(r.Context(), actor, id, req)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, run)
	}
}

// maybeQueueRunbookApproval checks whether runbook execution requires HITL
// approval (via runbook.require_approval or target server JIT policy). When
// approval is required (or an error response is written), it returns true.
func maybeQueueRunbookApproval(
	w http.ResponseWriter,
	r *http.Request,
	d Deps,
	preflighter runbookPreflighter,
	actor runbooks.Actor,
	runbookID int64,
	req runbooks.ExecuteRequest,
) bool {
	store := d.Approvals.store()
	if store == nil {
		return false
	}
	identity, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return true
	}

	pre, err := preflighter.PreflightExecute(r.Context(), runbookID, req)
	if writeRunbooksError(w, d.Log, err) {
		return true
	}

	needsApproval := pre.Runbook.RequireApproval
	if !needsApproval {
		for _, tgt := range pre.Targets {
			pol := approvals.ServerJITPolicy{
				JITApprovalRequired:   tgt.JITApprovalRequired,
				JITMaxDurationMinutes: tgt.JITMaxDurationMinutes,
				JITEnforceForAdmins:   tgt.JITEnforceForAdmins,
			}
			if !approvals.RequiresJITForActor(pol, string(identity.Role)) {
				continue
			}
			hasGrant, _, gErr := store.HasActiveJITGrant(r.Context(), identity.ID, tgt.ServerID, approvals.CapabilityRunbook)
			if gErr != nil {
				writeApprovalInternalError(w, d, "check runbook jit grant failed", gErr)
				return true
			}
			if !hasGrant {
				needsApproval = true
				break
			}
		}
	}
	if !needsApproval {
		return false
	}

	if d.Approvals.Audit == nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return true
	}

	targetIDs := make([]int64, 0, len(pre.Targets))
	targetNames := make([]string, 0, len(pre.Targets))
	for _, tgt := range pre.Targets {
		targetIDs = append(targetIDs, tgt.ServerID)
		targetNames = append(targetNames, tgt.ServerName)
	}

	// Bind digest to the REAL execution parameters (never "[REDACTED]").
	realParams := pre.ExecEnv
	if realParams == nil {
		realParams = map[string]string{}
	}
	digest := approvals.ComputeRunbookDigest(pre.Runbook.ID, pre.Runbook.Script, targetIDs, realParams)

	hasSecretParam := false
	for _, p := range pre.Runbook.Parameters {
		if p.Secret {
			hasSecretParam = true
			break
		}
	}

	var payloadEnc string
	if d.Approvals.Cipher != nil && d.Approvals.Cipher.Available() {
		rawEnv, mErr := json.Marshal(realParams)
		if mErr != nil {
			writeApprovalInternalError(w, d, "marshal runbook approval params failed", mErr)
			return true
		}
		enc, eErr := d.Approvals.Cipher.Encrypt(rawEnv, approvals.PayloadAAD(approvals.KindRunbookExec, digest))
		if eErr != nil {
			writeApprovalInternalError(w, d, "encrypt runbook approval params failed", eErr)
			return true
		}
		payloadEnc = enc
	} else if hasSecretParam || len(realParams) > 0 {
		writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
		return true
	}

	reason := strings.TrimSpace(req.ApprovalReason)
	if reason == "" {
		reason = fmt.Sprintf("Runbook execution requested: %s", secposture.SanitizeSingleLine(pre.Runbook.Name, 120))
	} else {
		reason = secposture.SanitizeSingleLine(reason, approvals.MaxReasonLength)
	}
	if _, err := approvals.ValidateReason(reason); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return true
	}

	uid := actor.ID
	now := d.Approvals.clock()
	tx, err := d.Approvals.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeApprovalInternalError(w, d, "begin runbook approval tx failed", err)
		return true
	}
	defer func() { _ = tx.Rollback() }()

	created, err := approvals.CreateRequestTx(r.Context(), tx, approvals.CreateRequestInput{
		Kind:            approvals.KindRunbookExec,
		RequesterUserID: &uid,
		TargetServerIDs: targetIDs,
		Capabilities:    []string{approvals.CapabilityRunbook},
		Reason:          reason,
		PayloadDigest:   digest,
		PayloadEnc:      payloadEnc,
		PayloadSummary: map[string]any{
			"runbook_id":          pre.Runbook.ID,
			"runbook_name":        pre.Runbook.Name,
			"interpreter":         pre.Runbook.Interpreter,
			"scope_type":          pre.ScopeType,
			"scope_id":            pre.ScopeID,
			"target_server_names": targetNames,
			"parameters":          pre.RedactedParams,
			"requester_username":  actor.Username,
		},
	}, now)
	if err != nil {
		if errors.Is(err, approvals.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return true
		}
		writeApprovalInternalError(w, d, "create runbook approval request failed", err)
		return true
	}

	if err := writeApprovalAuditTx(r.Context(), d.Approvals.Audit, tx, uid, audit.ActionApprovalRequested, created.ID, audit.OutcomeSuccess, map[string]any{
		"kind":              created.Kind,
		"runbook_id":        pre.Runbook.ID,
		"runbook_name":      pre.Runbook.Name,
		"target_server_ids": targetIDs,
	}, now); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return true
	}

	if err := tx.Commit(); err != nil {
		writeApprovalInternalError(w, d, "commit runbook approval tx failed", err)
		return true
	}

	PublishApprovalNotification(r.Context(), d, created)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":   "pending_approval",
		"approval": created,
	})
	return true
}

var runQueryParams = map[string]struct{}{
	"page": {}, "pageSize": {}, "status": {}, "runbookId": {}, "scheduleId": {},
}

func parseRunListFilter(r *http.Request) (runbooks.RunListFilter, error) {
	values := r.URL.Query()
	for name := range values {
		if _, ok := runQueryParams[name]; ok && len(values[name]) != 1 {
			return runbooks.RunListFilter{}, runbooks.ErrInvalidInput
		}
	}

	f := runbooks.RunListFilter{
		Status: values.Get("status"),
	}
	if raw := values.Get("page"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > runbooks.MaxRunPage {
			return runbooks.RunListFilter{}, runbooks.ErrInvalidInput
		}
		f.Page = v
	}
	if raw := values.Get("pageSize"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > runbooks.MaxRunPageSize {
			return runbooks.RunListFilter{}, runbooks.ErrInvalidInput
		}
		f.PageSize = v
	}
	if raw := values.Get("runbookId"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return runbooks.RunListFilter{}, runbooks.ErrInvalidInput
		}
		f.RunbookID = v
	}
	if raw := values.Get("scheduleId"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return runbooks.RunListFilter{}, runbooks.ErrInvalidInput
		}
		f.ScheduleID = v
	}

	f = runbooks.NormalizeRunListFilter(f)
	if err := runbooks.ValidateRunListFilter(f); err != nil {
		return runbooks.RunListFilter{}, err
	}
	return f, nil
}

func handleListRunbookRuns(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter, err := parseRunListFilter(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		page, err := d.Runbooks.ListRuns(r.Context(), filter)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, page)
	}
}

func handleGetRunbookRun(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		runID, ok := parseRunbookPathID(w, r, "runId")
		if !ok {
			return
		}
		det, err := d.Runbooks.GetRun(r.Context(), runID)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, det)
	}
}

func handleCancelRunbookRun(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		runID, ok := parseRunbookPathID(w, r, "runId")
		if !ok {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		run, err := d.Runbooks.CancelRun(r.Context(), actor, runID)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, run)
	}
}

type updateRunbookScheduleRequest struct {
	Name            *string            `json:"name"`
	RunbookID       *int64             `json:"runbookId"`
	Enabled         *bool              `json:"enabled"`
	ScheduleType    *string            `json:"scheduleType"`
	CronExpr        optionalString     `json:"cronExpr"`
	RunAt           optionalTime       `json:"runAt"`
	Timezone        *string            `json:"timezone"`
	ScopeMode       *string            `json:"scopeMode"`
	ScopeType       *string            `json:"scopeType"`
	ScopeID         optionalInt64      `json:"scopeId"`
	ServerIDs       *[]int64           `json:"serverIds"`
	ParameterValues *map[string]string `json:"parameterValues"`
	OverlapPolicy   *string            `json:"overlapPolicy"`
	MisfirePolicy   *string            `json:"misfirePolicy"`
	TimeoutSeconds  *int               `json:"timeoutSeconds"`
}

func handleListRunbookSchedules(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var filter runbooks.ScheduleListFilter
		if raw := q.Get("runbookId"); raw != "" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || v <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid runbookId")
				return
			}
			filter.RunbookID = v
		}
		if raw := q.Get("enabled"); raw != "" {
			v, err := strconv.ParseBool(raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid enabled parameter")
				return
			}
			filter.Enabled = &v
		}
		items, err := d.Runbooks.ListSchedules(r.Context(), filter)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleGetRunbookSchedule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		det, err := d.Runbooks.GetSchedule(r.Context(), id)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, det)
	}
}

func handleCreateRunbookSchedule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req runbooks.ScheduleCreateRequest
		if !decodeRunbookJSON(w, r, &req) {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		sc, err := d.Runbooks.CreateSchedule(r.Context(), actor, req)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, sc)
	}
}

func handleUpdateRunbookSchedule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		var body updateRunbookScheduleRequest
		if !decodeRunbookJSON(w, r, &body) {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		req := runbooks.ScheduleUpdateRequest{
			Name:            body.Name,
			RunbookID:       body.RunbookID,
			Enabled:         body.Enabled,
			ScheduleType:    body.ScheduleType,
			CronExprSet:     body.CronExpr.Set,
			CronExpr:        body.CronExpr.Value,
			RunAtSet:        body.RunAt.Set,
			RunAt:           body.RunAt.Value,
			Timezone:        body.Timezone,
			ScopeMode:       body.ScopeMode,
			ScopeType:       body.ScopeType,
			ScopeIDSet:      body.ScopeID.Set,
			ScopeID:         body.ScopeID.Value,
			ServerIDs:       body.ServerIDs,
			ParameterValues: body.ParameterValues,
			OverlapPolicy:   body.OverlapPolicy,
			MisfirePolicy:   body.MisfirePolicy,
			TimeoutSeconds:  body.TimeoutSeconds,
		}
		sc, err := d.Runbooks.UpdateSchedule(r.Context(), actor, id, req)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, sc)
	}
}

func handleDeleteRunbookSchedule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		if err := d.Runbooks.DeleteSchedule(r.Context(), actor, id); writeRunbooksError(w, d.Log, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func handlePreviewRunbookSchedule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req runbooks.SchedulePreviewRequest
		if !decodeRunbookJSON(w, r, &req) {
			return
		}
		resp, err := d.Runbooks.PreviewSchedule(r.Context(), req)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleRunNowRunbookSchedule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRunbookPathID(w, r, "id")
		if !ok {
			return
		}
		actor, ok := runbookActor(w, r)
		if !ok {
			return
		}
		if d.Approvals != nil && d.Approvals.DB != nil {
			if preflighter, hasPreflight := d.Runbooks.(runbookPreflighter); hasPreflight {
				det, err := d.Runbooks.GetSchedule(r.Context(), id)
				if writeRunbooksError(w, d.Log, err) {
					return
				}
				execReq := runbooks.ExecuteRequest{
					ScopeType:       det.Schedule.ScopeType,
					ScopeID:         det.Schedule.ScopeID,
					ServerIDs:       det.Schedule.ServerIDs,
					ParameterValues: det.Schedule.ParameterValues,
				}
				if det.Schedule.ScopeMode == runbooks.ScopeModeInherit {
					rb, rbErr := d.Runbooks.Get(r.Context(), det.Schedule.RunbookID)
					if writeRunbooksError(w, d.Log, rbErr) {
						return
					}
					execReq.ScopeType = rb.DefaultScopeType
					execReq.ScopeID = rb.DefaultScopeID
					execReq.ServerIDs = nil
				}
				if queued := maybeQueueRunbookApproval(w, r, d, preflighter, actor, det.Schedule.RunbookID, execReq); queued {
					return
				}
			}
		}
		det, err := d.Runbooks.RunNowSchedule(r.Context(), actor, id)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		status := http.StatusAccepted
		if det.Run.Status == runbooks.RunStatusSkippedOverlap {
			status = http.StatusOK
		}
		writeJSON(w, status, det)
	}
}
