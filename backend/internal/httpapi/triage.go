package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"suar/internal/authz"
	"suar/internal/server"
	"suar/internal/triage"
)

const maxTriageBody = 16 << 10

// TriageService is the application contract consumed by the diagnostics triage
// HTTP endpoints.
type TriageService interface {
	ListChecks() []triage.CheckDescriptor
	RunServerTriage(ctx context.Context, actorID *int64, serverID int64, triggerSource string, scheduleID *int64, req triage.RunServerRequest) (triage.TriageRun, error)
	ListServerRuns(ctx context.Context, serverID int64, limit, offset int) (triage.RunListPage, error)
	GetServerRun(ctx context.Context, serverID, runID int64) (triage.TriageRun, error)

	ListSchedules(ctx context.Context) ([]triage.TriageSchedule, error)
	CreateSchedule(ctx context.Context, actorID *int64, in triage.CreateScheduleInput) (triage.TriageSchedule, error)
	UpdateSchedule(ctx context.Context, actorID *int64, id int64, in triage.UpdateScheduleInput) (triage.TriageSchedule, error)
	DeleteSchedule(ctx context.Context, actorID *int64, id int64) error
	RunScheduleNow(ctx context.Context, actorID *int64, scheduleID int64) (triage.ScheduleExecutionResult, error)
}

func registerTriageRoutes(mux *http.ServeMux, d Deps) {
	if d.Triage == nil {
		return
	}
	registerTriageRoutesWithService(mux, d, d.Triage)
}

func registerTriageRoutesWithService(mux *http.ServeMux, d Deps, svc TriageService) {
	if svc == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/triage/checks",
		requirePermission(authz.ServersRead, d.Auth, handleTriageListChecks(svc)))
	mux.HandleFunc("POST /api/v1/servers/{id}/triage/run",
		requirePermission(authz.MonitoringRefresh, d.Auth, handleTriageRunServer(d, svc)))
	mux.HandleFunc("GET /api/v1/servers/{id}/triage/runs",
		requirePermission(authz.ServersRead, d.Auth, handleTriageListServerRuns(d, svc)))
	mux.HandleFunc("GET /api/v1/servers/{id}/triage/runs/{runId}",
		requirePermission(authz.ServersRead, d.Auth, handleTriageGetServerRun(d, svc)))

	mux.HandleFunc("GET /api/v1/triage/schedules",
		requirePermission(authz.AlertsRead, d.Auth, handleTriageListSchedules(d, svc)))
	mux.HandleFunc("POST /api/v1/triage/schedules",
		requirePermission(authz.AlertsManage, d.Auth, handleTriageCreateSchedule(d, svc)))
	mux.HandleFunc("PUT /api/v1/triage/schedules/{id}",
		requirePermission(authz.AlertsManage, d.Auth, handleTriageUpdateSchedule(d, svc)))
	mux.HandleFunc("DELETE /api/v1/triage/schedules/{id}",
		requirePermission(authz.AlertsManage, d.Auth, handleTriageDeleteSchedule(d, svc)))
	mux.HandleFunc("POST /api/v1/triage/schedules/{id}/run",
		requirePermission(authz.AlertsManage, d.Auth, handleTriageRunSchedule(d, svc)))
}

func parseTriagePathID(w http.ResponseWriter, r *http.Request, param, code, msg string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(param), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, code, msg)
		return 0, false
	}
	return id, true
}

func decodeOptionalTriageRunBody(w http.ResponseWriter, r *http.Request, dst *triage.RunServerRequest) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTriageBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum size")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return true
	}
	if bytes.Equal(trimmed, []byte("null")) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	return true
}

func parseTriagePagination(r *http.Request) (limit, offset int, err error) {
	limit = 20
	offset = 0
	q := r.URL.Query()
	if raw := q.Get("limit"); raw != "" {
		v, convErr := strconv.Atoi(raw)
		if convErr != nil || v < 1 || v > 100 {
			return 0, 0, errors.New("limit must be between 1 and 100")
		}
		limit = v
	}
	if raw := q.Get("offset"); raw != "" {
		v, convErr := strconv.Atoi(raw)
		if convErr != nil || v < 0 {
			return 0, 0, errors.New("offset must be >= 0")
		}
		offset = v
	}
	return limit, offset, nil
}

func writeTriageError(w http.ResponseWriter, d Deps, serverID int64, err error) {
	var sshErr *server.SSHFailure
	switch {
	case errors.Is(err, triage.ErrInvalidInput), errors.Is(err, triage.ErrInvalidReference):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, triage.ErrDuplicateName):
		writeError(w, http.StatusConflict, "already_exists", "schedule name already exists")
	case errors.Is(err, triage.ErrNotFound), errors.Is(err, server.ErrNoServer):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, triage.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, server.ErrHostKeyUntrusted):
		writeError(w, http.StatusConflict, "host_key_untrusted",
			"server host key is not trusted; run a scan and approve it first")
	case errors.Is(err, server.ErrCredentialMissing):
		writeError(w, http.StatusConflict, "credential_missing",
			"server credential is not configured")
	case errors.Is(err, server.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "vault_unavailable",
			"credential encryption key not available")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH triage command timed out")
	case errors.As(err, &sshErr):
		switch sshErr.Reason {
		case server.ReasonHostKeyUntrusted, server.ReasonHostKeyChanged:
			writeError(w, http.StatusConflict, "host_key_untrusted",
				"server host key is not trusted; run a scan and approve it first")
		case server.ReasonCredentialMissing:
			writeError(w, http.StatusConflict, "credential_missing",
				"server credential is not configured")
		case server.ReasonSSHTimeout, server.ReasonConnectionTimeout:
			writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH triage command timed out")
		default:
			writeError(w, http.StatusBadGateway, "ssh_error", "SSH triage command failed")
		}
	default:
		if d.Log != nil {
			d.Log.Error("triage request failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func handleTriageListChecks(svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		checks := svc.ListChecks()
		if checks == nil {
			checks = []triage.CheckDescriptor{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"checks": checks})
	}
}

func handleTriageRunServer(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseTriagePathID(w, r, "id", "invalid_id", "invalid server id")
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req triage.RunServerRequest
		if !decodeOptionalTriageRunBody(w, r, &req) {
			return
		}
		run, err := svc.RunServerTriage(r.Context(), &identity.ID, id, triage.TriggerManual, nil, req)
		if err != nil {
			writeTriageError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, run)
	}
}

func handleTriageListServerRuns(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseTriagePathID(w, r, "id", "invalid_id", "invalid server id")
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		limit, offset, err := parseTriagePagination(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		page, err := svc.ListServerRuns(r.Context(), id, limit, offset)
		if err != nil {
			writeTriageError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
	}
}

func handleTriageGetServerRun(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseTriagePathID(w, r, "id", "invalid_id", "invalid server id")
		if !ok {
			return
		}
		runID, ok := parseTriagePathID(w, r, "runId", "invalid_request", "invalid run id")
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		run, err := svc.GetServerRun(r.Context(), id, runID)
		if err != nil {
			writeTriageError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, run)
	}
}

type updateScheduleRequest struct {
	Name         *string       `json:"name"`
	Enabled      *bool         `json:"enabled"`
	ScopeType    *string       `json:"scopeType"`
	ScopeID      optionalInt64 `json:"scopeId"`
	Checks       *[]string     `json:"checks"`
	RunTimes     *[]string     `json:"runTimes"`
	Timezone     *string       `json:"timezone"`
	WindowHours  *int          `json:"windowHours"`
	DeliveryMode *string       `json:"deliveryMode"`
	ChannelIDs   *[]int64      `json:"channelIds"`
}

func handleTriageListSchedules(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		schedules, err := svc.ListSchedules(r.Context())
		if err != nil {
			writeTriageError(w, d, 0, err)
			return
		}
		if schedules == nil {
			schedules = []triage.TriageSchedule{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedules": schedules})
	}
}

func handleTriageCreateSchedule(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req triage.CreateScheduleInput
		if !decodeBody(w, r, maxTriageBody, &req) {
			return
		}
		sched, err := svc.CreateSchedule(r.Context(), &identity.ID, req)
		if err != nil {
			writeTriageError(w, d, 0, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"schedule": sched})
	}
}

func handleTriageUpdateSchedule(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseTriagePathID(w, r, "id", "invalid_id", "invalid schedule id")
		if !ok {
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req updateScheduleRequest
		if !decodeBody(w, r, maxTriageBody, &req) {
			return
		}
		sched, err := svc.UpdateSchedule(r.Context(), &identity.ID, id, triage.UpdateScheduleInput{
			Name:         req.Name,
			Enabled:      req.Enabled,
			ScopeType:    req.ScopeType,
			ScopeIDSet:   req.ScopeID.Set,
			ScopeID:      req.ScopeID.Value,
			Checks:       req.Checks,
			RunTimes:     req.RunTimes,
			Timezone:     req.Timezone,
			WindowHours:  req.WindowHours,
			DeliveryMode: req.DeliveryMode,
			ChannelIDs:   req.ChannelIDs,
		})
		if err != nil {
			writeTriageError(w, d, 0, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedule": sched})
	}
}

func handleTriageDeleteSchedule(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseTriagePathID(w, r, "id", "invalid_id", "invalid schedule id")
		if !ok {
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if err := svc.DeleteSchedule(r.Context(), &identity.ID, id); err != nil {
			writeTriageError(w, d, 0, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func handleTriageRunSchedule(d Deps, svc TriageService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseTriagePathID(w, r, "id", "invalid_id", "invalid schedule id")
		if !ok {
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		result, err := svc.RunScheduleNow(r.Context(), &identity.ID, id)
		if err != nil {
			writeTriageError(w, d, 0, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}
