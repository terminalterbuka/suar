package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"suar/internal/authz"
	"suar/internal/runtime"
	"suar/internal/server"
)

const maxRuntimeActionBody = 16 << 10

// RuntimeService is the application service consumed by the runtime inspector
// and control endpoints.
type RuntimeService interface {
	Overview(ctx context.Context, serverID int64) (runtime.Overview, error)
	ControlService(ctx context.Context, userID, serverID int64, req runtime.ServiceActionRequest) (runtime.ServiceActionResult, error)
	ControlContainer(ctx context.Context, userID, serverID int64, req runtime.ContainerActionRequest) (runtime.ContainerActionResult, error)
	ContainerLogs(ctx context.Context, userID, serverID int64, rt, container string, tail int) (runtime.ContainerLogsResult, error)
}

func registerRuntimeRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/servers/{id}/runtime/overview",
		requirePermission(authz.ServersRead, d.Auth, handleRuntimeOverview(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/runtime/services/action",
		requirePermission(authz.RuntimeManage, d.Auth, handleRuntimeServiceAction(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/runtime/containers/action",
		requirePermission(authz.RuntimeManage, d.Auth, handleRuntimeContainerAction(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/runtime/containers/{runtime}/{container}/logs",
		requirePermission(authz.LogsRead, d.Auth, handleRuntimeContainerLogs(d)))
}

func parseRuntimeServerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid server id")
		return 0, false
	}
	return id, true
}

func decodeRuntimeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRuntimeActionBody)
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

func writeRuntimeError(w http.ResponseWriter, d Deps, serverID int64, err error) {
	var sshErr *server.SSHFailure
	var actErr *runtime.ActionError
	switch {
	case errors.Is(err, runtime.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid runtime request")
	case errors.As(err, &actErr):
		writeError(w, http.StatusUnprocessableEntity, "action_failed", actErr.Error())
	case errors.Is(err, runtime.ErrActionFailed):
		writeError(w, http.StatusUnprocessableEntity, "action_failed", "runtime action failed")
	case errors.Is(err, runtime.ErrAuditFailed):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, server.ErrNoServer):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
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
		writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH runtime command timed out")
	case errors.As(err, &sshErr):
		switch sshErr.Reason {
		case server.ReasonHostKeyUntrusted, server.ReasonHostKeyChanged:
			writeError(w, http.StatusConflict, "host_key_untrusted",
				"server host key is not trusted; run a scan and approve it first")
		case server.ReasonCredentialMissing:
			writeError(w, http.StatusConflict, "credential_missing",
				"server credential is not configured")
		case server.ReasonSSHTimeout, server.ReasonConnectionTimeout:
			writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH runtime command timed out")
		default:
			writeError(w, http.StatusBadGateway, "ssh_error", "SSH runtime command failed")
		}
	default:
		if d.Log != nil {
			d.Log.Error("runtime request failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func handleRuntimeOverview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRuntimeServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		res, err := d.Runtime.Overview(r.Context(), id)
		if err != nil {
			writeRuntimeError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleRuntimeServiceAction(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRuntimeServerID(w, r)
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
		var req runtime.ServiceActionRequest
		if !decodeRuntimeJSON(w, r, &req) {
			return
		}
		res, err := d.Runtime.ControlService(r.Context(), identity.ID, id, req)
		if err != nil {
			writeRuntimeError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleRuntimeContainerAction(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRuntimeServerID(w, r)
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
		var req runtime.ContainerActionRequest
		if !decodeRuntimeJSON(w, r, &req) {
			return
		}
		res, err := d.Runtime.ControlContainer(r.Context(), identity.ID, id, req)
		if err != nil {
			writeRuntimeError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleRuntimeContainerLogs(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRuntimeServerID(w, r)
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
		tail, err := runtime.ValidateTail(r.URL.Query().Get("tail"))
		if err != nil {
			writeRuntimeError(w, d, id, err)
			return
		}
		rt := r.PathValue("runtime")
		container := r.PathValue("container")
		res, err := d.Runtime.ContainerLogs(r.Context(), identity.ID, id, rt, container, tail)
		if err != nil {
			writeRuntimeError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}
