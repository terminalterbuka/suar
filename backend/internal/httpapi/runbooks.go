package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"suar/internal/authz"
	"suar/internal/runbooks"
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
	return runbooks.Actor{ID: identity.ID, Username: identity.Username}, true
}

func writeRunbooksError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, runbooks.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, runbooks.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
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
		run, err := d.Runbooks.Execute(r.Context(), actor, id, req)
		if writeRunbooksError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusAccepted, run)
	}
}

var runQueryParams = map[string]struct{}{
	"page": {}, "pageSize": {}, "status": {}, "runbookId": {},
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
