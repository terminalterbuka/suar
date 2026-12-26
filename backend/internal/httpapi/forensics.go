package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/forensics"
)

const maxPostmortemBody = 64 << 10

// ForensicsService is the HTTP-layer contract for alert events, auto-forensics
// snapshots, and incident postmortems.
type ForensicsService interface {
	GetEvent(ctx context.Context, eventID int64) (forensics.AlertEvent, error)
	ListEvents(ctx context.Context, serverIDs []int64, limit int) ([]forensics.AlertEvent, error)
	GetSnapshotByEventID(ctx context.Context, eventID int64) (forensics.Snapshot, error)
	GetPostmortemByEventID(ctx context.Context, eventID int64) (forensics.Postmortem, error)
	UpsertPostmortem(ctx context.Context, eventID, serverID int64, actorID *int64, in forensics.UpsertPostmortemInput) (forensics.Postmortem, error)
}

// ForensicsDeps bundles the forensics service and DB handle for scoped event queries.
type ForensicsDeps struct {
	Service ForensicsService
	DB      *sql.DB
}

type upsertPostmortemRequest struct {
	Status      string `json:"status"`
	Summary     string `json:"summary"`
	RootCause   string `json:"root_cause"`
	Impact      string `json:"impact"`
	Remediation string `json:"remediation"`
	Notes       string `json:"notes"`
}

func registerForensicsRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsManage, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/alerts/events", read(handleListAlertEvents(d)))
	mux.HandleFunc("GET /api/v1/alerts/events/{id}/forensics", read(handleGetEventForensics(d)))
	mux.HandleFunc("GET /api/v1/alerts/events/{id}/postmortem", read(handleGetEventPostmortem(d)))
	mux.HandleFunc("PUT /api/v1/alerts/events/{id}/postmortem", manage(handleUpsertEventPostmortem(d)))
	mux.HandleFunc("GET /api/v1/alerts/events/{id}/postmortem/export", read(handleExportEventPostmortem(d)))
}

func writeForensicsError(w http.ResponseWriter, d Deps, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, forensics.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, forensics.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "incident event not found")
	case errors.Is(err, forensics.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	default:
		if d.Log != nil {
			d.Log.Error("forensics operation failed", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

// loadScopedAlertEvent fetches eventID and enforces caller AccessScope on its
// server_id, returning uniform 404 Not Found on missing or out-of-scope events.
func loadScopedAlertEvent(w http.ResponseWriter, r *http.Request, d Deps, eventID int64) (forensics.AlertEvent, bool) {
	ev, err := d.Forensics.Service.GetEvent(r.Context(), eventID)
	if writeForensicsError(w, d, err) {
		return forensics.AlertEvent{}, false
	}
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return ev, true
	}
	if filter.IsEmpty() || d.ScopeChecker == nil {
		writeError(w, http.StatusNotFound, "not_found", "incident event not found")
		return forensics.AlertEvent{}, false
	}
	allowed, scopeErr := d.ScopeChecker.CanAccessServer(r.Context(), filter, ev.ServerID)
	if scopeErr != nil {
		if d.Log != nil {
			d.Log.Error("alert event scope check failed", "event_id", eventID, "server_id", ev.ServerID, "error", scopeErr)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return forensics.AlertEvent{}, false
	}
	if !allowed {
		writeError(w, http.StatusNotFound, "not_found", "incident event not found")
		return forensics.AlertEvent{}, false
	}
	return ev, true
}

func handleListAlertEvents(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if raw := r.URL.Query().Get("limit"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 200 {
				writeError(w, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
				return
			}
			limit = v
		}

		var filterServerIDs []int64
		filter := auth.ScopeFilterFrom(r.Context())
		if !filter.Unrestricted {
			if filter.IsEmpty() || d.Forensics.DB == nil {
				writeJSON(w, http.StatusOK, map[string]any{"events": []forensics.AlertEvent{}})
				return
			}
			ids, err := listScopedServerIDs(r.Context(), d.Forensics.DB, filter)
			if err != nil {
				if d.Log != nil {
					d.Log.Error("list scoped server ids failed", "error", err)
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			filterServerIDs = ids
		}

		if rawSrv := r.URL.Query().Get("serverId"); rawSrv != "" {
			sid, err := strconv.ParseInt(rawSrv, 10, 64)
			if err != nil || sid <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid serverId")
				return
			}
			if !filter.Unrestricted {
				allowed := false
				for _, id := range filterServerIDs {
					if id == sid {
						allowed = true
						break
					}
				}
				if !allowed {
					writeJSON(w, http.StatusOK, map[string]any{"events": []forensics.AlertEvent{}})
					return
				}
			}
			filterServerIDs = []int64{sid}
		}

		events, err := d.Forensics.Service.ListEvents(r.Context(), filterServerIDs, limit)
		if writeForensicsError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	}
}

func handleGetEventForensics(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		if _, ok := loadScopedAlertEvent(w, r, d, id); !ok {
			return
		}
		snap, err := d.Forensics.Service.GetSnapshotByEventID(r.Context(), id)
		if errors.Is(err, forensics.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"snapshot": nil})
			return
		}
		if writeForensicsError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshot": snap})
	}
}

func handleGetEventPostmortem(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		ev, ok := loadScopedAlertEvent(w, r, d, id)
		if !ok {
			return
		}

		var pmPtr *forensics.Postmortem
		pm, err := d.Forensics.Service.GetPostmortemByEventID(r.Context(), id)
		if err == nil {
			pmPtr = &pm
		} else if !errors.Is(err, forensics.ErrNotFound) {
			writeForensicsError(w, d, err)
			return
		}

		var snapPtr *forensics.Snapshot
		snap, err := d.Forensics.Service.GetSnapshotByEventID(r.Context(), id)
		if err == nil {
			snapPtr = &snap
		} else if !errors.Is(err, forensics.ErrNotFound) {
			writeForensicsError(w, d, err)
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"event":      ev,
			"postmortem": pmPtr,
			"snapshot":   snapPtr,
		})
	}
}

func handleUpsertEventPostmortem(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		var req upsertPostmortemRequest
		if !decodeBody(w, r, maxPostmortemBody, &req) {
			return
		}
		ev, ok := loadScopedAlertEvent(w, r, d, id)
		if !ok {
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		pm, err := d.Forensics.Service.UpsertPostmortem(r.Context(), ev.ID, ev.ServerID, actorID, forensics.UpsertPostmortemInput{
			Status:      req.Status,
			Summary:     req.Summary,
			RootCause:   req.RootCause,
			Impact:      req.Impact,
			Remediation: req.Remediation,
			Notes:       req.Notes,
		})
		if writeForensicsError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"postmortem": pm})
	}
}

func handleExportEventPostmortem(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		ev, ok := loadScopedAlertEvent(w, r, d, id)
		if !ok {
			return
		}

		var pmPtr *forensics.Postmortem
		pm, err := d.Forensics.Service.GetPostmortemByEventID(r.Context(), id)
		if err == nil {
			pmPtr = &pm
		} else if !errors.Is(err, forensics.ErrNotFound) {
			writeForensicsError(w, d, err)
			return
		}

		var snapPtr *forensics.Snapshot
		snap, err := d.Forensics.Service.GetSnapshotByEventID(r.Context(), id)
		if err == nil {
			snapPtr = &snap
		} else if !errors.Is(err, forensics.ErrNotFound) {
			writeForensicsError(w, d, err)
			return
		}

		md := forensics.RenderPostmortemMarkdown(ev, pmPtr, snapPtr)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="suar-incident-%d-postmortem.md"`, ev.ID))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(md))
	}
}
