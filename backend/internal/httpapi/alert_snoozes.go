package httpapi

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"suar/internal/alerts"
	"suar/internal/auth"
)

type createSnoozeRequest struct {
	ScopeType       string `json:"scopeType"`
	TargetID        int64  `json:"targetId"`
	DurationMinutes *int   `json:"durationMinutes"`
	Reason          string `json:"reason"`
}

func handleListAlertSnoozes(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter := auth.ScopeFilterFrom(r.Context())
		list, err := d.Alerts.ListActiveSnoozes(r.Context(), filter)
		if err != nil {
			d.Log.Error("list alert snoozes failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "unable to list alert snoozes")
			return
		}
		if !filter.Unrestricted {
			filtered := make([]alerts.AlertSnooze, 0, len(list))
			for _, z := range list {
				if z.ScopeType == alerts.SnoozeScopeServer {
					if d.ScopeChecker != nil {
						ok, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, z.TargetID)
						if err == nil && ok {
							filtered = append(filtered, z)
						}
					}
				} else if z.ScopeType == alerts.SnoozeScopeGroup {
					if slices.Contains(filter.GroupIDs, z.TargetID) {
						filtered = append(filtered, z)
					}
				}
			}
			list = filtered
		}
		writeJSON(w, http.StatusOK, map[string]any{"snoozes": list})
	}
}

func handleCreateAlertSnooze(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createSnoozeRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		scopeType := strings.ToLower(strings.TrimSpace(req.ScopeType))
		filter := auth.ScopeFilterFrom(r.Context())
		switch scopeType {
		case alerts.SnoozeScopeServer:
			if req.TargetID <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "targetId must be positive")
				return
			}
			if !filter.Unrestricted {
				if filter.IsEmpty() || d.ScopeChecker == nil {
					writeError(w, http.StatusNotFound, "not_found", "target not found")
					return
				}
				allowed, scopeErr := d.ScopeChecker.CanAccessServer(r.Context(), filter, req.TargetID)
				if scopeErr != nil {
					if d.Log != nil {
						d.Log.Error("alert snooze scope check failed", "server_id", req.TargetID, "error", scopeErr)
					}
					writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				if !allowed {
					writeError(w, http.StatusNotFound, "not_found", "target not found")
					return
				}
			}
		case alerts.SnoozeScopeGroup:
			if req.TargetID <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "targetId must be positive")
				return
			}
			if !filter.Unrestricted && !filter.HasGroup(req.TargetID) {
				writeError(w, http.StatusNotFound, "not_found", "target not found")
				return
			}
		case "global", "all":
			if !filter.Unrestricted {
				writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_request", "scopeType must be server or group")
			return
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "scopeType must be server or group")
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		created, err := d.Alerts.CreateSnooze(r.Context(), alerts.CreateSnoozeInput{
			ScopeType:       scopeType,
			TargetID:        req.TargetID,
			DurationMinutes: req.DurationMinutes,
			Reason:          req.Reason,
			CreatedBy:       actorID,
		})
		if errors.Is(err, alerts.ErrInvalidSnooze) {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if errors.Is(err, alerts.ErrSnoozeNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "target not found")
			return
		}
		if err != nil {
			d.Log.Error("create alert snooze failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "unable to create alert snooze")
			return
		}
		writeJSON(w, http.StatusCreated, created)
	}
}

func handleClearAlertSnooze(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		existing, err := d.Alerts.GetSnooze(r.Context(), id)
		if errors.Is(err, alerts.ErrSnoozeNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "alert snooze not found")
			return
		}
		if err != nil {
			d.Log.Error("get alert snooze failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "unable to load alert snooze")
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !filter.Unrestricted {
			if existing.ScopeType == alerts.SnoozeScopeServer {
				if filter.IsEmpty() || d.ScopeChecker == nil {
					writeError(w, http.StatusNotFound, "not_found", "alert snooze not found")
					return
				}
				allowed, scopeErr := d.ScopeChecker.CanAccessServer(r.Context(), filter, existing.TargetID)
				if scopeErr != nil {
					d.Log.Error("alert snooze scope check failed", "server_id", existing.TargetID, "error", scopeErr)
					writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				if !allowed {
					writeError(w, http.StatusNotFound, "not_found", "alert snooze not found")
					return
				}
			} else if existing.ScopeType == alerts.SnoozeScopeGroup {
				if !slices.Contains(filter.GroupIDs, existing.TargetID) {
					writeError(w, http.StatusNotFound, "not_found", "alert snooze not found")
					return
				}
			} else {
				writeError(w, http.StatusNotFound, "not_found", "alert snooze not found")
				return
			}
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		cleared, err := d.Alerts.ClearSnooze(r.Context(), id, actorID)
		if errors.Is(err, alerts.ErrSnoozeNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "alert snooze not found")
			return
		}
		if err != nil {
			d.Log.Error("clear alert snooze failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "unable to clear alert snooze")
			return
		}
		writeJSON(w, http.StatusOK, cleared)
	}
}
