package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/maintenance"
)

const maxMaintenanceBody = 64 << 10

// MaintenanceService is the HTTP-layer contract for scheduled maintenance windows.
type MaintenanceService interface {
	List(ctx context.Context) ([]maintenance.WindowView, error)
	Get(ctx context.Context, id int64) (maintenance.WindowView, error)
	Create(ctx context.Context, actorID *int64, in maintenance.UpsertInput) (maintenance.WindowView, error)
	Update(ctx context.Context, actorID *int64, id int64, in maintenance.UpsertInput) (maintenance.WindowView, error)
	Delete(ctx context.Context, actorID *int64, id int64) error
	ActiveSummary(ctx context.Context, servers []maintenance.ServerTarget, at time.Time) (maintenance.ActiveSummary, error)
	InMaintenanceByServerIDs(ctx context.Context, serverIDs []int64, at time.Time) (map[int64]bool, error)
	ListScopedServerTargets(ctx context.Context, filter auth.AccessScopeFilter) ([]maintenance.ServerTarget, error)
	Now() time.Time
}

type upsertMaintenanceWindowRequest struct {
	Name            string  `json:"name"`
	Description     string  `json:"description"`
	Enabled         *bool   `json:"enabled"`
	ScheduleType    string  `json:"schedule_type"`
	StartsAt        *string `json:"starts_at"`
	EndsAt          *string `json:"ends_at"`
	CronExpr        *string `json:"cron_expr"`
	DurationMinutes *int    `json:"duration_minutes"`
	Timezone        string  `json:"timezone"`
	TargetType      string  `json:"target_type"`
	TargetID        *int64  `json:"target_id"`
	SuppressAlerts  *bool   `json:"suppress_alerts"`
	ExcludeFromSLA  *bool   `json:"exclude_from_sla"`
}

func registerMaintenanceRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsManage, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/maintenance-windows", read(handleListMaintenanceWindows(d)))
	mux.HandleFunc("GET /api/v1/maintenance-windows/active", read(handleActiveMaintenanceWindows(d)))
	mux.HandleFunc("GET /api/v1/maintenance-windows/{id}", read(handleGetMaintenanceWindow(d)))
	mux.HandleFunc("POST /api/v1/maintenance-windows", manage(handleCreateMaintenanceWindow(d)))
	mux.HandleFunc("PUT /api/v1/maintenance-windows/{id}", manage(handleUpdateMaintenanceWindow(d)))
	mux.HandleFunc("PATCH /api/v1/maintenance-windows/{id}", manage(handleUpdateMaintenanceWindow(d)))
	mux.HandleFunc("DELETE /api/v1/maintenance-windows/{id}", manage(handleDeleteMaintenanceWindow(d)))
}

func parseOptionalRFC3339(raw *string, field string) (*time.Time, error) {
	if raw == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		u := t.UTC()
		return &u, nil
	}
	t, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return nil, errors.New(field + " must be a valid RFC3339 timestamp")
	}
	u := t.UTC()
	return &u, nil
}

func (req upsertMaintenanceWindowRequest) toUpsertInput() (maintenance.UpsertInput, error) {
	startsAt, err := parseOptionalRFC3339(req.StartsAt, "starts_at")
	if err != nil {
		return maintenance.UpsertInput{}, err
	}
	endsAt, err := parseOptionalRFC3339(req.EndsAt, "ends_at")
	if err != nil {
		return maintenance.UpsertInput{}, err
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	suppressAlerts := true
	if req.SuppressAlerts != nil {
		suppressAlerts = *req.SuppressAlerts
	}
	excludeFromSLA := true
	if req.ExcludeFromSLA != nil {
		excludeFromSLA = *req.ExcludeFromSLA
	}
	return maintenance.UpsertInput{
		Name:            req.Name,
		Description:     req.Description,
		Enabled:         enabled,
		ScheduleType:    req.ScheduleType,
		StartsAt:        startsAt,
		EndsAt:          endsAt,
		CronExpr:        req.CronExpr,
		DurationMinutes: req.DurationMinutes,
		Timezone:        req.Timezone,
		TargetType:      req.TargetType,
		TargetID:        req.TargetID,
		SuppressAlerts:  suppressAlerts,
		ExcludeFromSLA:  excludeFromSLA,
	}, nil
}

// canAccessMaintenanceTarget checks whether filter permits managing/viewing a
// window targeting (targetType, targetID).
func canAccessMaintenanceTarget(ctx context.Context, d Deps, filter auth.AccessScopeFilter, targetType string, targetID *int64) (bool, error) {
	if filter.Unrestricted {
		return true, nil
	}
	if filter.IsEmpty() {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(targetType)) {
	case maintenance.TargetTypeAll:
		return false, nil
	case maintenance.TargetTypeGroup:
		return targetID != nil && filter.HasGroup(*targetID), nil
	case maintenance.TargetTypeTag:
		return targetID != nil && filter.HasTag(*targetID), nil
	case maintenance.TargetTypeServer:
		if targetID == nil || *targetID <= 0 || d.ScopeChecker == nil {
			return false, nil
		}
		return d.ScopeChecker.CanAccessServer(ctx, filter, *targetID)
	default:
		return false, nil
	}
}

func enforceMaintenanceTargetScopeForWrite(w http.ResponseWriter, r *http.Request, d Deps, targetType string, targetID *int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	tt := strings.ToLower(strings.TrimSpace(targetType))
	if tt == maintenance.TargetTypeAll {
		writeError(w, http.StatusForbidden, "forbidden", "only unrestricted users may target all servers")
		return false
	}
	if tt != maintenance.TargetTypeGroup && tt != maintenance.TargetTypeTag && tt != maintenance.TargetTypeServer {
		// Let validation return 400 invalid_request for unknown target types.
		return true
	}
	allowed, err := canAccessMaintenanceTarget(r.Context(), d, filter, tt, targetID)
	if err != nil {
		if d.Log != nil {
			d.Log.Error("maintenance target scope check failed", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return false
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "forbidden", "target is outside caller access scope")
		return false
	}
	return true
}

func writeMaintenanceError(w http.ResponseWriter, d Deps, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, maintenance.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, maintenance.ErrTargetNotFound):
		writeError(w, http.StatusNotFound, "not_found", "target not found")
	case errors.Is(err, maintenance.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "maintenance window not found")
	case errors.Is(err, maintenance.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	default:
		if d.Log != nil {
			d.Log.Error("maintenance window operation failed", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func handleListMaintenanceWindows(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := d.Maintenance.List(r.Context())
		if writeMaintenanceError(w, d, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !filter.Unrestricted {
			visible := make([]maintenance.WindowView, 0, len(list))
			for _, win := range list {
				ok, scopeErr := canAccessMaintenanceTarget(r.Context(), d, filter, win.TargetType, win.TargetID)
				if scopeErr != nil {
					if d.Log != nil {
						d.Log.Error("maintenance window list scope check failed", "error", scopeErr)
					}
					writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				if ok {
					visible = append(visible, win)
				}
			}
			list = visible
		}
		writeJSON(w, http.StatusOK, map[string]any{"windows": list})
	}
}

func handleActiveMaintenanceWindows(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter := auth.ScopeFilterFrom(r.Context())
		targets, err := d.Maintenance.ListScopedServerTargets(r.Context(), filter)
		if writeMaintenanceError(w, d, err) {
			return
		}
		summary, err := d.Maintenance.ActiveSummary(r.Context(), targets, d.Maintenance.Now())
		if writeMaintenanceError(w, d, err) {
			return
		}
		if !filter.Unrestricted {
			visible := make([]maintenance.WindowView, 0, len(summary.Windows))
			for _, win := range summary.Windows {
				affectsScoped := false
				for _, t := range targets {
					if maintenance.MatchesServer(win.Window, t) {
						affectsScoped = true
						break
					}
				}
				if affectsScoped {
					visible = append(visible, win)
					continue
				}
				ok, scopeErr := canAccessMaintenanceTarget(r.Context(), d, filter, win.TargetType, win.TargetID)
				if scopeErr != nil {
					if d.Log != nil {
						d.Log.Error("active maintenance scope check failed", "error", scopeErr)
					}
					writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
					return
				}
				if ok {
					visible = append(visible, win)
				}
			}
			summary.Windows = visible
		}
		writeJSON(w, http.StatusOK, summary)
	}
}

func handleGetMaintenanceWindow(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		win, err := d.Maintenance.Get(r.Context(), id)
		if writeMaintenanceError(w, d, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		allowed, scopeErr := canAccessMaintenanceTarget(r.Context(), d, filter, win.TargetType, win.TargetID)
		if scopeErr != nil {
			if d.Log != nil {
				d.Log.Error("get maintenance window scope check failed", "error", scopeErr)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "not_found", "maintenance window not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"window": win})
	}
}

func handleCreateMaintenanceWindow(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req upsertMaintenanceWindowRequest
		if !decodeBody(w, r, maxMaintenanceBody, &req) {
			return
		}
		in, err := req.toUpsertInput()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if !enforceMaintenanceTargetScopeForWrite(w, r, d, in.TargetType, in.TargetID) {
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		created, err := d.Maintenance.Create(r.Context(), actorID, in)
		if writeMaintenanceError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"window": created})
	}
}

func handleUpdateMaintenanceWindow(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		var req upsertMaintenanceWindowRequest
		if !decodeBody(w, r, maxMaintenanceBody, &req) {
			return
		}
		in, err := req.toUpsertInput()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}

		// Verify existing window exists and is within caller's scope (uniform 404).
		existing, err := d.Maintenance.Get(r.Context(), id)
		if writeMaintenanceError(w, d, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		allowedExisting, scopeErr := canAccessMaintenanceTarget(r.Context(), d, filter, existing.TargetType, existing.TargetID)
		if scopeErr != nil {
			if d.Log != nil {
				d.Log.Error("update maintenance window scope check failed", "error", scopeErr)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !allowedExisting {
			writeError(w, http.StatusNotFound, "not_found", "maintenance window not found")
			return
		}

		// Also enforce caller scope on the updated target.
		if !enforceMaintenanceTargetScopeForWrite(w, r, d, in.TargetType, in.TargetID) {
			return
		}

		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		updated, err := d.Maintenance.Update(r.Context(), actorID, id, in)
		if writeMaintenanceError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"window": updated})
	}
}

func handleDeleteMaintenanceWindow(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parsePathInt64(w, r, "id")
		if !ok {
			return
		}
		existing, err := d.Maintenance.Get(r.Context(), id)
		if writeMaintenanceError(w, d, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		allowed, scopeErr := canAccessMaintenanceTarget(r.Context(), d, filter, existing.TargetType, existing.TargetID)
		if scopeErr != nil {
			if d.Log != nil {
				d.Log.Error("delete maintenance window scope check failed", "error", scopeErr)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "not_found", "maintenance window not found")
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		if err := d.Maintenance.Delete(r.Context(), actorID, id); writeMaintenanceError(w, d, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
