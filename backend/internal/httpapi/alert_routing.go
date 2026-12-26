package httpapi

import (
	"context"
	"net/http"

	"suar/internal/alerts"
	"suar/internal/auth"
)

type alertRoutingService interface {
	ListRoutingRules(ctx context.Context) ([]alerts.RoutingRule, error)
	GetRoutingRule(ctx context.Context, id int64) (alerts.RoutingRule, error)
	CreateRoutingRule(ctx context.Context, actorID int64, in alerts.UpsertRoutingRuleInput) (alerts.RoutingRule, error)
	UpdateRoutingRule(ctx context.Context, actorID, id int64, in alerts.UpsertRoutingRuleInput) (alerts.RoutingRule, error)
	DeleteRoutingRule(ctx context.Context, actorID, id int64) error
}

type upsertRoutingRuleRequest struct {
	Name        string   `json:"name"`
	Enabled     *bool    `json:"enabled"`
	Priority    *int     `json:"priority"`
	ChannelID   int64    `json:"channel_id"`
	Severities  []string `json:"severities"`
	GroupID     *int64   `json:"group_id"`
	StopOnMatch bool     `json:"stop_on_match"`
}

func (req upsertRoutingRuleRequest) toInput() alerts.UpsertRoutingRuleInput {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	priority := 100
	if req.Priority != nil {
		priority = *req.Priority
	}
	return alerts.UpsertRoutingRuleInput{
		Name:        req.Name,
		Enabled:     enabled,
		Priority:    priority,
		ChannelID:   req.ChannelID,
		Severities:  req.Severities,
		GroupID:     req.GroupID,
		StopOnMatch: req.StopOnMatch,
	}
}

func canAccessRoutingRule(filter auth.AccessScopeFilter, groupID *int64) bool {
	if filter.Unrestricted {
		return true
	}
	if groupID == nil {
		return false
	}
	return filter.HasGroup(*groupID)
}

func handleListAlertRoutingRules(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc, ok := d.Alerts.(alertRoutingService)
		if !ok {
			writeError(w, http.StatusNotImplemented, "not_implemented", "alert routing unavailable")
			return
		}
		rules, err := svc.ListRoutingRules(r.Context())
		if writeAlertsError(w, d.Log, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !filter.Unrestricted {
			visible := make([]alerts.RoutingRule, 0, len(rules))
			for _, rule := range rules {
				if canAccessRoutingRule(filter, rule.GroupID) {
					visible = append(visible, rule)
				}
			}
			rules = visible
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
	}
}

func handleCreateAlertRoutingRule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc, ok := d.Alerts.(alertRoutingService)
		if !ok {
			writeError(w, http.StatusNotImplemented, "not_implemented", "alert routing unavailable")
			return
		}
		var req upsertRoutingRuleRequest
		if !decodeBody(w, r, maxAlertsBody, &req) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !filter.Unrestricted {
			if req.GroupID == nil {
				writeError(w, http.StatusForbidden, "forbidden", "only unrestricted users may create global routing rules")
				return
			}
			if !filter.HasGroup(*req.GroupID) {
				writeError(w, http.StatusForbidden, "forbidden", "target group is outside caller access scope")
				return
			}
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		created, err := svc.CreateRoutingRule(r.Context(), actorID, req.toInput())
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"rule": created})
	}
}

func handleUpdateAlertRoutingRule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc, ok := d.Alerts.(alertRoutingService)
		if !ok {
			writeError(w, http.StatusNotImplemented, "not_implemented", "alert routing unavailable")
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req upsertRoutingRuleRequest
		if !decodeBody(w, r, maxAlertsBody, &req) {
			return
		}
		existing, err := svc.GetRoutingRule(r.Context(), id)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !canAccessRoutingRule(filter, existing.GroupID) {
			writeError(w, http.StatusNotFound, "not_found", "alert routing rule not found")
			return
		}
		if !filter.Unrestricted {
			if req.GroupID == nil {
				writeError(w, http.StatusForbidden, "forbidden", "only unrestricted users may set global routing scope")
				return
			}
			if !filter.HasGroup(*req.GroupID) {
				writeError(w, http.StatusForbidden, "forbidden", "target group is outside caller access scope")
				return
			}
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		updated, err := svc.UpdateRoutingRule(r.Context(), actorID, id, req.toInput())
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"rule": updated})
	}
}

func handleDeleteAlertRoutingRule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc, ok := d.Alerts.(alertRoutingService)
		if !ok {
			writeError(w, http.StatusNotImplemented, "not_implemented", "alert routing unavailable")
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		existing, err := svc.GetRoutingRule(r.Context(), id)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !canAccessRoutingRule(filter, existing.GroupID) {
			writeError(w, http.StatusNotFound, "not_found", "alert routing rule not found")
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		if err := svc.DeleteRoutingRule(r.Context(), actorID, id); !writeAlertsError(w, d.Log, err) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
