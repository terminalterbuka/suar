package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"suar/internal/audit"
	"suar/internal/authz"
)

// AuditQueryService is the API-facing contract for querying audit events.
type AuditQueryService interface {
	ListEvents(ctx context.Context, q audit.QueryParams) (audit.QueryResult, error)
}

type auditEventDTO struct {
	ID            int64          `json:"id"`
	UserID        *int64         `json:"userId"`
	Username      *string        `json:"username"`
	UserRole      *string        `json:"userRole"`
	Action        string         `json:"action"`
	ResourceType  string         `json:"resourceType"`
	ResourceID    *int64         `json:"resourceId"`
	Outcome       string         `json:"outcome"`
	CorrelationID string         `json:"correlationId"`
	Source        string         `json:"source"`
	Metadata      map[string]any `json:"metadata"`
	CreatedAt     string         `json:"createdAt"`
}

type auditPaginationDTO struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"pageSize"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"totalPages"`
}

type auditFilterUserDTO struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

type auditFiltersDTO struct {
	Actions []string             `json:"actions"`
	Users   []auditFilterUserDTO `json:"users"`
}

type auditEventsResponse struct {
	Items      []auditEventDTO    `json:"items"`
	Pagination auditPaginationDTO `json:"pagination"`
	Filters    auditFiltersDTO    `json:"filters"`
}

var auditParams = map[string]struct{}{
	"q": {}, "action": {}, "source": {}, "userId": {}, "from": {}, "to": {}, "page": {}, "pageSize": {},
}

func parseAuditQuery(r *http.Request) (audit.QueryParams, error) {
	values := r.URL.Query()
	for name := range values {
		if _, ok := auditParams[name]; ok && len(values[name]) != 1 {
			return audit.QueryParams{}, errors.New("duplicate query parameter")
		}
	}

	q := audit.QueryParams{
		Q:      values.Get("q"),
		Action: values.Get("action"),
		Source: values.Get("source"),
	}
	if raw := values.Get("userId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return audit.QueryParams{}, errors.New("invalid userId")
		}
		q.UserID = id
	}
	if raw := values.Get("from"); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return audit.QueryParams{}, errors.New("invalid from")
		}
		utc := t.UTC()
		q.From = &utc
	}
	if raw := values.Get("to"); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return audit.QueryParams{}, errors.New("invalid to")
		}
		utc := t.UTC()
		q.To = &utc
	}
	if raw := values.Get("page"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > audit.MaxPage {
			return audit.QueryParams{}, errors.New("invalid page")
		}
		q.Page = v
	}
	if raw := values.Get("pageSize"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > audit.MaxPageSize {
			return audit.QueryParams{}, errors.New("invalid pageSize")
		}
		q.PageSize = v
	}

	q = audit.NormalizeQueryParams(q)
	if err := audit.ValidateQueryParams(q); err != nil {
		return audit.QueryParams{}, err
	}
	return q, nil
}

func toAuditEventsResponse(res audit.QueryResult) auditEventsResponse {
	items := make([]auditEventDTO, 0, len(res.Items))
	for _, item := range res.Items {
		items = append(items, auditEventDTO{
			ID:            item.ID,
			UserID:        item.UserID,
			Username:      item.Username,
			UserRole:      item.UserRole,
			Action:        item.Action,
			ResourceType:  item.ResourceType,
			ResourceID:    item.ResourceID,
			Outcome:       item.Outcome,
			CorrelationID: item.CorrelationID,
			Source:        item.Source,
			Metadata:      item.Metadata,
			CreatedAt:     timeString(item.CreatedAt),
		})
	}
	actions := make([]string, len(res.Filters.Actions))
	copy(actions, res.Filters.Actions)

	users := make([]auditFilterUserDTO, 0, len(res.Filters.Users))
	for _, u := range res.Filters.Users {
		users = append(users, auditFilterUserDTO{
			ID:       u.ID,
			Username: u.Username,
			Role:     u.Role,
		})
	}

	return auditEventsResponse{
		Items: items,
		Pagination: auditPaginationDTO{
			Page:       res.Pagination.Page,
			PageSize:   res.Pagination.PageSize,
			Total:      res.Pagination.Total,
			TotalPages: res.Pagination.TotalPages,
		},
		Filters: auditFiltersDTO{
			Actions: actions,
			Users:   users,
		},
	}
}

func registerAuditRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/audit-events", requirePermission(authz.AuditRead, d.Auth, handleListAuditEvents(d)))
}

func handleListAuditEvents(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, err := parseAuditQuery(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		res, err := d.AuditQuery.ListEvents(r.Context(), query)
		if err != nil {
			if errors.Is(err, audit.ErrInvalidQuery) {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
				return
			}
			d.Log.Error("audit query error", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, toAuditEventsResponse(res))
	}
}
