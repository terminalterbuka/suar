package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/server"
)

// OrganizationService is the API-facing contract. The concrete service lives
// in internal/server and owns transaction boundaries and audit writes.
type OrganizationService interface {
	ListGroups(ctx context.Context) ([]server.Group, error)
	GetGroup(ctx context.Context, id int64) (server.Group, error)
	CreateGroup(ctx context.Context, actor int64, in server.Group) (server.Group, error)
	UpdateGroup(ctx context.Context, actor int64, id int64, patch server.GroupPatch) (server.Group, error)
	DeleteGroup(ctx context.Context, actor int64, id int64) error
	GroupServers(ctx context.Context, id int64) ([]int64, error)
	ReplaceGroupServers(ctx context.Context, actor int64, groupID int64, serverIDs []int64) ([]int64, bool, error)

	ListTags(ctx context.Context) ([]server.Tag, error)
	GetTag(ctx context.Context, id int64) (server.Tag, error)
	CreateTag(ctx context.Context, actor int64, in server.Tag) (server.Tag, error)
	UpdateTag(ctx context.Context, actor int64, id int64, name string) (server.Tag, error)
	DeleteTag(ctx context.Context, actor int64, id int64) error
	TagServers(ctx context.Context, id int64) ([]int64, error)

	ServerGroups(ctx context.Context, id int64) ([]int64, error)
	ReplaceServerGroups(ctx context.Context, actor int64, serverID int64, groupIDs []int64) ([]int64, bool, error)
	ServerTags(ctx context.Context, id int64) ([]int64, error)
	ReplaceServerTags(ctx context.Context, actor int64, serverID int64, tagIDs []int64) ([]int64, bool, error)
}

const maxOrganizationBody = 64 << 10

type groupRequest struct {
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
}

type groupPatchRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
}

type tagRequest struct {
	Name string `json:"name"`
}

type serverIDsRequest struct {
	ServerIDs []int64 `json:"serverIds"`
}

type groupIDsRequest struct {
	GroupIDs []int64 `json:"groupIds"`
}

type tagIDsRequest struct {
	TagIDs []int64 `json:"tagIds"`
}

type groupResponse struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	CreatedAt   string  `json:"createdAt"`
	UpdatedAt   string  `json:"updatedAt"`
}

type tagResponse struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
}

type groupServersResponse struct {
	GroupID   int64   `json:"groupId"`
	ServerIDs []int64 `json:"serverIds"`
}

type serverGroupsResponse struct {
	ServerID int64   `json:"serverId"`
	GroupIDs []int64 `json:"groupIds"`
}

type serverTagsResponse struct {
	ServerID int64   `json:"serverId"`
	TagIDs   []int64 `json:"tagIds"`
}

type tagServersResponse struct {
	TagID     int64   `json:"tagId"`
	ServerIDs []int64 `json:"serverIds"`
}

func timeString(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func toGroupResponse(g server.Group) groupResponse {
	return groupResponse{
		ID:          g.ID,
		Name:        g.Name,
		Description: g.Description,
		CreatedAt:   timeString(g.CreatedAt),
		UpdatedAt:   timeString(g.UpdatedAt),
	}
}

func toTagResponse(t server.Tag) tagResponse {
	return tagResponse{ID: t.ID, Name: t.Name, CreatedAt: timeString(t.CreatedAt)}
}

func organizationActor(w http.ResponseWriter, r *http.Request) (int64, bool) {
	identity, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return 0, false
	}
	return identity.ID, true
}

func writeOrganizationError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	var dup server.ErrDuplicate
	switch {
	case errors.Is(err, server.ErrNoServer),
		errors.Is(err, server.ErrNoGroup),
		errors.Is(err, server.ErrNoTag):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, server.ErrInvalidName),
		errors.Is(err, server.ErrInvalidDescription),
		errors.Is(err, server.ErrDuplicateIDs):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request")
	case errors.As(err, &dup):
		switch dup.Constraint {
		case "group_name_key":
			writeError(w, http.StatusConflict, "group_conflict", "group name already exists")
		case "tag_name_key":
			writeError(w, http.StatusConflict, "tag_conflict", "tag name already exists")
		default:
			writeError(w, http.StatusConflict, "conflict", "resource conflict")
		}
	case errors.Is(err, server.ErrForeignKeyConflict),
		errors.Is(err, server.ErrConcurrentUpdate):
		writeError(w, http.StatusConflict, "conflict", "resource conflict")
	case errors.Is(err, server.ErrAuditWrite),
		errors.Is(err, server.ErrDatabaseFailure):
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	default:
		log.Error("organization service error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func registerOrganizationRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersRead, d.Auth, h)
	}
	organize := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersOrganize, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/server-groups", read(handleListGroups(d)))
	mux.HandleFunc("POST /api/v1/server-groups", organize(handleCreateGroup(d)))
	mux.HandleFunc("GET /api/v1/server-groups/{id}", read(handleGetGroup(d)))
	mux.HandleFunc("PATCH /api/v1/server-groups/{id}", organize(handlePatchGroup(d)))
	mux.HandleFunc("DELETE /api/v1/server-groups/{id}", organize(handleDeleteGroup(d)))
	mux.HandleFunc("GET /api/v1/server-groups/{id}/servers", read(handleGroupServers(d)))
	mux.HandleFunc("PUT /api/v1/server-groups/{id}/servers", organize(handleReplaceGroupServers(d)))

	mux.HandleFunc("GET /api/v1/server-tags", read(handleListTags(d)))
	mux.HandleFunc("POST /api/v1/server-tags", organize(handleCreateTag(d)))
	mux.HandleFunc("GET /api/v1/server-tags/{id}", read(handleGetTag(d)))
	mux.HandleFunc("PATCH /api/v1/server-tags/{id}", organize(handlePatchTag(d)))
	mux.HandleFunc("DELETE /api/v1/server-tags/{id}", organize(handleDeleteTag(d)))
	mux.HandleFunc("GET /api/v1/server-tags/{id}/servers", read(handleTagServers(d)))

	mux.HandleFunc("GET /api/v1/servers/{id}/groups", read(handleServerGroups(d)))
	mux.HandleFunc("PUT /api/v1/servers/{id}/groups", organize(handleReplaceServerGroups(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/tags", read(handleServerTags(d)))
	mux.HandleFunc("PUT /api/v1/servers/{id}/tags", organize(handleReplaceServerTags(d)))
}

func handleListGroups(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		groups, err := d.Organization.ListGroups(r.Context())
		if !writeOrganizationError(w, d.Log, err) {
			out := make([]groupResponse, 0, len(groups))
			for _, g := range groups {
				out = append(out, toGroupResponse(g))
			}
			writeJSON(w, http.StatusOK, map[string]any{"groups": out})
		}
	}
}

func handleCreateGroup(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req groupRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		group, err := d.Organization.CreateGroup(r.Context(), actor, server.Group{
			Name: req.Name, Description: req.Description,
		})
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusCreated, toGroupResponse(group))
		}
	}
}

func enforceGroupScope(w http.ResponseWriter, r *http.Request, groupID int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if !filter.HasGroup(groupID) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
		return false
	}
	return true
}

func enforceTagScope(w http.ResponseWriter, r *http.Request, tagID int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if !filter.HasTag(tagID) {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
		return false
	}
	return true
}

func handleGetGroup(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		group, err := d.Organization.GetGroup(r.Context(), id)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toGroupResponse(group))
		}
	}
}

func handlePatchGroup(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		var req groupPatchRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		if req.Name == nil && req.Description == nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "no fields to update")
			return
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		group, err := d.Organization.UpdateGroup(r.Context(), actor, id, server.GroupPatch{
			Name: req.Name, Description: req.Description,
		})
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toGroupResponse(group))
		}
	}
}

func handleDeleteGroup(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		if err := d.Organization.DeleteGroup(r.Context(), actor, id); !writeOrganizationError(w, d.Log, err) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func handleGroupServers(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		ids, err := d.Organization.GroupServers(r.Context(), id)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, groupServersResponse{GroupID: id, ServerIDs: ids})
		}
	}
}

func handleReplaceGroupServers(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		var req serverIDsRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		for _, sid := range req.ServerIDs {
			if !enforceServerScope(w, r, d, sid) {
				return
			}
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		ids, _, err := d.Organization.ReplaceGroupServers(r.Context(), actor, id, req.ServerIDs)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, groupServersResponse{GroupID: id, ServerIDs: ids})
		}
	}
}

func handleListTags(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tags, err := d.Organization.ListTags(r.Context())
		if !writeOrganizationError(w, d.Log, err) {
			out := make([]tagResponse, 0, len(tags))
			for _, t := range tags {
				out = append(out, toTagResponse(t))
			}
			writeJSON(w, http.StatusOK, map[string]any{"tags": out})
		}
	}
}

func handleCreateTag(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req tagRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		tag, err := d.Organization.CreateTag(r.Context(), actor, server.Tag{Name: req.Name})
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusCreated, toTagResponse(tag))
		}
	}
}

func handleGetTag(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceTagScope(w, r, id) {
			return
		}
		tag, err := d.Organization.GetTag(r.Context(), id)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toTagResponse(tag))
		}
	}
}

func handlePatchTag(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceTagScope(w, r, id) {
			return
		}
		var req tagRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		tag, err := d.Organization.UpdateTag(r.Context(), actor, id, req.Name)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, toTagResponse(tag))
		}
	}
}

func handleDeleteTag(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceTagScope(w, r, id) {
			return
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		if err := d.Organization.DeleteTag(r.Context(), actor, id); !writeOrganizationError(w, d.Log, err) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func handleTagServers(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceTagScope(w, r, id) {
			return
		}
		ids, err := d.Organization.TagServers(r.Context(), id)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, tagServersResponse{TagID: id, ServerIDs: ids})
		}
	}
}

func handleServerGroups(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		ids, err := d.Organization.ServerGroups(r.Context(), id)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, serverGroupsResponse{ServerID: id, GroupIDs: ids})
		}
	}
}

func handleReplaceServerGroups(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		var req groupIDsRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		for _, gid := range req.GroupIDs {
			if !enforceGroupScope(w, r, gid) {
				return
			}
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		ids, _, err := d.Organization.ReplaceServerGroups(r.Context(), actor, id, req.GroupIDs)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, serverGroupsResponse{ServerID: id, GroupIDs: ids})
		}
	}
}

func handleServerTags(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		ids, err := d.Organization.ServerTags(r.Context(), id)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, serverTagsResponse{ServerID: id, TagIDs: ids})
		}
	}
}

func handleReplaceServerTags(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		var req tagIDsRequest
		if !decodeBody(w, r, maxOrganizationBody, &req) {
			return
		}
		for _, tid := range req.TagIDs {
			if !enforceTagScope(w, r, tid) {
				return
			}
		}
		actor, ok := organizationActor(w, r)
		if !ok {
			return
		}
		ids, _, err := d.Organization.ReplaceServerTags(r.Context(), actor, id, req.TagIDs)
		if !writeOrganizationError(w, d.Log, err) {
			writeJSON(w, http.StatusOK, serverTagsResponse{ServerID: id, TagIDs: ids})
		}
	}
}
