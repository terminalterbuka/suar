package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
)

const (
	maxBulkServerBody    = 64 << 10
	maxBulkServerIDs     = 200
	maxBulkSnoozeMinutes = 30 * 24 * 60 // 30 days
	maxBulkSnoozeReason  = 240
)

// ServerBulkAuditWriter persists bulk server audit events inside the write transaction (fail-closed).
type ServerBulkAuditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// ServerBulkDeps wires the atomic bulk server management endpoints.
type ServerBulkDeps struct {
	DB    *sql.DB
	Audit ServerBulkAuditWriter
	Now   func() time.Time
}

func (b *ServerBulkDeps) clock() time.Time {
	if b != nil && b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

type bulkServerResult struct {
	Affected  int     `json:"affected"`
	ServerIDs []int64 `json:"serverIds"`
}

type bulkVisibilityRequest struct {
	ServerIDs       []int64 `json:"serverIds"`
	HiddenFromFleet bool    `json:"hiddenFromFleet"`
}

type bulkGroupRequest struct {
	ServerIDs []int64 `json:"serverIds"`
	GroupID   *int64  `json:"groupId"`
}

type bulkTagsRequest struct {
	ServerIDs    []int64 `json:"serverIds"`
	AddTagIDs    []int64 `json:"addTagIds"`
	RemoveTagIDs []int64 `json:"removeTagIds"`
}

type bulkSnoozeRequest struct {
	ServerIDs       []int64 `json:"serverIds"`
	DurationMinutes *int    `json:"durationMinutes"`
	Reason          string  `json:"reason"`
}

type bulkDeleteRequest struct {
	ServerIDs []int64 `json:"serverIds"`
}

func registerServerBulkRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("POST /api/v1/servers/bulk/fleet-visibility", requirePermission(authz.ServersUpdate, d.Auth, handleBulkServerVisibility(d)))
	mux.HandleFunc("POST /api/v1/servers/bulk/group", requirePermission(authz.ServersOrganize, d.Auth, handleBulkServerGroup(d)))
	mux.HandleFunc("POST /api/v1/servers/bulk/tags", requirePermission(authz.ServersOrganize, d.Auth, handleBulkServerTags(d)))
	mux.HandleFunc("POST /api/v1/servers/bulk/snooze", requirePermission(authz.AlertsManage, d.Auth, handleBulkServerSnooze(d)))
	mux.HandleFunc("POST /api/v1/servers/bulk/delete", requirePermission(authz.ServersDelete, d.Auth, handleBulkServerDelete(d)))
}

func decodeBulkServerJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBulkServerBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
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

func dedupPositiveIDs(raw []int64) ([]int64, bool) {
	seen := make(map[int64]struct{}, len(raw))
	out := make([]int64, 0, len(raw))
	for _, id := range raw {
		if id <= 0 {
			return nil, false
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, true
}

func normalizeBulkServerIDs(w http.ResponseWriter, raw []int64) ([]int64, bool) {
	ids, ok := dedupPositiveIDs(raw)
	if !ok || len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "serverIds must contain at least one positive integer")
		return nil, false
	}
	if len(ids) > maxBulkServerIDs {
		writeError(w, http.StatusBadRequest, "invalid_request", "serverIds exceeds maximum batch size of 200")
		return nil, false
	}
	return ids, true
}

// enforceAllServersScope verifies access to EVERY server ID in ids before any
// mutation begins (all-or-nothing, covering both GroupIDs and TagIDs).
func enforceAllServersScope(w http.ResponseWriter, r *http.Request, d Deps, ids []int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if filter.IsEmpty() || d.ScopeChecker == nil {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
		return false
	}
	for _, id := range ids {
		allowed, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, id)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("bulk server scope check failed", "server_id", id, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return false
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope for one or more selected servers")
			return false
		}
	}
	return true
}

func bulkActorID(r *http.Request) *int64 {
	if id, ok := IdentityFrom(r.Context()); ok {
		uid := id.ID
		return &uid
	}
	return nil
}

func beginBulkServerTx(w http.ResponseWriter, r *http.Request, d Deps, ids []int64) (*sql.Tx, bool) {
	if d.ServerBulk.Audit == nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return nil, false
	}
	tx, err := d.ServerBulk.DB.BeginTx(r.Context(), nil)
	if err != nil {
		if d.Log != nil {
			d.Log.Error("begin bulk server tx failed", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return nil, false
	}
	existing, err := database.CountExistingServersTx(r.Context(), tx, ids)
	if err != nil {
		_ = tx.Rollback()
		if d.Log != nil {
			d.Log.Error("count bulk servers failed", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return nil, false
	}
	if existing != len(ids) {
		_ = tx.Rollback()
		writeError(w, http.StatusNotFound, "not_found", "one or more selected servers do not exist")
		return nil, false
	}
	return tx, true
}

func commitBulkAudit(w http.ResponseWriter, r *http.Request, d Deps, tx *sql.Tx, action string, ids []int64, extra map[string]any) bool {
	meta := map[string]any{
		"server_ids": ids,
		"count":      len(ids),
	}
	for k, v := range extra {
		meta[k] = v
	}
	if err := d.ServerBulk.Audit.InsertTx(r.Context(), tx, audit.Event{
		UserID:       bulkActorID(r),
		Action:       action,
		ResourceType: audit.ResourceTypeServer,
		Outcome:      audit.OutcomeSuccess,
		Source:       audit.SourceWeb,
		Metadata:     meta,
		CreatedAt:    d.ServerBulk.clock(),
	}); err != nil {
		_ = tx.Rollback()
		if d.Log != nil {
			d.Log.Error("bulk server audit failed", "action", action, "error", err)
		}
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
		return false
	}
	if err := tx.Commit(); err != nil {
		if d.Log != nil {
			d.Log.Error("commit bulk server tx failed", "action", action, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return false
	}
	return true
}

func handleBulkServerVisibility(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req bulkVisibilityRequest
		if !decodeBulkServerJSON(w, r, &req) {
			return
		}
		ids, ok := normalizeBulkServerIDs(w, req.ServerIDs)
		if !ok || !enforceAllServersScope(w, r, d, ids) {
			return
		}
		tx, ok := beginBulkServerTx(w, r, d, ids)
		if !ok {
			return
		}
		defer func() { _ = tx.Rollback() }()

		affected, err := database.BulkSetServersVisibilityTx(r.Context(), tx, ids, req.HiddenFromFleet)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("bulk visibility update failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !commitBulkAudit(w, r, d, tx, audit.ActionServerBulkVisibilityUpdated, ids, map[string]any{
			"hidden_from_fleet": req.HiddenFromFleet,
		}) {
			return
		}
		writeJSON(w, http.StatusOK, bulkServerResult{Affected: int(affected), ServerIDs: ids})
	}
}

func handleBulkServerGroup(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req bulkGroupRequest
		if !decodeBulkServerJSON(w, r, &req) {
			return
		}
		ids, ok := normalizeBulkServerIDs(w, req.ServerIDs)
		if !ok {
			return
		}
		if req.GroupID != nil && *req.GroupID <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "groupId must be a positive integer or null")
			return
		}
		if !enforceAllServersScope(w, r, d, ids) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if req.GroupID != nil && !filter.Unrestricted && !filter.HasGroup(*req.GroupID) {
			writeError(w, http.StatusNotFound, "not_found", "group not found")
			return
		}
		tx, ok := beginBulkServerTx(w, r, d, ids)
		if !ok {
			return
		}
		defer func() { _ = tx.Rollback() }()

		if req.GroupID != nil {
			exists, err := database.GroupExistsTx(r.Context(), tx, *req.GroupID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			if !exists {
				writeError(w, http.StatusNotFound, "not_found", "group not found")
				return
			}
		}

		var (
			affected int64
			err      error
		)
		if filter.Unrestricted {
			affected, err = database.BulkAssignServersGroupTx(r.Context(), tx, ids, req.GroupID)
		} else {
			affected, err = database.BulkAssignServersGroupScopedTx(r.Context(), tx, ids, req.GroupID, filter.GroupIDs)
		}
		if err != nil {
			if d.Log != nil {
				d.Log.Error("bulk group assignment failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		extra := map[string]any{}
		if req.GroupID != nil {
			extra["group_id"] = *req.GroupID
		} else {
			extra["group_id"] = nil
		}
		if !commitBulkAudit(w, r, d, tx, audit.ActionServerBulkGroupUpdated, ids, extra) {
			return
		}
		writeJSON(w, http.StatusOK, bulkServerResult{Affected: int(affected), ServerIDs: ids})
	}
}

func handleBulkServerTags(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req bulkTagsRequest
		if !decodeBulkServerJSON(w, r, &req) {
			return
		}
		ids, ok := normalizeBulkServerIDs(w, req.ServerIDs)
		if !ok {
			return
		}
		addIDs, ok := dedupPositiveIDs(req.AddTagIDs)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "addTagIds must contain positive integers")
			return
		}
		removeIDs, ok := dedupPositiveIDs(req.RemoveTagIDs)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "removeTagIds must contain positive integers")
			return
		}
		if len(addIDs) == 0 && len(removeIDs) == 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "provide addTagIds and/or removeTagIds")
			return
		}
		if !enforceAllServersScope(w, r, d, ids) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if !filter.Unrestricted {
			for _, tid := range addIDs {
				if !filter.HasTag(tid) {
					writeError(w, http.StatusNotFound, "not_found", "tag not found")
					return
				}
			}
			for _, tid := range removeIDs {
				if !filter.HasTag(tid) {
					writeError(w, http.StatusNotFound, "not_found", "tag not found")
					return
				}
			}
		}
		tx, ok := beginBulkServerTx(w, r, d, ids)
		if !ok {
			return
		}
		defer func() { _ = tx.Rollback() }()

		if len(addIDs) > 0 {
			cnt, err := database.CountExistingTagsTx(r.Context(), tx, addIDs)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			if cnt != len(addIDs) {
				writeError(w, http.StatusNotFound, "not_found", "one or more tags do not exist")
				return
			}
		}

		if err := database.BulkUpdateServersTagsTx(r.Context(), tx, ids, addIDs, removeIDs); err != nil {
			if d.Log != nil {
				d.Log.Error("bulk tag update failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !commitBulkAudit(w, r, d, tx, audit.ActionServerBulkTagsUpdated, ids, map[string]any{
			"add_tag_ids":    addIDs,
			"remove_tag_ids": removeIDs,
		}) {
			return
		}
		writeJSON(w, http.StatusOK, bulkServerResult{Affected: len(ids), ServerIDs: ids})
	}
}

func handleBulkServerSnooze(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req bulkSnoozeRequest
		if !decodeBulkServerJSON(w, r, &req) {
			return
		}
		ids, ok := normalizeBulkServerIDs(w, req.ServerIDs)
		if !ok {
			return
		}
		if req.DurationMinutes != nil && (*req.DurationMinutes <= 0 || *req.DurationMinutes > maxBulkSnoozeMinutes) {
			writeError(w, http.StatusBadRequest, "invalid_request", "durationMinutes must be between 1 and 43200 or null")
			return
		}
		reason := strings.TrimSpace(req.Reason)
		if len(reason) > maxBulkSnoozeReason {
			writeError(w, http.StatusBadRequest, "invalid_request", "reason must be at most 240 characters")
			return
		}
		if !enforceAllServersScope(w, r, d, ids) {
			return
		}
		tx, ok := beginBulkServerTx(w, r, d, ids)
		if !ok {
			return
		}
		defer func() { _ = tx.Rollback() }()

		now := d.ServerBulk.clock()
		var expiresAt *time.Time
		if req.DurationMinutes != nil {
			t := now.Add(time.Duration(*req.DurationMinutes) * time.Minute)
			expiresAt = &t
		}
		affected, err := database.BulkCreateServerSnoozesTx(r.Context(), tx, ids, now, expiresAt, reason, bulkActorID(r))
		if err != nil {
			if d.Log != nil {
				d.Log.Error("bulk snooze failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		extra := map[string]any{"reason": reason}
		if req.DurationMinutes != nil {
			extra["duration_minutes"] = *req.DurationMinutes
		}
		if !commitBulkAudit(w, r, d, tx, audit.ActionServerBulkSnoozed, ids, extra) {
			return
		}
		writeJSON(w, http.StatusOK, bulkServerResult{Affected: int(affected), ServerIDs: ids})
	}
}

func writeJumpHostInUseConflict(w http.ResponseWriter, r *http.Request, d Deps, deps []database.JumpHostDependency) {
	if len(deps) == 0 {
		writeError(w, http.StatusConflict, "jump_host_in_use", "cannot delete server while it is used as a jump host")
		return
	}
	filter := auth.ScopeFilterFrom(r.Context())
	type dependentDTO struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	visible := make([]dependentDTO, 0, len(deps))
	hiddenCount := 0
	for _, dep := range deps {
		if filter.Unrestricted {
			visible = append(visible, dependentDTO{ID: dep.DependentID, Name: dep.DependentName})
			continue
		}
		if filter.IsEmpty() || d.ScopeChecker == nil {
			hiddenCount++
			continue
		}
		allowed, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, dep.DependentID)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("jump host dependent scope check failed", "server_id", dep.DependentID, "error", err)
			}
			hiddenCount++
			continue
		}
		if allowed {
			visible = append(visible, dependentDTO{ID: dep.DependentID, Name: dep.DependentName})
		} else {
			hiddenCount++
		}
	}

	jh := deps[0]
	label := jh.JumpHostName
	if jh.JumpHostHost != "" {
		label = fmt.Sprintf("%s (%s)", jh.JumpHostName, jh.JumpHostHost)
	}

	var msg string
	if hiddenCount > 0 {
		// Never leak names or hosts of dependent servers outside the caller's scope.
		noun := "servers"
		if len(deps) == 1 {
			noun = "server"
		}
		msg = fmt.Sprintf("Cannot delete %s because it is still used as a jump host by %d other %s.", label, len(deps), noun)
		visible = nil
	} else {
		const maxListed = 5
		names := make([]string, 0, maxListed)
		for i, dep := range visible {
			if i >= maxListed {
				break
			}
			names = append(names, dep.Name)
		}
		if len(visible) > maxListed {
			msg = fmt.Sprintf("Cannot delete %s because it is still used as a jump host by: %s, and %d more.",
				label, strings.Join(names, ", "), len(visible)-maxListed)
		} else {
			msg = fmt.Sprintf("Cannot delete %s because it is still used as a jump host by: %s.",
				label, strings.Join(names, ", "))
		}
	}

	payload := map[string]any{
		"code":    "jump_host_in_use",
		"message": msg,
	}
	if len(visible) > 0 {
		payload["dependents"] = visible
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": payload})
}

func handleBulkServerDelete(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req bulkDeleteRequest
		if !decodeBulkServerJSON(w, r, &req) {
			return
		}
		ids, ok := normalizeBulkServerIDs(w, req.ServerIDs)
		if !ok || !enforceAllServersScope(w, r, d, ids) {
			return
		}
		tx, ok := beginBulkServerTx(w, r, d, ids)
		if !ok {
			return
		}
		defer func() { _ = tx.Rollback() }()

		deps, err := database.FindExternalJumpHostDependentsTx(r.Context(), tx, ids)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("find external jump host dependents failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if len(deps) > 0 {
			_ = tx.Rollback()
			writeJumpHostInUseConflict(w, r, d, deps)
			return
		}

		if err := database.ClearInternalJumpHostRefsTx(r.Context(), tx, ids); err != nil {
			if d.Log != nil {
				d.Log.Error("clear internal jump host refs failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		affected, err := database.BulkDeleteServersTx(r.Context(), tx, ids)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("bulk delete failed", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !commitBulkAudit(w, r, d, tx, audit.ActionServerBulkDeleted, ids, nil) {
			return
		}
		for _, id := range ids {
			killServerStreams(d, id)
		}
		if d.Security != nil && d.Security.Runner != nil {
			for _, id := range ids {
				d.Security.Runner.PruneServerState(id)
			}
		}
		if d.AuthWatch != nil && d.AuthWatch.Runner != nil {
			for _, id := range ids {
				d.AuthWatch.Runner.PruneServerState(id)
			}
		}
		writeJSON(w, http.StatusOK, bulkServerResult{Affected: int(affected), ServerIDs: ids})
	}
}
