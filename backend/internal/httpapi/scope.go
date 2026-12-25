package httpapi

import (
	"context"
	"database/sql"
	"net/http"

	"suar/internal/auth"
)

const (
	sqlServerExistsByID = `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)`

	sqlScopedServerIDs = `
		SELECT DISTINCT server_id FROM (
			SELECT server_id FROM server_group_members WHERE group_id = ANY($1)
			UNION
			SELECT server_id FROM server_tag_members WHERE tag_id = ANY($2)
		) scoped
		ORDER BY server_id ASC`
)

// ServerScopeChecker verifies whether a restricted caller may access serverID.
type ServerScopeChecker interface {
	CanAccessServer(ctx context.Context, filter auth.AccessScopeFilter, serverID int64) (bool, error)
}

// enforceServerScope verifies that the caller's access scope permits access to
// serverID, writing 403 forbidden when denied.
func enforceServerScope(w http.ResponseWriter, r *http.Request, d Deps, serverID int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if filter.IsEmpty() || d.ScopeChecker == nil {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
		return false
	}
	allowed, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, serverID)
	if err != nil {
		if d.Log != nil {
			d.Log.Error("server scope check failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return false
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
		return false
	}
	return true
}

// ensureScopedServerAccess verifies that serverID exists and is within the
// caller's AccessScope, returning uniform 404 Not Found in both negative cases
// to prevent server ID enumeration.
func ensureScopedServerAccess(w http.ResponseWriter, r *http.Request, d Deps, db *sql.DB, serverID int64) bool {
	var exists bool
	if err := db.QueryRowContext(r.Context(), sqlServerExistsByID, serverID).Scan(&exists); err != nil {
		if d.Log != nil {
			d.Log.Error("check server exists failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return false
	}
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return false
	}
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if filter.IsEmpty() || d.ScopeChecker == nil {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return false
	}
	allowed, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, serverID)
	if err != nil {
		if d.Log != nil {
			d.Log.Error("server scope check failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return false
	}
	if !allowed {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return false
	}
	return true
}

// listScopedServerIDs returns all server IDs accessible under filter.
func listScopedServerIDs(ctx context.Context, db *sql.DB, filter auth.AccessScopeFilter) ([]int64, error) {
	groupIDs := filter.GroupIDs
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	tagIDs := filter.TagIDs
	if tagIDs == nil {
		tagIDs = []int64{}
	}
	rows, err := db.QueryContext(ctx, sqlScopedServerIDs, groupIDs, tagIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}
