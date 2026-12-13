package httpapi

import (
	"context"
	"net/http"

	"suar/internal/auth"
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
