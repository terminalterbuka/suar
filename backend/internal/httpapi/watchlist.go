package httpapi

import (
	"context"
	"errors"
	"net/http"

	"suar/internal/authz"
	"suar/internal/watchlist"
)

// WatchlistService is the API-facing contract for service/container watchlists.
type WatchlistService interface {
	GetServerWatchlist(ctx context.Context, serverID int64) (watchlist.ServerWatchlist, error)
	ReplaceServerWatchlist(ctx context.Context, serverID int64, mode string, items []watchlist.WatchlistItem, actorID *int64) (watchlist.ServerWatchlist, error)
	GetGroupWatchlist(ctx context.Context, groupID int64) (watchlist.GroupWatchlist, error)
	ReplaceGroupWatchlist(ctx context.Context, groupID int64, items []watchlist.WatchlistItem, actorID *int64) (watchlist.GroupWatchlist, error)
	LoadServiceSummaries(ctx context.Context, serverIDs []int64) (map[int64]watchlist.ServiceSummary, error)
}

type replaceServerWatchlistRequest struct {
	WatchlistMode string                    `json:"watchlistMode"`
	Items         []watchlist.WatchlistItem `json:"items"`
}

type replaceGroupWatchlistRequest struct {
	Items []watchlist.WatchlistItem `json:"items"`
}

func registerWatchlistRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersRead, d.Auth, h)
	}
	updateServer := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersUpdate, d.Auth, h)
	}
	organizeGroup := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersOrganize, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/servers/{id}/watchlist", read(handleGetServerWatchlist(d)))
	mux.HandleFunc("PUT /api/v1/servers/{id}/watchlist", updateServer(handleReplaceServerWatchlist(d)))
	mux.HandleFunc("GET /api/v1/groups/{id}/watchlist", read(handleGetGroupWatchlist(d)))
	mux.HandleFunc("PUT /api/v1/groups/{id}/watchlist", organizeGroup(handleReplaceGroupWatchlist(d)))
}

func writeWatchlistError(w http.ResponseWriter, d Deps, msg string, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, watchlist.ErrInvalidWatchlist) {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return true
	}
	if errors.Is(err, watchlist.ErrTargetNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "watchlist target not found")
		return true
	}
	d.Log.Error(msg, "error", err)
	writeError(w, http.StatusInternalServerError, "internal_error", msg)
	return true
}

func handleGetServerWatchlist(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		res, err := d.Watchlist.GetServerWatchlist(r.Context(), id)
		if writeWatchlistError(w, d, "get server watchlist failed", err) {
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleReplaceServerWatchlist(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		var req replaceServerWatchlistRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		res, err := d.Watchlist.ReplaceServerWatchlist(r.Context(), id, req.WatchlistMode, req.Items, actorID)
		if writeWatchlistError(w, d, "replace server watchlist failed", err) {
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleGetGroupWatchlist(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		res, err := d.Watchlist.GetGroupWatchlist(r.Context(), id)
		if writeWatchlistError(w, d, "get group watchlist failed", err) {
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleReplaceGroupWatchlist(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceGroupScope(w, r, id) {
			return
		}
		var req replaceGroupWatchlistRequest
		if !decodeBody(w, r, maxServersBody, &req) {
			return
		}
		var actorID *int64
		if identity, ok := IdentityFrom(r.Context()); ok {
			uid := identity.ID
			actorID = &uid
		}
		res, err := d.Watchlist.ReplaceGroupWatchlist(r.Context(), id, req.Items, actorID)
		if writeWatchlistError(w, d, "replace group watchlist failed", err) {
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}
