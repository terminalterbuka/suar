package httpapi

import (
	"context"
	"net/http"
	"strconv"

	"suar/internal/server"
)

type uptimeReader interface {
	GetServerUptime(ctx context.Context, serverID int64, days, limit int) (server.UptimeSummary, error)
}

func handleServerUptime(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}

		days := 30
		if raw := r.URL.Query().Get("days"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 90 {
				writeError(w, http.StatusBadRequest, "invalid_request", "days must be between 1 and 90")
				return
			}
			days = v
		}
		limit := 50
		if raw := r.URL.Query().Get("limit"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 200 {
				writeError(w, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
				return
			}
			limit = v
		}

		reader, ok := d.Servers.(uptimeReader)
		if !ok {
			writeError(w, http.StatusNotImplemented, "not_implemented", "uptime tracking unavailable")
			return
		}

		summary, err := reader.GetServerUptime(r.Context(), id, days, limit)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		writeJSON(w, http.StatusOK, summary)
	}
}
