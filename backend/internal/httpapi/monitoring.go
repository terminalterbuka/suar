package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"suar/internal/authz"
	"suar/internal/server"
)

// MonitoringService is the narrow surface the HTTP layer needs. The concrete
// service lives in internal/monitorsvc and is injected through Deps.
type MonitoringService interface {
	ReserveManual(ctx context.Context, serverID int64) (MonitoringReservation, error)
	CooldownRemaining(serverID int64) time.Duration
}

// MonitoringReservation is the per-request view of a monitoring job.
type MonitoringReservation interface {
	Wait(ctx context.Context) error
	Outcome() (accepted bool, code, jobID string)
	Accept() error
	Abort(reason string)
	Done()
	Joined() bool
	WriteRequestedAudit(actor int64) error
}

const (
	maxRefreshBody = 4 << 10

	refreshStateAccepted    = "accepted"
	refreshCodeShuttingDown = "shutting_down"
	refreshCodeAuditFailed  = "audit_failed"
	refreshCodeInternal     = "internal_invariant"
)

type refreshResponse struct {
	ID             string `json:"jobId"`
	ServerID       int64  `json:"serverId"`
	State          string `json:"state"`
	JoinedExisting bool   `json:"joinedExisting"`
}

// decodeEmptyRefreshBody accepts an empty body or exactly one empty JSON
// object. It rejects null, trailing values, scalars, arrays, unknown fields,
// non-empty objects and oversized bodies.
func decodeEmptyRefreshBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRefreshBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return true
	}
	if bytes.Equal(trimmed, []byte("null")) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var empty struct{}
	if err := dec.Decode(&empty); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	var extra struct{}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body")
		return false
	}
	return true
}

func registerMonitoringRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("POST /api/v1/servers/{id}/monitoring/refresh",
		requirePermission(authz.MonitoringRefresh, d.Auth, handleRefresh(d)))
}

func handleRefresh(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !decodeEmptyRefreshBody(w, r) {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		identity, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if _, err := d.Servers.Get(r.Context(), id); err != nil {
			writeServiceError(w, d.Log, err)
			return
		}

		reservation, err := d.Monitoring.ReserveManual(r.Context(), id)
		if err != nil {
			writeRefreshError(w, d.Log, d.Monitoring, id, err)
			return
		}
		defer reservation.Done()

		if reservation.Joined() {
			if err := reservation.Wait(r.Context()); err != nil {
				// Client context ended while waiting; the owner and job are
				// unaffected. No response is written to a departed client.
				return
			}
			accepted, code, jobID := reservation.Outcome()
			if !accepted {
				writeDecisionError(w, code)
				return
			}
			if err := reservation.WriteRequestedAudit(identity.ID); err != nil {
				writeRefreshError(w, d.Log, d.Monitoring, id, err)
				return
			}
			writeRefreshAccepted(w, jobID, id, true)
			return
		}

		if err := reservation.WriteRequestedAudit(identity.ID); err != nil {
			reservation.Abort(refreshCodeAuditFailed)
			writeRefreshError(w, d.Log, d.Monitoring, id, err)
			return
		}
		if err := reservation.Accept(); err != nil {
			writeRefreshError(w, d.Log, d.Monitoring, id, err)
			return
		}
		accepted, code, jobID := reservation.Outcome()
		if !accepted {
			writeDecisionError(w, code)
			return
		}
		writeRefreshAccepted(w, jobID, id, false)
	}
}

func writeRefreshAccepted(w http.ResponseWriter, jobID string, serverID int64, joined bool) {
	writeJSON(w, http.StatusAccepted, refreshResponse{
		ID:             jobID,
		ServerID:       serverID,
		State:          refreshStateAccepted,
		JoinedExisting: joined,
	})
}

func writeDecisionError(w http.ResponseWriter, code string) {
	switch code {
	case refreshCodeShuttingDown:
		writeError(w, http.StatusServiceUnavailable, "shutting_down", "monitoring is shutting down")
	case refreshCodeAuditFailed:
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "requested audit unavailable")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func writeRefreshError(w http.ResponseWriter, log *slog.Logger, svc MonitoringService, serverID int64, err error) {
	var coder interface{ RefreshCode() string }
	switch {
	case errors.As(err, &coder):
		switch coder.RefreshCode() {
		case "cooldown_active":
			retry := svc.CooldownRemaining(serverID)
			seconds := int(retry / time.Second)
			if retry > time.Duration(seconds)*time.Second {
				seconds++
			}
			writeErrorWithRetry(w, http.StatusConflict, "cooldown_active", "refresh cooldown active", seconds)
		case "queue_full":
			writeError(w, http.StatusTooManyRequests, "queue_full", "monitoring queue full")
		case "shutting_down":
			writeError(w, http.StatusServiceUnavailable, "shutting_down", "monitoring is shutting down")
		case "audit_unavailable":
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "requested audit unavailable")
		default:
			log.Error("monitoring refresh admission error", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
	case errors.Is(err, server.ErrNoServer):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	default:
		log.Error("monitoring refresh error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}
