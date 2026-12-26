package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"suar/internal/auth"
	"suar/internal/updates"
	"suar/internal/version"
)

const maxReleaseNotesAckBodyBytes = 1024

// UpdatesDeps wires the embedded offline release notes catalog and the
// admin-only GitHub release update checker.
type UpdatesDeps struct {
	Catalog        *updates.Catalog
	Checker        *updates.Checker
	CurrentVersion string
}

type releaseNotesAckResponse struct {
	LastSeenVersion string `json:"lastSeenVersion"`
	HasUnseen       bool   `json:"hasUnseen"`
}

func registerUpdatesRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/system/release-notes", requireAuth(d.Auth, handleGetReleaseNotes(d)))
	mux.HandleFunc("POST /api/v1/system/release-notes/ack", requireAuth(d.Auth, handleAckReleaseNotes(d)))
	mux.HandleFunc("GET /api/v1/system/update-status", requireAuth(d.Auth, requireAdminRole(handleGetUpdateStatus(d))))
}

func requireAdminRole(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if id.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "administrator role required")
			return
		}
		next(w, r)
	}
}

func (d Deps) currentReleaseVersion() string {
	if d.Updates != nil && strings.TrimSpace(d.Updates.CurrentVersion) != "" {
		return updates.NormalizeVersion(d.Updates.CurrentVersion)
	}
	return updates.NormalizeVersion(version.Get().Version)
}

func (d Deps) seedNewUserReleaseVersion(ctx context.Context, userID int64) {
	if userID <= 0 || d.Notifications == nil || d.Notifications.Store == nil {
		return
	}
	cur := d.currentReleaseVersion()
	if cur == "" {
		return
	}
	if err := d.Notifications.Store.SetLastSeenVersion(ctx, userID, cur); err != nil && d.Log != nil {
		d.Log.WarnContext(ctx, "seed new user last_seen_version failed", "user_id", userID, "version", cur, "error", err)
	}
}

func handleGetReleaseNotes(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Updates == nil || d.Updates.Catalog == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "release notes unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		var lastSeen string
		if d.Notifications != nil && d.Notifications.Store != nil {
			prefs, err := d.Notifications.Store.GetPrefs(r.Context(), id.ID)
			if err != nil {
				if d.Log != nil {
					d.Log.Error("load user release notes prefs failed", "user_id", id.ID, "error", err)
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			lastSeen = prefs.LastSeenVersion
		}

		resp := d.Updates.Catalog.BuildReleaseNotesResponse(d.currentReleaseVersion(), lastSeen)
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleAckReleaseNotes(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Updates == nil || d.Notifications == nil || d.Notifications.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "release notes preferences unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxReleaseNotesAckBodyBytes)
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
			return
		}
		trimmed := bytes.TrimSpace(rawBody)
		if len(trimmed) > 0 {
			var empty struct{}
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&empty); err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
				return
			}
		}

		cur := d.currentReleaseVersion()
		if err := d.Notifications.Store.SetLastSeenVersion(r.Context(), id.ID, cur); err != nil {
			if d.Log != nil {
				d.Log.Error("ack release notes failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		writeJSON(w, http.StatusOK, releaseNotesAckResponse{
			LastSeenVersion: cur,
			HasUnseen:       false,
		})
	}
}

func handleGetUpdateStatus(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Updates == nil || d.Updates.Checker == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "update checker unavailable")
			return
		}
		status := d.Updates.Checker.Check(r.Context())
		writeJSON(w, http.StatusOK, status)
	}
}
