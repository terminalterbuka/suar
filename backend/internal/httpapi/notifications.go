package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"suar/internal/auth"
	"suar/internal/notifications"
)

const (
	defaultSSEHeartbeatInterval  = 25 * time.Second
	defaultSSERevalidateInterval = 30 * time.Second
	maxMarkReadBodyBytes         = 4096

	sqlScopedProbeIDs = `
		SELECT id
		FROM endpoint_probes
		WHERE (server_id IS NOT NULL AND server_id = ANY($1))
		   OR (group_id IS NOT NULL AND group_id = ANY($2))
		ORDER BY id ASC`
)

// NotificationsDeps wires the persistent store and live SSE hub for the
// Notification Center endpoints.
type NotificationsDeps struct {
	DB                 *sql.DB
	Store              *notifications.Store
	Hub                *notifications.Hub
	HeartbeatInterval  time.Duration
	RevalidateInterval time.Duration
}

type sseSessionHashRevalidator interface {
	IdentityBySessionHash(ctx context.Context, tokenHash string) (auth.Identity, error)
}

func revalidateSSESession(ctx context.Context, d Deps, rawToken, tokenHash string) (auth.Identity, bool, error) {
	if d.Auth == nil || tokenHash == "" {
		return auth.Identity{}, false, nil
	}
	if hr, ok := d.Auth.(sseSessionHashRevalidator); ok {
		id, err := hr.IdentityBySessionHash(ctx, tokenHash)
		return id, true, err
	}
	if ss, ok := d.Auth.(SessionService); ok && rawToken != "" {
		id, _, err := ss.AuthenticateSession(ctx, rawToken, false)
		return id, true, err
	}
	return auth.Identity{}, false, nil
}

func scopeFiltersEqual(a, b auth.AccessScopeFilter) bool {
	if a.Unrestricted != b.Unrestricted || len(a.GroupIDs) != len(b.GroupIDs) || len(a.TagIDs) != len(b.TagIDs) {
		return false
	}
	for i := range a.GroupIDs {
		if a.GroupIDs[i] != b.GroupIDs[i] {
			return false
		}
	}
	for i := range a.TagIDs {
		if a.TagIDs[i] != b.TagIDs[i] {
			return false
		}
	}
	return true
}

type markNotificationsReadRequest struct {
	LastReadID int64 `json:"lastReadId"`
	MarkAll    bool  `json:"markAll"`
}

type markNotificationsReadResponse struct {
	LastReadID  int64 `json:"lastReadId"`
	UnreadCount int64 `json:"unreadCount"`
}

type sseConnectedPayload struct {
	UnreadCount int64 `json:"unreadCount"`
	LastReadID  int64 `json:"lastReadId"`
}

func registerNotificationRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/events", requireAuth(d.Auth, handleNotificationEvents(d)))
	mux.HandleFunc("GET /api/v1/notifications", requireAuth(d.Auth, handleListNotifications(d)))
	mux.HandleFunc("POST /api/v1/notifications/read", requireAuth(d.Auth, handleMarkNotificationsRead(d)))
}

func resolveNotificationScopeIDs(ctx context.Context, db *sql.DB, filter auth.AccessScopeFilter) (notifications.ScopeIDs, error) {
	if filter.Unrestricted {
		return notifications.ScopeIDs{Unrestricted: true}, nil
	}
	if filter.IsEmpty() || db == nil {
		return notifications.ScopeIDs{
			Unrestricted: false,
			ServerIDs:    []int64{},
			ProbeIDs:     []int64{},
		}, nil
	}
	serverIDs, err := listScopedServerIDs(ctx, db, filter)
	if err != nil {
		return notifications.ScopeIDs{}, err
	}
	groupIDs := filter.GroupIDs
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	probeIDs, err := listScopedProbeIDs(ctx, db, serverIDs, groupIDs)
	if err != nil {
		return notifications.ScopeIDs{}, err
	}
	return notifications.ScopeIDs{
		Unrestricted: false,
		ServerIDs:    serverIDs,
		ProbeIDs:     probeIDs,
	}, nil
}

func listScopedProbeIDs(ctx context.Context, db *sql.DB, serverIDs, groupIDs []int64) ([]int64, error) {
	if serverIDs == nil {
		serverIDs = []int64{}
	}
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	rows, err := db.QueryContext(ctx, sqlScopedProbeIDs, serverIDs, groupIDs)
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

func handleListNotifications(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Notifications == nil || d.Notifications.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "notifications unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		limit := notifications.DefaultListLimit
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
				return
			}
			if v < 1 {
				v = 1
			}
			if v > notifications.MaxListLimit {
				v = notifications.MaxListLimit
			}
			limit = v
		}

		var beforeID int64
		if raw := strings.TrimSpace(r.URL.Query().Get("beforeId")); raw != "" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || v <= 0 {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid beforeId")
				return
			}
			beforeID = v
		}

		filter := auth.ScopeFilterFrom(r.Context())
		scopeIDs, err := resolveNotificationScopeIDs(r.Context(), d.Notifications.DB, filter)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("resolve notification scope failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		page, err := d.Notifications.Store.ListForScope(r.Context(), id.ID, scopeIDs, notifications.ListFilter{
			Limit:    limit,
			BeforeID: beforeID,
		})
		if err != nil {
			if d.Log != nil {
				d.Log.Error("list notifications failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if page.Items == nil {
			page.Items = make([]notifications.Notification, 0)
		}
		writeJSON(w, http.StatusOK, page)
	}
}

func handleMarkNotificationsRead(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Notifications == nil || d.Notifications.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "notifications unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxMarkReadBodyBytes)
		var req markNotificationsReadRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
		if !req.MarkAll && req.LastReadID <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "lastReadId or markAll is required")
			return
		}

		filter := auth.ScopeFilterFrom(r.Context())
		scopeIDs, err := resolveNotificationScopeIDs(r.Context(), d.Notifications.DB, filter)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("resolve notification scope failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		targetID := req.LastReadID
		if req.MarkAll {
			latestID, err := d.Notifications.Store.LatestIDForScope(r.Context(), scopeIDs)
			if err != nil {
				if d.Log != nil {
					d.Log.Error("latest notification id failed", "user_id", id.ID, "error", err)
				}
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			if latestID > targetID {
				targetID = latestID
			}
		}

		updatedLastRead, err := d.Notifications.Store.MarkReadUpTo(r.Context(), id.ID, targetID)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("mark notifications read failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		unreadCount, _, err := d.Notifications.Store.CountUnreadForScope(r.Context(), id.ID, scopeIDs)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("count unread notifications failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		writeJSON(w, http.StatusOK, markNotificationsReadResponse{
			LastReadID:  updatedLastRead,
			UnreadCount: unreadCount,
		})
	}
}

func handleNotificationEvents(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Notifications == nil || d.Notifications.Store == nil || d.Notifications.Hub == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "notification events unavailable")
			return
		}
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		rc := http.NewResponseController(w)

		filter := auth.ScopeFilterFrom(r.Context())
		scopeIDs, err := resolveNotificationScopeIDs(r.Context(), d.Notifications.DB, filter)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("resolve notification scope failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		unreadCount, lastReadID, err := d.Notifications.Store.CountUnreadForScope(r.Context(), id.ID, scopeIDs)
		if err != nil {
			if d.Log != nil {
				d.Log.Error("count unread notifications failed", "user_id", id.ID, "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		var lastEventID int64
		if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
			if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
				lastEventID = parsed
			}
		}

		streamCtx, streamCancel := context.WithCancel(r.Context())
		defer streamCancel()

		var rawSessionToken, sessionHash string
		if c, cErr := r.Cookie(auth.SessionCookieName); cErr == nil && c.Value != "" {
			rawSessionToken = c.Value
			sessionHash = auth.HashToken(c.Value)
		}

		var allow func(notifications.Notification) bool
		if !scopeIDs.Unrestricted {
			allow = scopeIDs.Allows
		}
		sub, err := d.Notifications.Hub.SubscribeWithSession(id.ID, sessionHash, streamCancel, allow)
		if err != nil {
			if errors.Is(err, notifications.ErrTooManyConnections) {
				w.Header().Set("Retry-After", "5")
				writeError(w, http.StatusTooManyRequests, "too_many_requests", "too many active notification streams")
				return
			}
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "notification stream unavailable")
			return
		}
		defer sub.Unsubscribe()

		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		if err := writeSSEEvent(w, 0, "connected", sseConnectedPayload{
			UnreadCount: unreadCount,
			LastReadID:  lastReadID,
		}); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}

		maxSentID := lastEventID
		if lastEventID > 0 {
			replayed, err := d.Notifications.Store.ListSinceIDForScope(streamCtx, scopeIDs, lastEventID, notifications.MaxReplayLimit)
			if err != nil {
				if d.Log != nil {
					d.Log.WarnContext(streamCtx, "sse replay failed", "user_id", id.ID, "last_event_id", lastEventID, "error", err)
				}
			} else {
				for _, n := range replayed {
					if err := writeSSEEvent(w, n.ID, "notification", n); err != nil {
						return
					}
					if err := rc.Flush(); err != nil {
						return
					}
					if n.ID > maxSentID {
						maxSentID = n.ID
					}
				}
			}
		}

		interval := d.Notifications.HeartbeatInterval
		if interval <= 0 {
			interval = defaultSSEHeartbeatInterval
		}
		revalidateInterval := d.Notifications.RevalidateInterval
		if revalidateInterval <= 0 {
			revalidateInterval = defaultSSERevalidateInterval
		}
		lastRevalidate := time.Now()
		currentFilter := filter
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-streamCtx.Done():
				return
			case n, open := <-sub.Events():
				if !open {
					return
				}
				if n.ID > 0 && n.ID <= maxSentID {
					continue
				}
				if n.ID > maxSentID {
					maxSentID = n.ID
				}
				if err := writeSSEEvent(w, n.ID, "notification", n); err != nil {
					return
				}
				if err := rc.Flush(); err != nil {
					return
				}
			case <-ticker.C:
				if sessionHash != "" && time.Since(lastRevalidate) >= revalidateInterval {
					lastRevalidate = time.Now()
					revalCtx, revalCancel := context.WithTimeout(streamCtx, 5*time.Second)
					freshID, checked, rErr := revalidateSSESession(revalCtx, d, rawSessionToken, sessionHash)
					if checked {
						if rErr != nil {
							revalCancel()
							return
						}
						freshFilter := freshID.ScopeFilter()
						if !scopeFiltersEqual(currentFilter, freshFilter) {
							if newScopeIDs, sErr := resolveNotificationScopeIDs(revalCtx, d.Notifications.DB, freshFilter); sErr == nil {
								currentFilter = freshFilter
								if newScopeIDs.Unrestricted {
									sub.SetAllow(nil)
								} else {
									sub.SetAllow(newScopeIDs.Allows)
								}
							} else {
								revalCancel()
								return
							}
						}
					}
					revalCancel()
				}
				if _, err := io.WriteString(w, ": heartbeat\n\n"); err != nil {
					return
				}
				if err := rc.Flush(); err != nil {
					return
				}
			}
		}
	}
}

func writeSSEEvent(w io.Writer, id int64, event string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if id > 0 {
		if _, err := fmt.Fprintf(w, "id: %d\n", id); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
	return err
}
