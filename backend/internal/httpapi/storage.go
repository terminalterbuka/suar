package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
	"suar/internal/storage"
)

const (
	storageRefreshCooldown = 30 * time.Second
	storageRefreshWindow   = time.Minute
	storageRefreshMaxBurst = 6

	sqlStorageServerExists = `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)`

	sqlStorageScopedServerIDs = `
		SELECT DISTINCT server_id FROM (
			SELECT server_id FROM server_group_members WHERE group_id = ANY($1)
			UNION
			SELECT server_id FROM server_tag_members WHERE tag_id = ANY($2)
		) scoped
		ORDER BY server_id ASC`
)

// StorageRefresher runs an on-demand storage health poll for a single server.
type StorageRefresher interface {
	CollectAndStoreServer(ctx context.Context, serverID int64) (database.ServerStorageSnapshot, error)
}

// StorageDeps configures the storage health HTTP endpoints.
type StorageDeps struct {
	DB        *sql.DB
	Refresher StorageRefresher
	Now       func() time.Time
}

func (s *StorageDeps) clock() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

type storageRefreshLimiter struct {
	mu           sync.Mutex
	lastByServer map[int64]time.Time
	hitsByUser   map[int64][]time.Time
}

func newStorageRefreshLimiter() *storageRefreshLimiter {
	return &storageRefreshLimiter{
		lastByServer: make(map[int64]time.Time),
		hitsByUser:   make(map[int64][]time.Time),
	}
}

func (l *storageRefreshLimiter) allow(userID, serverID int64, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if last, ok := l.lastByServer[serverID]; ok {
		elapsed := now.Sub(last)
		if elapsed < storageRefreshCooldown {
			return false, ceilSeconds(storageRefreshCooldown - elapsed)
		}
	}

	cutoff := now.Add(-storageRefreshWindow)
	prev := l.hitsByUser[userID]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= storageRefreshMaxBurst {
		l.hitsByUser[userID] = kept
		wait := storageRefreshWindow - now.Sub(kept[0])
		return false, ceilSeconds(wait)
	}

	l.lastByServer[serverID] = now
	l.hitsByUser[userID] = append(kept, now)
	return true, 0
}

func ceilSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	sec := int(d / time.Second)
	if d%time.Second != 0 {
		sec++
	}
	if sec < 1 {
		return 1
	}
	return sec
}

type storageSnapshotResponse struct {
	Collected          bool                    `json:"collected"`
	ServerID           int64                   `json:"serverId"`
	OverallStatus      string                  `json:"overallStatus"`
	ZFSCapability      string                  `json:"zfsCapability"`
	MdadmCapability    string                  `json:"mdadmCapability"`
	SMARTCapability    string                  `json:"smartCapability"`
	ZFSPoolCount       int                     `json:"zfsPoolCount"`
	ZFSDegradedCount   int                     `json:"zfsDegradedCount"`
	MdadmArrayCount    int                     `json:"mdadmArrayCount"`
	MdadmDegradedCount int                     `json:"mdadmDegradedCount"`
	SMARTDeviceCount   int                     `json:"smartDeviceCount"`
	SMARTFailingCount  int                     `json:"smartFailingCount"`
	SMARTStandbyCount  int                     `json:"smartStandbyCount"`
	ErrorSummary       string                  `json:"errorSummary"`
	CollectedAt        *string                 `json:"collectedAt"`
	Payload            storage.SnapshotPayload `json:"payload"`
}

type storageSummaryCounts struct {
	Total            int `json:"total"`
	Healthy          int `json:"healthy"`
	Degraded         int `json:"degraded"`
	Failing          int `json:"failing"`
	PermissionDenied int `json:"permissionDenied"`
	Unsupported      int `json:"unsupported"`
	Error            int `json:"error"`
	Unknown          int `json:"unknown"`
}

type storageSummaryItem struct {
	ServerID           int64  `json:"serverId"`
	OverallStatus      string `json:"overallStatus"`
	ZFSCapability      string `json:"zfsCapability"`
	MdadmCapability    string `json:"mdadmCapability"`
	SMARTCapability    string `json:"smartCapability"`
	ZFSPoolCount       int    `json:"zfsPoolCount"`
	ZFSDegradedCount   int    `json:"zfsDegradedCount"`
	MdadmArrayCount    int    `json:"mdadmArrayCount"`
	MdadmDegradedCount int    `json:"mdadmDegradedCount"`
	SMARTDeviceCount   int    `json:"smartDeviceCount"`
	SMARTFailingCount  int    `json:"smartFailingCount"`
	SMARTStandbyCount  int    `json:"smartStandbyCount"`
	ErrorSummary       string `json:"errorSummary"`
	CollectedAt        string `json:"collectedAt"`
}

type storageSummaryResponse struct {
	Counts storageSummaryCounts `json:"counts"`
	Items  []storageSummaryItem `json:"items"`
}

func emptyStoragePayload() storage.SnapshotPayload {
	return storage.SnapshotPayload{
		SchemaVersion: storage.SchemaVersion,
		ZFS:           storage.ZFSSection{Capability: storage.CapabilityUnsupported, Pools: []storage.ZFSPool{}},
		Mdadm:         storage.MdadmSection{Capability: storage.CapabilityUnsupported, Arrays: []storage.MdadmArray{}},
		SMART:         storage.SMARTSection{Capability: storage.CapabilityUnsupported, Devices: []storage.SMARTDevice{}},
	}
}

func toStorageSnapshotResponse(snap database.ServerStorageSnapshot) storageSnapshotResponse {
	payload := emptyStoragePayload()
	if len(snap.Payload) > 0 {
		var decoded storage.SnapshotPayload
		if err := json.Unmarshal(snap.Payload, &decoded); err == nil {
			if decoded.SchemaVersion == 0 {
				decoded.SchemaVersion = storage.SchemaVersion
			}
			if decoded.ZFS.Pools == nil {
				decoded.ZFS.Pools = []storage.ZFSPool{}
			}
			if decoded.Mdadm.Arrays == nil {
				decoded.Mdadm.Arrays = []storage.MdadmArray{}
			}
			if decoded.SMART.Devices == nil {
				decoded.SMART.Devices = []storage.SMARTDevice{}
			}
			payload = decoded
		}
	}
	ts := snap.CollectedAt.UTC().Format(time.RFC3339)
	return storageSnapshotResponse{
		Collected:          true,
		ServerID:           snap.ServerID,
		OverallStatus:      snap.OverallStatus,
		ZFSCapability:      snap.ZFSCapability,
		MdadmCapability:    snap.MdadmCapability,
		SMARTCapability:    snap.SMARTCapability,
		ZFSPoolCount:       snap.ZFSPoolCount,
		ZFSDegradedCount:   snap.ZFSDegradedCount,
		MdadmArrayCount:    snap.MdadmArrayCount,
		MdadmDegradedCount: snap.MdadmDegradedCount,
		SMARTDeviceCount:   snap.SMARTDeviceCount,
		SMARTFailingCount:  snap.SMARTFailingCount,
		SMARTStandbyCount:  snap.SMARTStandbyCount,
		ErrorSummary:       snap.ErrorSummary,
		CollectedAt:        &ts,
		Payload:            payload,
	}
}

func registerStorageRoutes(mux *http.ServeMux, d Deps) {
	limiter := newStorageRefreshLimiter()
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersUpdate, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/storage/summary", read(handleStorageSummary(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/storage", read(handleGetServerStorage(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/storage/refresh", manage(handleRefreshServerStorage(d, limiter)))
}

func storageServerExists(ctx context.Context, db *sql.DB, serverID int64) (bool, error) {
	var exists bool
	if err := db.QueryRowContext(ctx, sqlStorageServerExists, serverID).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func ensureStorageServerAccess(w http.ResponseWriter, r *http.Request, d Deps, serverID int64) bool {
	exists, err := storageServerExists(r.Context(), d.Storage.DB, serverID)
	if err != nil {
		writeStorageInternalError(w, d, "check server exists failed", err)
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
	if d.ScopeChecker == nil {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return false
	}
	inScope, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, serverID)
	if err != nil {
		writeStorageInternalError(w, d, "check server scope failed", err)
		return false
	}
	if !inScope {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return false
	}
	return true
}

func handleGetServerStorage(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if !ensureStorageServerAccess(w, r, d, serverID) {
			return
		}

		snap, err := database.GetServerStorageSnapshot(r.Context(), d.Storage.DB, serverID)
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusOK, storageSnapshotResponse{
				Collected:       false,
				ServerID:        serverID,
				OverallStatus:   string(storage.StatusUnknown),
				ZFSCapability:   string(storage.CapabilityUnsupported),
				MdadmCapability: string(storage.CapabilityUnsupported),
				SMARTCapability: string(storage.CapabilityUnsupported),
				Payload:         emptyStoragePayload(),
			})
			return
		}
		if err != nil {
			writeStorageInternalError(w, d, "get storage snapshot failed", err)
			return
		}
		writeJSON(w, http.StatusOK, toStorageSnapshotResponse(snap))
	}
}

func handleStorageSummary(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter := auth.ScopeFilterFrom(r.Context())
		var (
			snaps []database.ServerStorageSnapshot
			err   error
		)
		if filter.Unrestricted {
			snaps, err = database.ListServerStorageSnapshotsAll(r.Context(), d.Storage.DB)
		} else if filter.IsEmpty() {
			snaps = []database.ServerStorageSnapshot{}
		} else {
			allowedIDs, scopeErr := listScopedStorageServerIDs(r.Context(), d.Storage.DB, filter)
			if scopeErr != nil {
				writeStorageInternalError(w, d, "list scoped servers failed", scopeErr)
				return
			}
			snaps, err = database.ListServerStorageSnapshotsByServerIDs(r.Context(), d.Storage.DB, allowedIDs)
		}
		if err != nil {
			writeStorageInternalError(w, d, "list storage summary failed", err)
			return
		}

		resp := storageSummaryResponse{
			Items: make([]storageSummaryItem, 0, len(snaps)),
		}
		resp.Counts.Total = len(snaps)
		for _, s := range snaps {
			switch s.OverallStatus {
			case string(storage.StatusHealthy):
				resp.Counts.Healthy++
			case string(storage.StatusDegraded):
				resp.Counts.Degraded++
			case string(storage.StatusFailing):
				resp.Counts.Failing++
			case string(storage.StatusPermissionDenied):
				resp.Counts.PermissionDenied++
			case string(storage.StatusUnsupported):
				resp.Counts.Unsupported++
			case string(storage.StatusError):
				resp.Counts.Error++
			default:
				resp.Counts.Unknown++
			}
			resp.Items = append(resp.Items, storageSummaryItem{
				ServerID:           s.ServerID,
				OverallStatus:      s.OverallStatus,
				ZFSCapability:      s.ZFSCapability,
				MdadmCapability:    s.MdadmCapability,
				SMARTCapability:    s.SMARTCapability,
				ZFSPoolCount:       s.ZFSPoolCount,
				ZFSDegradedCount:   s.ZFSDegradedCount,
				MdadmArrayCount:    s.MdadmArrayCount,
				MdadmDegradedCount: s.MdadmDegradedCount,
				SMARTDeviceCount:   s.SMARTDeviceCount,
				SMARTFailingCount:  s.SMARTFailingCount,
				SMARTStandbyCount:  s.SMARTStandbyCount,
				ErrorSummary:       s.ErrorSummary,
				CollectedAt:        s.CollectedAt.UTC().Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func listScopedStorageServerIDs(ctx context.Context, db *sql.DB, filter auth.AccessScopeFilter) ([]int64, error) {
	groupIDs := filter.GroupIDs
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	tagIDs := filter.TagIDs
	if tagIDs == nil {
		tagIDs = []int64{}
	}
	rows, err := db.QueryContext(ctx, sqlStorageScopedServerIDs, groupIDs, tagIDs)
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

func handleRefreshServerStorage(d Deps, limiter *storageRefreshLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if !ensureStorageServerAccess(w, r, d, serverID) {
			return
		}
		if d.Storage.Refresher == nil {
			writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "storage refresher unavailable")
			return
		}

		if allowed, retryAfter := limiter.allow(actorID, serverID, d.Storage.clock()); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "storage refresh rate limit exceeded", retryAfter)
			return
		}

		snap, err := d.Storage.Refresher.CollectAndStoreServer(r.Context(), serverID)
		if err != nil {
			if d.Log != nil {
				d.Log.WarnContext(r.Context(), "on-demand storage refresh failed", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusBadGateway, "storage_refresh_failed", "failed to collect storage health from server")
			return
		}
		writeJSON(w, http.StatusOK, toStorageSnapshotResponse(snap))
	}
}

func writeStorageInternalError(w http.ResponseWriter, d Deps, msg string, err error) {
	if d.Log != nil {
		d.Log.Error(msg, "error", err)
	}
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}
