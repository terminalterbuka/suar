package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
	"suar/internal/network"
)

const (
	networkRefreshCooldown = 30 * time.Second
	networkRefreshWindow   = time.Minute
	networkRefreshMaxBurst = 6
	maxNetworkBaselineBody = 128 << 10
	maxNetworkBaselineRows = 500
	maxNetworkBaselineNote = 120
)

// NetworkRefresher triggers an immediate on-demand network exposure scan.
type NetworkRefresher interface {
	RefreshServer(ctx context.Context, serverID int64) (*network.CollectedResult, error)
}

// NetworkAlertEvaluator evaluates alert rules against a collected or re-evaluated
// network exposure snapshot (used on PUT /baseline for immediate auto-resolve).
type NetworkAlertEvaluator interface {
	EvaluateNetworkSnapshot(ctx context.Context, res network.CollectedResult) error
}

// NetworkAuditWriter persists network baseline change audit events inside the write transaction (fail-closed).
type NetworkAuditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// NetworkDeps configures the network exposure & firewall visibility HTTP endpoints.
type NetworkDeps struct {
	DB             *sql.DB
	Refresher      NetworkRefresher
	AlertEvaluator NetworkAlertEvaluator
	Audit          NetworkAuditWriter
	Now            func() time.Time
}

func (n *NetworkDeps) clock() time.Time {
	if n != nil && n.Now != nil {
		return n.Now().UTC()
	}
	return time.Now().UTC()
}

type networkRefreshLimiter struct {
	mu           sync.Mutex
	lastByServer map[int64]time.Time
	hitsByUser   map[int64][]time.Time
}

func newNetworkRefreshLimiter() *networkRefreshLimiter {
	return &networkRefreshLimiter{
		lastByServer: make(map[int64]time.Time),
		hitsByUser:   make(map[int64][]time.Time),
	}
}

func (l *networkRefreshLimiter) allow(userID, serverID int64, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if last, ok := l.lastByServer[serverID]; ok {
		elapsed := now.Sub(last)
		if elapsed < networkRefreshCooldown {
			return false, ceilSeconds(networkRefreshCooldown - elapsed)
		}
	}

	cutoff := now.Add(-networkRefreshWindow)
	prev := l.hitsByUser[userID]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= networkRefreshMaxBurst {
		l.hitsByUser[userID] = kept
		wait := networkRefreshWindow - now.Sub(kept[0])
		return false, ceilSeconds(wait)
	}

	l.lastByServer[serverID] = now
	l.hitsByUser[userID] = append(kept, now)
	return true, 0
}

type networkBaselineEntryDTO struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Note     string `json:"note,omitempty"`
}

type networkBaselineResponse struct {
	Initialized bool                      `json:"initialized"`
	Source      string                    `json:"source,omitempty"`
	UpdatedAt   *string                   `json:"updatedAt,omitempty"`
	Entries     []networkBaselineEntryDTO `json:"entries"`
}

type networkSnapshotResponse struct {
	Collected             bool                    `json:"collected"`
	ServerID              int64                   `json:"serverId"`
	OverallStatus         string                  `json:"overallStatus"`
	SocketsCapability     string                  `json:"socketsCapability"`
	FirewallCapability    string                  `json:"firewallCapability"`
	FirewallBackend       string                  `json:"firewallBackend"`
	FirewallStatus        string                  `json:"firewallStatus"`
	TotalListeningCount   int                     `json:"totalListeningCount"`
	WildcardPortCount     int                     `json:"wildcardPortCount"`
	PublicPortCount       int                     `json:"publicPortCount"`
	PrivatePortCount      int                     `json:"privatePortCount"`
	LoopbackPortCount     int                     `json:"loopbackPortCount"`
	DriftPortCount        int                     `json:"driftPortCount"`
	SensitiveExposedCount int                     `json:"sensitiveExposedCount"`
	ErrorSummary          string                  `json:"errorSummary"`
	CollectedAt           *string                 `json:"collectedAt"`
	Payload               network.SnapshotPayload `json:"payload"`
	Baseline              networkBaselineResponse `json:"baseline"`
}

type networkSummaryCounts struct {
	Total            int `json:"total"`
	Healthy          int `json:"healthy"`
	Drift            int `json:"drift"`
	FirewallInactive int `json:"firewallInactive"`
	PermissionDenied int `json:"permissionDenied"`
	Unsupported      int `json:"unsupported"`
	Error            int `json:"error"`
	Unknown          int `json:"unknown"`
}

type networkSummaryItem struct {
	ServerID              int64  `json:"serverId"`
	OverallStatus         string `json:"overallStatus"`
	FirewallBackend       string `json:"firewallBackend"`
	FirewallStatus        string `json:"firewallStatus"`
	WildcardPortCount     int    `json:"wildcardPortCount"`
	PublicPortCount       int    `json:"publicPortCount"`
	DriftPortCount        int    `json:"driftPortCount"`
	SensitiveExposedCount int    `json:"sensitiveExposedCount"`
	ErrorSummary          string `json:"errorSummary"`
	CollectedAt           string `json:"collectedAt"`
}

type networkSummaryResponse struct {
	Counts networkSummaryCounts `json:"counts"`
	Items  []networkSummaryItem `json:"items"`
}

type replaceNetworkBaselineRequest struct {
	Entries []networkBaselineEntryDTO `json:"entries"`
}

func emptyNetworkPayload() network.SnapshotPayload {
	return network.SnapshotPayload{
		SchemaVersion:     network.SchemaVersion,
		SocketsCapability: network.CapabilityUnsupported,
		Sockets:           []network.ListeningSocket{},
		DriftPorts:        []network.DriftPort{},
		Firewall: network.FirewallInfo{
			Capability: network.CapabilityUnsupported,
			Backend:    network.FirewallBackendNone,
			Status:     network.FirewallStatusUnsupported,
		},
	}
}

func toNetworkBaselineResponse(rec *database.ServerNetworkBaselineRecord) networkBaselineResponse {
	resp := networkBaselineResponse{
		Entries: make([]networkBaselineEntryDTO, 0),
	}
	if rec == nil {
		return resp
	}
	resp.Initialized = rec.Initialized
	resp.Source = rec.Source
	if !rec.UpdatedAt.IsZero() {
		ts := rec.UpdatedAt.UTC().Format(time.RFC3339)
		resp.UpdatedAt = &ts
	}
	for _, e := range rec.Entries {
		resp.Entries = append(resp.Entries, networkBaselineEntryDTO{
			Protocol: e.Protocol,
			Port:     e.Port,
			Note:     e.Note,
		})
	}
	return resp
}

func decodeNetworkPayload(raw json.RawMessage) network.SnapshotPayload {
	payload := emptyNetworkPayload()
	if len(raw) == 0 {
		return payload
	}
	var decoded network.SnapshotPayload
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return payload
	}
	if decoded.SchemaVersion == 0 {
		decoded.SchemaVersion = network.SchemaVersion
	}
	if decoded.Sockets == nil {
		decoded.Sockets = []network.ListeningSocket{}
	}
	if decoded.DriftPorts == nil {
		decoded.DriftPorts = []network.DriftPort{}
	}
	if decoded.SocketsCapability == "" {
		decoded.SocketsCapability = network.CapabilityUnsupported
	}
	if decoded.Firewall.Backend == "" {
		decoded.Firewall.Backend = network.FirewallBackendNone
	}
	if decoded.Firewall.Status == "" {
		decoded.Firewall.Status = network.FirewallStatusUnknown
	}
	if decoded.Firewall.Capability == "" {
		decoded.Firewall.Capability = network.CapabilityUnsupported
	}
	return decoded
}

func toNetworkSnapshotResponse(snap *database.ServerNetworkSnapshotRecord, base *database.ServerNetworkBaselineRecord) networkSnapshotResponse {
	ts := snap.CollectedAt.UTC().Format(time.RFC3339)
	return networkSnapshotResponse{
		Collected:             true,
		ServerID:              snap.ServerID,
		OverallStatus:         snap.OverallStatus,
		SocketsCapability:     snap.SocketsCapability,
		FirewallCapability:    snap.FirewallCapability,
		FirewallBackend:       snap.FirewallBackend,
		FirewallStatus:        snap.FirewallStatus,
		TotalListeningCount:   snap.TotalListeningCount,
		WildcardPortCount:     snap.WildcardPortCount,
		PublicPortCount:       snap.PublicPortCount,
		PrivatePortCount:      snap.PrivatePortCount,
		LoopbackPortCount:     snap.LoopbackPortCount,
		DriftPortCount:        snap.DriftPortCount,
		SensitiveExposedCount: snap.SensitiveExposedCount,
		ErrorSummary:          snap.ErrorSummary,
		CollectedAt:           &ts,
		Payload:               decodeNetworkPayload(snap.PayloadJSON),
		Baseline:              toNetworkBaselineResponse(base),
	}
}

func registerNetworkRoutes(mux *http.ServeMux, d Deps) {
	limiter := newNetworkRefreshLimiter()
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersUpdate, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/network/summary", read(handleNetworkSummary(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/network", read(handleGetServerNetwork(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/network/refresh", manage(handleRefreshServerNetwork(d, limiter)))
	mux.HandleFunc("PUT /api/v1/servers/{id}/network/baseline", manage(handleReplaceServerNetworkBaseline(d)))
}

// ensureNetworkServerAccess verifies that serverID exists AND falls within the
// caller's AccessScope, returning 404 in both cases so existence never leaks.
func ensureNetworkServerAccess(w http.ResponseWriter, r *http.Request, d Deps, serverID int64) bool {
	exists, err := storageServerExists(r.Context(), d.Network.DB, serverID)
	if err != nil {
		writeStorageInternalError(w, d, "check network server exists failed", err)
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
		writeStorageInternalError(w, d, "network server scope check failed", err)
		return false
	}
	if !allowed {
		writeError(w, http.StatusNotFound, "not_found", "server not found")
		return false
	}
	return true
}

func handleGetServerNetwork(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if !ensureNetworkServerAccess(w, r, d, serverID) {
			return
		}

		base, err := database.GetServerNetworkBaseline(r.Context(), d.Network.DB, serverID)
		if err != nil {
			writeStorageInternalError(w, d, "get network baseline failed", err)
			return
		}
		snap, err := database.GetServerNetworkSnapshot(r.Context(), d.Network.DB, serverID)
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusOK, networkSnapshotResponse{
				Collected:          false,
				ServerID:           serverID,
				OverallStatus:      string(network.StatusUnknown),
				SocketsCapability:  string(network.CapabilityUnsupported),
				FirewallCapability: string(network.CapabilityUnsupported),
				FirewallBackend:    string(network.FirewallBackendNone),
				FirewallStatus:     string(network.FirewallStatusUnknown),
				Payload:            emptyNetworkPayload(),
				Baseline:           toNetworkBaselineResponse(base),
			})
			return
		}
		if err != nil {
			writeStorageInternalError(w, d, "get network snapshot failed", err)
			return
		}
		writeJSON(w, http.StatusOK, toNetworkSnapshotResponse(snap, base))
	}
}

func handleNetworkSummary(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter := auth.ScopeFilterFrom(r.Context())
		var (
			snaps []database.ServerNetworkSnapshotSummary
			err   error
		)
		if filter.Unrestricted {
			snaps, err = database.ListServerNetworkSnapshots(r.Context(), d.Network.DB)
		} else if filter.IsEmpty() {
			snaps = []database.ServerNetworkSnapshotSummary{}
		} else {
			allowedIDs, scopeErr := listScopedStorageServerIDs(r.Context(), d.Network.DB, filter)
			if scopeErr != nil {
				writeStorageInternalError(w, d, "list scoped network servers failed", scopeErr)
				return
			}
			snaps, err = database.ListServerNetworkSnapshotsByIDs(r.Context(), d.Network.DB, allowedIDs)
		}
		if err != nil {
			writeStorageInternalError(w, d, "list network summary failed", err)
			return
		}

		resp := networkSummaryResponse{
			Items: make([]networkSummaryItem, 0, len(snaps)),
		}
		resp.Counts.Total = len(snaps)
		for _, s := range snaps {
			switch s.OverallStatus {
			case string(network.StatusHealthy):
				resp.Counts.Healthy++
			case string(network.StatusDrift):
				resp.Counts.Drift++
			case string(network.StatusFirewallInactive):
				resp.Counts.FirewallInactive++
			case string(network.StatusPermissionDenied):
				resp.Counts.PermissionDenied++
			case string(network.StatusUnsupported):
				resp.Counts.Unsupported++
			case string(network.StatusError):
				resp.Counts.Error++
			default:
				resp.Counts.Unknown++
			}
			resp.Items = append(resp.Items, networkSummaryItem{
				ServerID:              s.ServerID,
				OverallStatus:         s.OverallStatus,
				FirewallBackend:       s.FirewallBackend,
				FirewallStatus:        s.FirewallStatus,
				WildcardPortCount:     s.WildcardPortCount,
				PublicPortCount:       s.PublicPortCount,
				DriftPortCount:        s.DriftPortCount,
				SensitiveExposedCount: s.SensitiveExposedCount,
				ErrorSummary:          s.ErrorSummary,
				CollectedAt:           s.CollectedAt.UTC().Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleRefreshServerNetwork(d Deps, limiter *networkRefreshLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if !ensureNetworkServerAccess(w, r, d, serverID) {
			return
		}
		if d.Network.Refresher == nil {
			writeError(w, http.StatusServiceUnavailable, "network_unavailable", "network refresher unavailable")
			return
		}

		if allowed, retryAfter := limiter.allow(actorID, serverID, d.Network.clock()); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "network refresh rate limit exceeded", retryAfter)
			return
		}

		res, err := d.Network.Refresher.RefreshServer(r.Context(), serverID)
		if err != nil {
			if d.Log != nil {
				d.Log.WarnContext(r.Context(), "on-demand network refresh failed", "server_id", serverID, "error", err)
			}
			writeError(w, http.StatusBadGateway, "network_refresh_failed", "failed to collect network exposure from server")
			return
		}

		base, err := database.GetServerNetworkBaseline(r.Context(), d.Network.DB, serverID)
		if err != nil {
			writeStorageInternalError(w, d, "get network baseline after refresh failed", err)
			return
		}
		writeJSON(w, http.StatusOK, toNetworkSnapshotResponse(&res.Snapshot, base))
	}
}

func normalizeNetworkBaselineEntries(raw []networkBaselineEntryDTO) ([]database.NetworkBaselineEntry, error) {
	if len(raw) > maxNetworkBaselineRows {
		return nil, errors.New("entries exceeds maximum of 500 items")
	}
	type key struct {
		proto string
		port  int
	}
	seen := make(map[key]struct{}, len(raw))
	out := make([]database.NetworkBaselineEntry, 0, len(raw))
	for _, e := range raw {
		proto := strings.ToLower(strings.TrimSpace(e.Protocol))
		if proto != "tcp" && proto != "udp" {
			return nil, errors.New("protocol must be tcp or udp")
		}
		if e.Port < 1 || e.Port > 65535 {
			return nil, errors.New("port must be between 1 and 65535")
		}
		note := strings.TrimSpace(e.Note)
		if utf8.RuneCountInString(note) > maxNetworkBaselineNote {
			return nil, errors.New("note must be at most 120 characters")
		}
		k := key{proto: proto, port: e.Port}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, database.NetworkBaselineEntry{
			Protocol: proto,
			Port:     e.Port,
			Note:     note,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Protocol < out[j].Protocol
	})
	return out, nil
}

func handleReplaceServerNetworkBaseline(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		serverID, ok := parseID(w, r)
		if !ok {
			return
		}
		if !ensureNetworkServerAccess(w, r, d, serverID) {
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxNetworkBaselineBody)
		var req replaceNetworkBaselineRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}

		entries, err := normalizeNetworkBaselineEntries(req.Entries)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}

		if d.Network.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		tx, err := d.Network.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeStorageInternalError(w, d, "begin network baseline tx failed", err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		if err := database.ReplaceServerNetworkBaselineTx(r.Context(), tx, serverID, entries); err != nil {
			writeStorageInternalError(w, d, "replace network baseline failed", err)
			return
		}

		uid := actorID
		sid := serverID
		if aerr := d.Network.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &uid,
			Action:       audit.ActionNetworkBaselineUpdated,
			ResourceType: audit.ResourceTypeServer,
			ResourceID:   &sid,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata: map[string]any{
				"server_id":   serverID,
				"entry_count": len(entries),
			},
			CreatedAt: d.Network.clock(),
		}); aerr != nil {
			if d.Log != nil {
				d.Log.ErrorContext(r.Context(), "network baseline audit insert failed", "server_id", serverID, "error", aerr)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		if err := tx.Commit(); err != nil {
			writeStorageInternalError(w, d, "commit network baseline tx failed", err)
			return
		}

		updatedBase, err := database.GetServerNetworkBaseline(r.Context(), d.Network.DB, serverID)
		if err != nil {
			writeStorageInternalError(w, d, "get updated network baseline failed", err)
			return
		}

		snap, err := database.GetServerNetworkSnapshot(r.Context(), d.Network.DB, serverID)
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusOK, networkSnapshotResponse{
				Collected:          false,
				ServerID:           serverID,
				OverallStatus:      string(network.StatusUnknown),
				SocketsCapability:  string(network.CapabilityUnsupported),
				FirewallCapability: string(network.CapabilityUnsupported),
				FirewallBackend:    string(network.FirewallBackendNone),
				FirewallStatus:     string(network.FirewallStatusUnknown),
				Payload:            emptyNetworkPayload(),
				Baseline:           toNetworkBaselineResponse(updatedBase),
			})
			return
		}
		if err != nil {
			writeStorageInternalError(w, d, "get network snapshot for baseline re-eval failed", err)
			return
		}

		// Immediately re-evaluate the latest persisted snapshot against the new baseline
		// and notify the alert evaluator so resolved public_port_drift alerts clear right away.
		existingPayload := decodeNetworkPayload(snap.PayloadJSON)
		netEntries := make([]network.BaselineEntry, len(updatedBase.Entries))
		for i, e := range updatedBase.Entries {
			netEntries[i] = network.BaselineEntry{Protocol: e.Protocol, Port: e.Port, Note: e.Note}
		}
		evaluated := network.EvaluateSnapshot(
			existingPayload.Sockets,
			existingPayload.SocketsCapability,
			existingPayload.ProcessAttributionAvailable,
			existingPayload.Firewall,
			netEntries,
			true,
			snap.ErrorSummary,
		)
		rawPayload, mErr := json.Marshal(evaluated.Payload)
		if mErr != nil {
			writeStorageInternalError(w, d, "marshal re-evaluated network payload failed", mErr)
			return
		}
		updatedSnap := database.ServerNetworkSnapshotRecord{
			ServerID:              serverID,
			OverallStatus:         string(evaluated.OverallStatus),
			SocketsCapability:     string(evaluated.SocketsCapability),
			FirewallCapability:    string(evaluated.FirewallCapability),
			FirewallBackend:       string(evaluated.FirewallBackend),
			FirewallStatus:        string(evaluated.FirewallStatus),
			TotalListeningCount:   evaluated.TotalListeningCount,
			WildcardPortCount:     evaluated.WildcardPortCount,
			PublicPortCount:       evaluated.PublicPortCount,
			PrivatePortCount:      evaluated.PrivatePortCount,
			LoopbackPortCount:     evaluated.LoopbackPortCount,
			DriftPortCount:        evaluated.DriftPortCount,
			SensitiveExposedCount: evaluated.SensitiveExposedCount,
			ErrorSummary:          evaluated.ErrorSummary,
			PayloadJSON:           rawPayload,
			CollectedAt:           snap.CollectedAt,
		}
		if err := database.UpsertServerNetworkSnapshot(r.Context(), d.Network.DB, updatedSnap); err != nil {
			writeStorageInternalError(w, d, "upsert re-evaluated network snapshot failed", err)
			return
		}

		if d.Network.AlertEvaluator != nil {
			if evalErr := d.Network.AlertEvaluator.EvaluateNetworkSnapshot(r.Context(), network.CollectedResult{
				ServerID:    serverID,
				Snapshot:    updatedSnap,
				Payload:     evaluated.Payload,
				CollectedAt: updatedSnap.CollectedAt,
			}); evalErr != nil && d.Log != nil {
				d.Log.WarnContext(r.Context(), "network alert re-evaluation failed", "server_id", serverID, "error", evalErr)
			}
		}

		writeJSON(w, http.StatusOK, toNetworkSnapshotResponse(&updatedSnap, updatedBase))
	}
}
