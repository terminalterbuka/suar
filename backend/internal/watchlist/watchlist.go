package watchlist

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"suar/internal/audit"
)

const (
	RuntimeSystemd = "systemd"
	RuntimeDocker  = "docker"
	RuntimePodman  = "podman"

	ModeInherit  = "inherit"
	ModeOverride = "override"

	ScopeServer = "server"
	ScopeGroup  = "group"

	StatusActive      = "active"
	StatusInactive    = "inactive"
	StatusFailed      = "failed"
	StatusNotFound    = "not_found"
	StatusUnavailable = "unavailable"
	StatusUnknown     = "unknown"

	MaxWatchlistItems = 30
)

var (
	unitNameRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$`)

	ErrInvalidWatchlist = errors.New("invalid watchlist")
	ErrTargetNotFound   = errors.New("watchlist target not found")
)

type WatchlistItem struct {
	ID          int64  `json:"id,omitempty"`
	ScopeType   string `json:"scopeType,omitempty"`
	TargetID    int64  `json:"targetId,omitempty"`
	Runtime     string `json:"runtime"`
	UnitName    string `json:"unitName"`
	DisplayName string `json:"displayName"`
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source,omitempty"`
}

type ServiceStatus struct {
	ServerID  int64     `json:"serverId"`
	Runtime   string    `json:"runtime"`
	UnitName  string    `json:"unitName"`
	Status    string    `json:"status"`
	Detail    string    `json:"detail"`
	CheckedAt time.Time `json:"checkedAt"`
	ChangedAt time.Time `json:"changedAt"`
}

type ServiceSummary struct {
	Total  int `json:"total"`
	Active int `json:"active"`
	Down   int `json:"down"`
}

type ServerWatchlist struct {
	ServerID       int64           `json:"serverId"`
	WatchlistMode  string          `json:"watchlistMode"`
	ServerItems    []WatchlistItem `json:"serverItems"`
	EffectiveItems []WatchlistItem `json:"effectiveItems"`
	Statuses       []ServiceStatus `json:"statuses"`
}

type GroupWatchlist struct {
	GroupID int64           `json:"groupId"`
	Items   []WatchlistItem `json:"items"`
}

type ItemKey struct {
	Runtime  string
	UnitName string
}

// ValidateRuntime checks that runtime is one of systemd, docker, or podman.
func ValidateRuntime(runtime string) error {
	switch runtime {
	case RuntimeSystemd, RuntimeDocker, RuntimePodman:
		return nil
	default:
		return fmt.Errorf("%w: unsupported runtime %q", ErrInvalidWatchlist, runtime)
	}
}

// ValidateUnitName enforces strict allowlist regex to prevent command injection.
func ValidateUnitName(name string) error {
	if !unitNameRegex.MatchString(name) {
		return fmt.Errorf("%w: invalid unit name %q", ErrInvalidWatchlist, name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("%w: invalid unit name %q", ErrInvalidWatchlist, name)
	}
	return nil
}

// ValidateMode validates watchlist_mode ('inherit' | 'override').
func ValidateMode(mode string) error {
	if mode != ModeInherit && mode != ModeOverride {
		return fmt.Errorf("%w: invalid mode %q", ErrInvalidWatchlist, mode)
	}
	return nil
}

// ValidateItems checks count limit, runtime/unit allowlist, and deduplicates.
func ValidateItems(items []WatchlistItem) ([]WatchlistItem, error) {
	if len(items) > MaxWatchlistItems {
		return nil, fmt.Errorf("%w: exceeds maximum of %d items", ErrInvalidWatchlist, MaxWatchlistItems)
	}
	seen := make(map[ItemKey]struct{}, len(items))
	out := make([]WatchlistItem, 0, len(items))
	for _, it := range items {
		it.Runtime = strings.ToLower(strings.TrimSpace(it.Runtime))
		it.UnitName = strings.TrimSpace(it.UnitName)
		it.DisplayName = strings.TrimSpace(it.DisplayName)
		if err := ValidateRuntime(it.Runtime); err != nil {
			return nil, err
		}
		if err := ValidateUnitName(it.UnitName); err != nil {
			return nil, err
		}
		key := ItemKey{Runtime: it.Runtime, UnitName: it.UnitName}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, it)
	}
	return out, nil
}

// BuildSystemdCommand returns a safe read-only systemctl show command for validated units.
func BuildSystemdCommand(units []string) (string, error) {
	if len(units) == 0 {
		return "", nil
	}
	for _, u := range units {
		if err := ValidateUnitName(u); err != nil {
			return "", err
		}
	}
	return "systemctl show --property=Id,LoadState,ActiveState,SubState --no-pager -- " + strings.Join(units, " "), nil
}

// ParseSystemdShowOutput maps systemctl show output blocks to ServiceStatus rows.
func ParseSystemdShowOutput(units []string, stdout string, available bool, now time.Time) []ServiceStatus {
	out := make([]ServiceStatus, 0, len(units))
	if !available {
		for _, u := range units {
			out = append(out, ServiceStatus{
				Runtime:   RuntimeSystemd,
				UnitName:  u,
				Status:    StatusUnavailable,
				Detail:    "systemctl not available",
				CheckedAt: now,
				ChangedAt: now,
			})
		}
		return out
	}

	blocks := strings.Split(strings.TrimSpace(stdout), "\n\n")
	parsed := make(map[string]ServiceStatus, len(blocks))
	for _, block := range blocks {
		props := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok {
				props[k] = v
			}
		}
		id := props["Id"]
		if id == "" {
			continue
		}
		loadState := props["LoadState"]
		activeState := props["ActiveState"]
		subState := props["SubState"]
		status := StatusInactive
		switch {
		case loadState == "not-found":
			status = StatusNotFound
		case activeState == "active":
			status = StatusActive
		case activeState == "failed":
			status = StatusFailed
		default:
			status = StatusInactive
		}
		detail := strings.TrimSpace(activeState + "/" + subState)
		if loadState == "not-found" {
			detail = "not-found"
		}
		parsed[id] = ServiceStatus{
			Runtime:   RuntimeSystemd,
			UnitName:  id,
			Status:    status,
			Detail:    detail,
			CheckedAt: now,
			ChangedAt: now,
		}
	}

	for _, u := range units {
		if st, ok := parsed[u]; ok {
			out = append(out, st)
			continue
		}
		if st, ok := parsed[u+".service"]; ok {
			st.UnitName = u
			out = append(out, st)
			continue
		}
		out = append(out, ServiceStatus{
			Runtime:   RuntimeSystemd,
			UnitName:  u,
			Status:    StatusNotFound,
			Detail:    "not-found",
			CheckedAt: now,
			ChangedAt: now,
		})
	}
	return out
}

// BuildContainerCommand returns a safe read-only docker/podman ps -a command.
func BuildContainerCommand(runtime string) (string, error) {
	if runtime != RuntimeDocker && runtime != RuntimePodman {
		return "", fmt.Errorf("%w: not a container runtime %q", ErrInvalidWatchlist, runtime)
	}
	return runtime + " ps -a --format '{{.Names}}\t{{.State}}\t{{.Status}}'", nil
}

// ParseContainerListOutput maps `docker/podman ps -a` tab-separated output.
func ParseContainerListOutput(runtime string, units []string, stdout string, available bool, errDetail string, now time.Time) []ServiceStatus {
	out := make([]ServiceStatus, 0, len(units))
	if !available {
		detail := strings.TrimSpace(errDetail)
		if detail == "" {
			detail = runtime + " not available"
		}
		for _, u := range units {
			out = append(out, ServiceStatus{
				Runtime:   runtime,
				UnitName:  u,
				Status:    StatusUnavailable,
				Detail:    detail,
				CheckedAt: now,
				ChangedAt: now,
			})
		}
		return out
	}

	found := make(map[string]ServiceStatus)
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		name := strings.TrimSpace(parts[0])
		state := ""
		statusText := ""
		if len(parts) > 1 {
			state = strings.ToLower(strings.TrimSpace(parts[1]))
		}
		if len(parts) > 2 {
			statusText = strings.TrimSpace(parts[2])
		}
		status := StatusInactive
		switch state {
		case "running":
			status = StatusActive
		case "dead", "restarting":
			status = StatusFailed
		default:
			status = StatusInactive
		}
		found[name] = ServiceStatus{
			Runtime:   runtime,
			UnitName:  name,
			Status:    status,
			Detail:    statusText,
			CheckedAt: now,
			ChangedAt: now,
		}
	}

	for _, u := range units {
		if st, ok := found[u]; ok {
			out = append(out, st)
			continue
		}
		out = append(out, ServiceStatus{
			Runtime:   runtime,
			UnitName:  u,
			Status:    StatusNotFound,
			Detail:    "container not found",
			CheckedAt: now,
			ChangedAt: now,
		})
	}
	return out
}

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Store persists service watchlist items and statuses in PostgreSQL.
type Store struct {
	db    *sql.DB
	audit auditWriter
	now   func() time.Time
}

func NewStore(db *sql.DB, audit auditWriter) *Store {
	return &Store{db: db, audit: audit, now: time.Now}
}

func (s *Store) clock() time.Time { return s.now().UTC().Truncate(time.Second) }

func (s *Store) GetServerWatchlist(ctx context.Context, serverID int64) (ServerWatchlist, error) {
	var mode string
	err := s.db.QueryRowContext(ctx, `SELECT watchlist_mode FROM servers WHERE id = $1`, serverID).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return ServerWatchlist{}, ErrTargetNotFound
	}
	if err != nil {
		return ServerWatchlist{}, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scope_type, target_id, runtime, unit_name, display_name, enabled
		FROM service_watchlist_items
		WHERE scope_type = 'server' AND target_id = $1
		ORDER BY runtime, unit_name`, serverID)
	if err != nil {
		return ServerWatchlist{}, err
	}
	defer rows.Close()
	serverItems := []WatchlistItem{}
	for rows.Next() {
		var it WatchlistItem
		if err := rows.Scan(&it.ID, &it.ScopeType, &it.TargetID, &it.Runtime, &it.UnitName, &it.DisplayName, &it.Enabled); err != nil {
			return ServerWatchlist{}, err
		}
		it.Source = ScopeServer
		serverItems = append(serverItems, it)
	}
	if err := rows.Err(); err != nil {
		return ServerWatchlist{}, err
	}

	effMap, err := s.ResolveEffectiveItemsByServerIDs(ctx, []int64{serverID})
	if err != nil {
		return ServerWatchlist{}, err
	}
	effective := effMap[serverID]
	if effective == nil {
		effective = []WatchlistItem{}
	}

	stRows, err := s.db.QueryContext(ctx, `
		SELECT server_id, runtime, unit_name, status, detail, checked_at, changed_at
		FROM server_service_statuses
		WHERE server_id = $1
		ORDER BY runtime, unit_name`, serverID)
	if err != nil {
		return ServerWatchlist{}, err
	}
	defer stRows.Close()
	statuses := []ServiceStatus{}
	for stRows.Next() {
		var st ServiceStatus
		if err := stRows.Scan(&st.ServerID, &st.Runtime, &st.UnitName, &st.Status, &st.Detail, &st.CheckedAt, &st.ChangedAt); err != nil {
			return ServerWatchlist{}, err
		}
		statuses = append(statuses, st)
	}
	if err := stRows.Err(); err != nil {
		return ServerWatchlist{}, err
	}

	return ServerWatchlist{
		ServerID:       serverID,
		WatchlistMode:  mode,
		ServerItems:    serverItems,
		EffectiveItems: effective,
		Statuses:       statuses,
	}, nil
}

func (s *Store) ReplaceServerWatchlist(ctx context.Context, serverID int64, mode string, items []WatchlistItem, actorID *int64) (ServerWatchlist, error) {
	if err := ValidateMode(mode); err != nil {
		return ServerWatchlist{}, err
	}
	validItems, err := ValidateItems(items)
	if err != nil {
		return ServerWatchlist{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ServerWatchlist{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE servers SET watchlist_mode = $1, updated_at = $2 WHERE id = $3`, mode, s.clock(), serverID)
	if err != nil {
		return ServerWatchlist{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return ServerWatchlist{}, err
	} else if n == 0 {
		return ServerWatchlist{}, ErrTargetNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM service_watchlist_items WHERE scope_type = 'server' AND target_id = $1`, serverID); err != nil {
		return ServerWatchlist{}, err
	}
	now := s.clock()
	for _, it := range validItems {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO service_watchlist_items (scope_type, target_id, runtime, unit_name, display_name, enabled, created_at, updated_at)
			VALUES ('server', $1, $2, $3, $4, $5, $6, $6)`,
			serverID, it.Runtime, it.UnitName, it.DisplayName, it.Enabled, now); err != nil {
			return ServerWatchlist{}, err
		}
	}

	if s.audit != nil {
		rid := serverID
		if err := s.audit.InsertTx(ctx, tx, audit.Event{
			UserID:       actorID,
			Action:       "server.watchlist.updated",
			ResourceType: "server",
			ResourceID:   &rid,
			Outcome:      "ok",
			Metadata: map[string]any{
				"watchlistMode": mode,
				"itemCount":     len(validItems),
			},
		}); err != nil {
			return ServerWatchlist{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return ServerWatchlist{}, err
	}
	return s.GetServerWatchlist(ctx, serverID)
}

func (s *Store) GetGroupWatchlist(ctx context.Context, groupID int64) (GroupWatchlist, error) {
	var exists bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_groups WHERE id = $1)`, groupID).Scan(&exists); err != nil {
		return GroupWatchlist{}, err
	}
	if !exists {
		return GroupWatchlist{}, ErrTargetNotFound
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scope_type, target_id, runtime, unit_name, display_name, enabled
		FROM service_watchlist_items
		WHERE scope_type = 'group' AND target_id = $1
		ORDER BY runtime, unit_name`, groupID)
	if err != nil {
		return GroupWatchlist{}, err
	}
	defer rows.Close()
	items := []WatchlistItem{}
	for rows.Next() {
		var it WatchlistItem
		if err := rows.Scan(&it.ID, &it.ScopeType, &it.TargetID, &it.Runtime, &it.UnitName, &it.DisplayName, &it.Enabled); err != nil {
			return GroupWatchlist{}, err
		}
		it.Source = ScopeGroup
		items = append(items, it)
	}
	return GroupWatchlist{GroupID: groupID, Items: items}, rows.Err()
}

func (s *Store) ReplaceGroupWatchlist(ctx context.Context, groupID int64, items []WatchlistItem, actorID *int64) (GroupWatchlist, error) {
	validItems, err := ValidateItems(items)
	if err != nil {
		return GroupWatchlist{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GroupWatchlist{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_groups WHERE id = $1)`, groupID).Scan(&exists); err != nil {
		return GroupWatchlist{}, err
	}
	if !exists {
		return GroupWatchlist{}, ErrTargetNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM service_watchlist_items WHERE scope_type = 'group' AND target_id = $1`, groupID); err != nil {
		return GroupWatchlist{}, err
	}
	now := s.clock()
	for _, it := range validItems {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO service_watchlist_items (scope_type, target_id, runtime, unit_name, display_name, enabled, created_at, updated_at)
			VALUES ('group', $1, $2, $3, $4, $5, $6, $6)`,
			groupID, it.Runtime, it.UnitName, it.DisplayName, it.Enabled, now); err != nil {
			return GroupWatchlist{}, err
		}
	}

	if s.audit != nil {
		rid := groupID
		if err := s.audit.InsertTx(ctx, tx, audit.Event{
			UserID:       actorID,
			Action:       "group.watchlist.updated",
			ResourceType: "server_group",
			ResourceID:   &rid,
			Outcome:      "ok",
			Metadata:     map[string]any{"itemCount": len(validItems)},
		}); err != nil {
			return GroupWatchlist{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return GroupWatchlist{}, err
	}
	return s.GetGroupWatchlist(ctx, groupID)
}

// ResolveEffectiveItemsByServerIDs batch-resolves enabled watchlist items per server.
// Mode 'override' returns only server-level items; 'inherit' merges group + server
// items with server-level display_name winning on (runtime, unit_name) collisions.
func (s *Store) ResolveEffectiveItemsByServerIDs(ctx context.Context, serverIDs []int64) (map[int64][]WatchlistItem, error) {
	result := make(map[int64][]WatchlistItem, len(serverIDs))
	if len(serverIDs) == 0 {
		return result, nil
	}

	modes := make(map[int64]string, len(serverIDs))
	mRows, err := s.db.QueryContext(ctx, `SELECT id, watchlist_mode FROM servers WHERE id = ANY($1)`, serverIDs)
	if err != nil {
		return nil, err
	}
	defer mRows.Close()
	for mRows.Next() {
		var id int64
		var mode string
		if err := mRows.Scan(&id, &mode); err != nil {
			return nil, err
		}
		modes[id] = mode
	}
	if err := mRows.Err(); err != nil {
		return nil, err
	}

	merged := make(map[int64]map[ItemKey]WatchlistItem, len(serverIDs))
	for _, id := range serverIDs {
		merged[id] = map[ItemKey]WatchlistItem{}
	}

	// 1. Load group items for inherit servers.
	gRows, err := s.db.QueryContext(ctx, `
		SELECT gm.server_id, i.id, i.runtime, i.unit_name, i.display_name, i.enabled
		FROM server_group_members gm
		JOIN service_watchlist_items i
		  ON i.scope_type = 'group' AND i.target_id = gm.group_id AND i.enabled = TRUE
		WHERE gm.server_id = ANY($1)
		ORDER BY i.runtime, i.unit_name`, serverIDs)
	if err != nil {
		return nil, err
	}
	defer gRows.Close()
	for gRows.Next() {
		var sid int64
		var it WatchlistItem
		if err := gRows.Scan(&sid, &it.ID, &it.Runtime, &it.UnitName, &it.DisplayName, &it.Enabled); err != nil {
			return nil, err
		}
		if modes[sid] == ModeOverride {
			continue
		}
		it.Source = ScopeGroup
		merged[sid][ItemKey{Runtime: it.Runtime, UnitName: it.UnitName}] = it
	}
	if err := gRows.Err(); err != nil {
		return nil, err
	}

	// 2. Load server items (override group items).
	sRows, err := s.db.QueryContext(ctx, `
		SELECT target_id, id, runtime, unit_name, display_name, enabled
		FROM service_watchlist_items
		WHERE scope_type = 'server' AND target_id = ANY($1) AND enabled = TRUE
		ORDER BY runtime, unit_name`, serverIDs)
	if err != nil {
		return nil, err
	}
	defer sRows.Close()
	for sRows.Next() {
		var sid int64
		var it WatchlistItem
		if err := sRows.Scan(&sid, &it.ID, &it.Runtime, &it.UnitName, &it.DisplayName, &it.Enabled); err != nil {
			return nil, err
		}
		it.Source = ScopeServer
		merged[sid][ItemKey{Runtime: it.Runtime, UnitName: it.UnitName}] = it
	}
	if err := sRows.Err(); err != nil {
		return nil, err
	}

	for sid, m := range merged {
		list := make([]WatchlistItem, 0, len(m))
		for _, it := range m {
			list = append(list, it)
		}
		result[sid] = list
	}
	return result, nil
}

// UpsertStatuses persists collected service statuses, updating changed_at only
// on initial insert or when status changes.
func (s *Store) UpsertStatuses(ctx context.Context, serverID int64, statuses []ServiceStatus) error {
	if len(statuses) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, st := range statuses {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO server_service_statuses (server_id, runtime, unit_name, status, detail, checked_at, changed_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (server_id, runtime, unit_name) DO UPDATE
			SET status = EXCLUDED.status,
				detail = EXCLUDED.detail,
				checked_at = EXCLUDED.checked_at,
				changed_at = CASE
					WHEN server_service_statuses.status IS DISTINCT FROM EXCLUDED.status THEN EXCLUDED.changed_at
					ELSE server_service_statuses.changed_at
				END`,
			serverID, st.Runtime, st.UnitName, st.Status, st.Detail, st.CheckedAt, st.ChangedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadServiceSummaries batch-loads {total, active, down} counts per server ID.
func (s *Store) LoadServiceSummaries(ctx context.Context, serverIDs []int64) (map[int64]ServiceSummary, error) {
	out := make(map[int64]ServiceSummary, len(serverIDs))
	if len(serverIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT server_id,
			COUNT(*)::int AS total,
			COUNT(*) FILTER (WHERE status = 'active')::int AS active,
			COUNT(*) FILTER (WHERE status IN ('inactive', 'failed', 'not_found', 'unavailable'))::int AS down
		FROM server_service_statuses
		WHERE server_id = ANY($1)
		GROUP BY server_id`, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sid int64
		var sum ServiceSummary
		if err := rows.Scan(&sid, &sum.Total, &sum.Active, &sum.Down); err != nil {
			return nil, err
		}
		out[sid] = sum
	}
	return out, rows.Err()
}
