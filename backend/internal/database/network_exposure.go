package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// ServerNetworkSnapshotRecord mirrors a row in server_network_snapshots.
type ServerNetworkSnapshotRecord struct {
	ServerID              int64
	OverallStatus         string
	SocketsCapability     string
	FirewallCapability    string
	FirewallBackend       string
	FirewallStatus        string
	TotalListeningCount   int
	WildcardPortCount     int
	PublicPortCount       int
	PrivatePortCount      int
	LoopbackPortCount     int
	DriftPortCount        int
	SensitiveExposedCount int
	ErrorSummary          string
	PayloadJSON           json.RawMessage
	CollectedAt           time.Time
	UpdatedAt             time.Time
}

// ServerNetworkSnapshotSummary omits payload_json for O(1) Fleet/radar reads.
type ServerNetworkSnapshotSummary struct {
	ServerID              int64
	OverallStatus         string
	SocketsCapability     string
	FirewallCapability    string
	FirewallBackend       string
	FirewallStatus        string
	TotalListeningCount   int
	WildcardPortCount     int
	PublicPortCount       int
	PrivatePortCount      int
	LoopbackPortCount     int
	DriftPortCount        int
	SensitiveExposedCount int
	ErrorSummary          string
	CollectedAt           time.Time
	UpdatedAt             time.Time
}

// NetworkBaselineEntry represents one acknowledged (protocol, port) pair.
type NetworkBaselineEntry struct {
	Protocol string
	Port     int
	Note     string
}

// ServerNetworkBaselineRecord aggregates baseline initialization state and entries.
type ServerNetworkBaselineRecord struct {
	ServerID    int64
	Initialized bool
	Source      string
	UpdatedAt   time.Time
	Entries     []NetworkBaselineEntry
}

const (
	sqlUpsertServerNetworkSnapshot = `
		INSERT INTO server_network_snapshots (
			server_id,
			overall_status,
			sockets_capability,
			firewall_capability,
			firewall_backend,
			firewall_status,
			total_listening_count,
			wildcard_port_count,
			public_port_count,
			private_port_count,
			loopback_port_count,
			drift_port_count,
			sensitive_exposed_count,
			error_summary,
			payload_json,
			collected_at,
			updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15::jsonb, $16, NOW()
		)
		ON CONFLICT (server_id) DO UPDATE SET
			overall_status          = EXCLUDED.overall_status,
			sockets_capability      = EXCLUDED.sockets_capability,
			firewall_capability     = EXCLUDED.firewall_capability,
			firewall_backend        = EXCLUDED.firewall_backend,
			firewall_status         = EXCLUDED.firewall_status,
			total_listening_count   = EXCLUDED.total_listening_count,
			wildcard_port_count     = EXCLUDED.wildcard_port_count,
			public_port_count       = EXCLUDED.public_port_count,
			private_port_count      = EXCLUDED.private_port_count,
			loopback_port_count     = EXCLUDED.loopback_port_count,
			drift_port_count        = EXCLUDED.drift_port_count,
			sensitive_exposed_count = EXCLUDED.sensitive_exposed_count,
			error_summary           = EXCLUDED.error_summary,
			payload_json            = EXCLUDED.payload_json,
			collected_at            = EXCLUDED.collected_at,
			updated_at              = NOW()`

	sqlGetServerNetworkSnapshot = `
		SELECT
			server_id,
			overall_status,
			sockets_capability,
			firewall_capability,
			firewall_backend,
			firewall_status,
			total_listening_count,
			wildcard_port_count,
			public_port_count,
			private_port_count,
			loopback_port_count,
			drift_port_count,
			sensitive_exposed_count,
			error_summary,
			payload_json,
			collected_at,
			updated_at
		FROM server_network_snapshots
		WHERE server_id = $1`

	sqlListServerNetworkSnapshots = `
		SELECT
			server_id,
			overall_status,
			sockets_capability,
			firewall_capability,
			firewall_backend,
			firewall_status,
			total_listening_count,
			wildcard_port_count,
			public_port_count,
			private_port_count,
			loopback_port_count,
			drift_port_count,
			sensitive_exposed_count,
			error_summary,
			collected_at,
			updated_at
		FROM server_network_snapshots
		ORDER BY server_id ASC`

	sqlListServerNetworkSnapshotsByIDs = `
		SELECT
			server_id,
			overall_status,
			sockets_capability,
			firewall_capability,
			firewall_backend,
			firewall_status,
			total_listening_count,
			wildcard_port_count,
			public_port_count,
			private_port_count,
			loopback_port_count,
			drift_port_count,
			sensitive_exposed_count,
			error_summary,
			collected_at,
			updated_at
		FROM server_network_snapshots
		WHERE server_id = ANY($1)
		ORDER BY server_id ASC`

	sqlGetServerNetworkBaselineState = `
		SELECT initialized, source, updated_at
		FROM server_network_baseline_state
		WHERE server_id = $1`

	sqlListServerNetworkBaselines = `
		SELECT protocol, port, note
		FROM server_network_baselines
		WHERE server_id = $1
		ORDER BY port ASC, protocol ASC`

	sqlInitServerNetworkBaselineState = `
		INSERT INTO server_network_baseline_state (server_id, initialized, source, updated_at)
		VALUES ($1, TRUE, 'auto', NOW())
		ON CONFLICT (server_id) DO NOTHING
		RETURNING server_id`

	sqlUpsertManualNetworkBaselineState = `
		INSERT INTO server_network_baseline_state (server_id, initialized, source, updated_at)
		VALUES ($1, TRUE, 'manual', NOW())
		ON CONFLICT (server_id) DO UPDATE SET
			initialized = TRUE,
			source      = 'manual',
			updated_at  = NOW()
		RETURNING updated_at`

	sqlDeleteServerNetworkBaselines = `
		DELETE FROM server_network_baselines
		WHERE server_id = $1`

	sqlInsertServerNetworkBaselineEntry = `
		INSERT INTO server_network_baselines (server_id, protocol, port, note, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NOW(), NOW())
		ON CONFLICT (server_id, protocol, port) DO UPDATE SET
			note       = EXCLUDED.note,
			updated_at = NOW()`

	sqlListServerIDsDueForNetworkPoll = `
		SELECT srv.id
		FROM servers srv
		LEFT JOIN server_network_snapshots s ON s.server_id = srv.id
		WHERE s.server_id IS NULL OR s.collected_at <= $1
		ORDER BY s.collected_at ASC NULLS FIRST, srv.id ASC
		LIMIT $2`
)

func UpsertServerNetworkSnapshot(ctx context.Context, db *sql.DB, snap ServerNetworkSnapshotRecord) error {
	payload := snap.PayloadJSON
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	collectedAt := snap.CollectedAt.UTC()
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}
	_, err := db.ExecContext(ctx, sqlUpsertServerNetworkSnapshot,
		snap.ServerID,
		snap.OverallStatus,
		snap.SocketsCapability,
		snap.FirewallCapability,
		snap.FirewallBackend,
		snap.FirewallStatus,
		snap.TotalListeningCount,
		snap.WildcardPortCount,
		snap.PublicPortCount,
		snap.PrivatePortCount,
		snap.LoopbackPortCount,
		snap.DriftPortCount,
		snap.SensitiveExposedCount,
		snap.ErrorSummary,
		string(payload),
		collectedAt,
	)
	return err
}

func GetServerNetworkSnapshot(ctx context.Context, db *sql.DB, serverID int64) (*ServerNetworkSnapshotRecord, error) {
	var rec ServerNetworkSnapshotRecord
	var rawPayload []byte
	err := db.QueryRowContext(ctx, sqlGetServerNetworkSnapshot, serverID).Scan(
		&rec.ServerID,
		&rec.OverallStatus,
		&rec.SocketsCapability,
		&rec.FirewallCapability,
		&rec.FirewallBackend,
		&rec.FirewallStatus,
		&rec.TotalListeningCount,
		&rec.WildcardPortCount,
		&rec.PublicPortCount,
		&rec.PrivatePortCount,
		&rec.LoopbackPortCount,
		&rec.DriftPortCount,
		&rec.SensitiveExposedCount,
		&rec.ErrorSummary,
		&rawPayload,
		&rec.CollectedAt,
		&rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	rec.PayloadJSON = json.RawMessage(rawPayload)
	return &rec, nil
}

func scanNetworkSnapshotSummaries(rows *sql.Rows) ([]ServerNetworkSnapshotSummary, error) {
	var out []ServerNetworkSnapshotSummary
	for rows.Next() {
		var s ServerNetworkSnapshotSummary
		if err := rows.Scan(
			&s.ServerID,
			&s.OverallStatus,
			&s.SocketsCapability,
			&s.FirewallCapability,
			&s.FirewallBackend,
			&s.FirewallStatus,
			&s.TotalListeningCount,
			&s.WildcardPortCount,
			&s.PublicPortCount,
			&s.PrivatePortCount,
			&s.LoopbackPortCount,
			&s.DriftPortCount,
			&s.SensitiveExposedCount,
			&s.ErrorSummary,
			&s.CollectedAt,
			&s.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func ListServerNetworkSnapshots(ctx context.Context, db *sql.DB) ([]ServerNetworkSnapshotSummary, error) {
	rows, err := db.QueryContext(ctx, sqlListServerNetworkSnapshots)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNetworkSnapshotSummaries(rows)
}

func ListServerNetworkSnapshotsByIDs(ctx context.Context, db *sql.DB, serverIDs []int64) ([]ServerNetworkSnapshotSummary, error) {
	if len(serverIDs) == 0 {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx, sqlListServerNetworkSnapshotsByIDs, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNetworkSnapshotSummaries(rows)
}

func GetServerNetworkBaseline(ctx context.Context, db *sql.DB, serverID int64) (*ServerNetworkBaselineRecord, error) {
	rec := &ServerNetworkBaselineRecord{
		ServerID: serverID,
	}
	err := db.QueryRowContext(ctx, sqlGetServerNetworkBaselineState, serverID).Scan(
		&rec.Initialized,
		&rec.Source,
		&rec.UpdatedAt,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	rows, err := db.QueryContext(ctx, sqlListServerNetworkBaselines, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var e NetworkBaselineEntry
		if err := rows.Scan(&e.Protocol, &e.Port, &e.Note); err != nil {
			return nil, err
		}
		rec.Entries = append(rec.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return rec, nil
}

// InitializeServerNetworkBaselineIfUnset records baseline initialization once per
// server in an atomic transaction. Even when entries is empty (0 public ports),
// initialized is persisted as TRUE so subsequent scans detect newly exposed ports.
func InitializeServerNetworkBaselineIfUnset(ctx context.Context, db *sql.DB, serverID int64, entries []NetworkBaselineEntry) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var insertedID int64
	err = tx.QueryRowContext(ctx, sqlInitServerNetworkBaselineState, serverID).Scan(&insertedID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	for _, e := range entries {
		if _, err := tx.ExecContext(ctx, sqlInsertServerNetworkBaselineEntry, serverID, e.Protocol, e.Port, e.Note); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ReplaceServerNetworkBaselineTx replaces a server's baseline entries inside an
// existing transaction and marks the baseline state as initialized with source='manual'.
func ReplaceServerNetworkBaselineTx(ctx context.Context, tx *sql.Tx, serverID int64, entries []NetworkBaselineEntry) error {
	var updatedAt time.Time
	if err := tx.QueryRowContext(ctx, sqlUpsertManualNetworkBaselineState, serverID).Scan(&updatedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, sqlDeleteServerNetworkBaselines, serverID); err != nil {
		return err
	}
	for _, e := range entries {
		if _, err := tx.ExecContext(ctx, sqlInsertServerNetworkBaselineEntry, serverID, e.Protocol, e.Port, e.Note); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceServerNetworkBaseline atomically replaces a server's baseline entries
// and marks the baseline state as initialized with source='manual'.
func ReplaceServerNetworkBaseline(ctx context.Context, db *sql.DB, serverID int64, entries []NetworkBaselineEntry) (*ServerNetworkBaselineRecord, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := ReplaceServerNetworkBaselineTx(ctx, tx, serverID, entries); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return GetServerNetworkBaseline(ctx, db, serverID)
}

// ListServerIDsDueForNetworkPoll returns server IDs that have no network
// snapshot yet or whose last snapshot was collected at or before staleBefore.
func ListServerIDsDueForNetworkPoll(ctx context.Context, db *sql.DB, staleBefore time.Time, limit int) ([]int64, error) {
	if limit <= 0 {
		return []int64{}, nil
	}
	rows, err := db.QueryContext(ctx, sqlListServerIDsDueForNetworkPoll, staleBefore, limit)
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
