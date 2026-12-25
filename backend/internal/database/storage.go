package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// ServerStorageSnapshot mirrors a row in server_storage_snapshots.
type ServerStorageSnapshot struct {
	ServerID           int64
	OverallStatus      string
	ZFSCapability      string
	MdadmCapability    string
	SMARTCapability    string
	ZFSPoolCount       int
	ZFSDegradedCount   int
	MdadmArrayCount    int
	MdadmDegradedCount int
	SMARTDeviceCount   int
	SMARTFailingCount  int
	SMARTStandbyCount  int
	Payload            json.RawMessage
	ErrorSummary       string
	CollectedAt        time.Time
	UpdatedAt          time.Time
}

// ServerStorageSnapshotSummary omits the JSONB payload column for O(1) Fleet/summary reads.
type ServerStorageSnapshotSummary struct {
	ServerID           int64
	OverallStatus      string
	ZFSCapability      string
	MdadmCapability    string
	SMARTCapability    string
	ZFSPoolCount       int
	ZFSDegradedCount   int
	MdadmArrayCount    int
	MdadmDegradedCount int
	SMARTDeviceCount   int
	SMARTFailingCount  int
	SMARTStandbyCount  int
	ErrorSummary       string
	CollectedAt        time.Time
	UpdatedAt          time.Time
}

const sqlUpsertServerStorageSnapshot = `
	INSERT INTO server_storage_snapshots (
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		payload,
		error_summary,
		collected_at,
		updated_at
	) VALUES (
		$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15, NOW()
	)
	ON CONFLICT (server_id) DO UPDATE SET
		overall_status       = EXCLUDED.overall_status,
		zfs_capability       = EXCLUDED.zfs_capability,
		mdadm_capability     = EXCLUDED.mdadm_capability,
		smart_capability     = EXCLUDED.smart_capability,
		zfs_pool_count       = EXCLUDED.zfs_pool_count,
		zfs_degraded_count   = EXCLUDED.zfs_degraded_count,
		mdadm_array_count    = EXCLUDED.mdadm_array_count,
		mdadm_degraded_count = EXCLUDED.mdadm_degraded_count,
		smart_device_count   = EXCLUDED.smart_device_count,
		smart_failing_count  = EXCLUDED.smart_failing_count,
		smart_standby_count  = EXCLUDED.smart_standby_count,
		payload              = EXCLUDED.payload,
		error_summary        = EXCLUDED.error_summary,
		collected_at         = EXCLUDED.collected_at,
		updated_at           = NOW()
	RETURNING
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		payload,
		error_summary,
		collected_at,
		updated_at`

const sqlGetServerStorageSnapshot = `
	SELECT
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		payload,
		error_summary,
		collected_at,
		updated_at
	FROM server_storage_snapshots
	WHERE server_id = $1`

const sqlListServerStorageSnapshotsAll = `
	SELECT
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		payload,
		error_summary,
		collected_at,
		updated_at
	FROM server_storage_snapshots
	ORDER BY server_id ASC`

const sqlListServerStorageSnapshotsByServerIDs = `
	SELECT
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		payload,
		error_summary,
		collected_at,
		updated_at
	FROM server_storage_snapshots
	WHERE server_id = ANY($1)
	ORDER BY server_id ASC`

const sqlListServerStorageSnapshotSummariesAll = `
	SELECT
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		error_summary,
		collected_at,
		updated_at
	FROM server_storage_snapshots
	ORDER BY server_id ASC`

const sqlListServerStorageSnapshotSummariesByServerIDs = `
	SELECT
		server_id,
		overall_status,
		zfs_capability,
		mdadm_capability,
		smart_capability,
		zfs_pool_count,
		zfs_degraded_count,
		mdadm_array_count,
		mdadm_degraded_count,
		smart_device_count,
		smart_failing_count,
		smart_standby_count,
		error_summary,
		collected_at,
		updated_at
	FROM server_storage_snapshots
	WHERE server_id = ANY($1)
	ORDER BY server_id ASC`

const sqlListServerIDsDueForStoragePoll = `
	SELECT srv.id
	FROM servers srv
	LEFT JOIN server_storage_snapshots s ON s.server_id = srv.id
	WHERE s.server_id IS NULL OR s.collected_at <= $1
	ORDER BY s.collected_at ASC NULLS FIRST, srv.id ASC
	LIMIT $2`

func scanServerStorageSnapshot(s interface{ Scan(...any) error }) (ServerStorageSnapshot, error) {
	var out ServerStorageSnapshot
	var rawPayload []byte
	err := s.Scan(
		&out.ServerID,
		&out.OverallStatus,
		&out.ZFSCapability,
		&out.MdadmCapability,
		&out.SMARTCapability,
		&out.ZFSPoolCount,
		&out.ZFSDegradedCount,
		&out.MdadmArrayCount,
		&out.MdadmDegradedCount,
		&out.SMARTDeviceCount,
		&out.SMARTFailingCount,
		&out.SMARTStandbyCount,
		&rawPayload,
		&out.ErrorSummary,
		&out.CollectedAt,
		&out.UpdatedAt,
	)
	if err != nil {
		return ServerStorageSnapshot{}, err
	}
	if len(rawPayload) > 0 {
		out.Payload = json.RawMessage(rawPayload)
	} else {
		out.Payload = json.RawMessage(`{}`)
	}
	return out, nil
}

// UpsertServerStorageSnapshot inserts or replaces the latest storage snapshot for a server.
func UpsertServerStorageSnapshot(ctx context.Context, db *sql.DB, snap ServerStorageSnapshot) (ServerStorageSnapshot, error) {
	payload := snap.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	collectedAt := snap.CollectedAt
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}
	row := db.QueryRowContext(
		ctx,
		sqlUpsertServerStorageSnapshot,
		snap.ServerID,
		snap.OverallStatus,
		snap.ZFSCapability,
		snap.MdadmCapability,
		snap.SMARTCapability,
		snap.ZFSPoolCount,
		snap.ZFSDegradedCount,
		snap.MdadmArrayCount,
		snap.MdadmDegradedCount,
		snap.SMARTDeviceCount,
		snap.SMARTFailingCount,
		snap.SMARTStandbyCount,
		string(payload),
		snap.ErrorSummary,
		collectedAt,
	)
	return scanServerStorageSnapshot(row)
}

// GetServerStorageSnapshot returns the latest storage snapshot for a server, or sql.ErrNoRows.
func GetServerStorageSnapshot(ctx context.Context, db *sql.DB, serverID int64) (ServerStorageSnapshot, error) {
	row := db.QueryRowContext(ctx, sqlGetServerStorageSnapshot, serverID)
	return scanServerStorageSnapshot(row)
}

// ListServerStorageSnapshotsAll returns all storage snapshots ordered by server_id ascending.
func ListServerStorageSnapshotsAll(ctx context.Context, db *sql.DB) ([]ServerStorageSnapshot, error) {
	rows, err := db.QueryContext(ctx, sqlListServerStorageSnapshotsAll)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectServerStorageSnapshots(rows)
}

// ListServerStorageSnapshotsByServerIDs returns storage snapshots for the requested server IDs.
func ListServerStorageSnapshotsByServerIDs(ctx context.Context, db *sql.DB, serverIDs []int64) ([]ServerStorageSnapshot, error) {
	if len(serverIDs) == 0 {
		return []ServerStorageSnapshot{}, nil
	}
	rows, err := db.QueryContext(ctx, sqlListServerStorageSnapshotsByServerIDs, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectServerStorageSnapshots(rows)
}

func collectServerStorageSnapshots(rows *sql.Rows) ([]ServerStorageSnapshot, error) {
	out := make([]ServerStorageSnapshot, 0)
	for rows.Next() {
		item, err := scanServerStorageSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListServerStorageSnapshotSummariesAll returns storage snapshot summaries
// (without JSONB payload) ordered by server_id ascending.
func ListServerStorageSnapshotSummariesAll(ctx context.Context, db *sql.DB) ([]ServerStorageSnapshotSummary, error) {
	rows, err := db.QueryContext(ctx, sqlListServerStorageSnapshotSummariesAll)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectServerStorageSnapshotSummaries(rows)
}

// ListServerStorageSnapshotSummariesByServerIDs returns storage snapshot summaries
// (without JSONB payload) for the requested server IDs.
func ListServerStorageSnapshotSummariesByServerIDs(ctx context.Context, db *sql.DB, serverIDs []int64) ([]ServerStorageSnapshotSummary, error) {
	if len(serverIDs) == 0 {
		return []ServerStorageSnapshotSummary{}, nil
	}
	rows, err := db.QueryContext(ctx, sqlListServerStorageSnapshotSummariesByServerIDs, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectServerStorageSnapshotSummaries(rows)
}

func collectServerStorageSnapshotSummaries(rows *sql.Rows) ([]ServerStorageSnapshotSummary, error) {
	out := make([]ServerStorageSnapshotSummary, 0)
	for rows.Next() {
		var item ServerStorageSnapshotSummary
		if err := rows.Scan(
			&item.ServerID,
			&item.OverallStatus,
			&item.ZFSCapability,
			&item.MdadmCapability,
			&item.SMARTCapability,
			&item.ZFSPoolCount,
			&item.ZFSDegradedCount,
			&item.MdadmArrayCount,
			&item.MdadmDegradedCount,
			&item.SMARTDeviceCount,
			&item.SMARTFailingCount,
			&item.SMARTStandbyCount,
			&item.ErrorSummary,
			&item.CollectedAt,
			&item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListServerIDsDueForStoragePoll returns server IDs that have no storage snapshot
// yet or whose last snapshot was collected at or before staleBefore.
func ListServerIDsDueForStoragePoll(ctx context.Context, db *sql.DB, staleBefore time.Time, limit int) ([]int64, error) {
	if limit <= 0 {
		return []int64{}, nil
	}
	rows, err := db.QueryContext(ctx, sqlListServerIDsDueForStoragePoll, staleBefore, limit)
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
