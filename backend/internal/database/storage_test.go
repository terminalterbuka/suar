package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func insertTestServerForStorage(t *testing.T, ctx context.Context, db *sql.DB, name, host string) int64 {
	t.Helper()
	var id int64
	err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ($1, $2, 22, 'ops', 'ssh_key', 'reachable', NOW(), NOW())
		RETURNING id`, name, host).Scan(&id)
	if err != nil {
		t.Fatalf("insert test server %s: %v", name, err)
	}
	return id
}

func TestServerStorageSnapshotRepositoryCRUDAndDuePoll(t *testing.T) {
	ctx := context.Background()
	db := OpenTestDB(t)

	srv1 := insertTestServerForStorage(t, ctx, db, "storage-a", "storage-a.internal")
	srv2 := insertTestServerForStorage(t, ctx, db, "storage-b", "storage-b.internal")
	srv3 := insertTestServerForStorage(t, ctx, db, "storage-c", "storage-c.internal")

	// Missing row returns sql.ErrNoRows.
	if _, err := GetServerStorageSnapshot(ctx, db, srv1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetServerStorageSnapshot(missing) err = %v, want sql.ErrNoRows", err)
	}

	// Empty slice returns empty without error.
	emptyList, err := ListServerStorageSnapshotsByServerIDs(ctx, db, nil)
	if err != nil || len(emptyList) != 0 {
		t.Fatalf("ListServerStorageSnapshotsByServerIDs(nil) = (%v, %v), want empty", emptyList, err)
	}

	// Limit <= 0 returns empty without error.
	noDue, err := ListServerIDsDueForStoragePoll(ctx, db, time.Now().UTC(), 0)
	if err != nil || len(noDue) != 0 {
		t.Fatalf("ListServerIDsDueForStoragePoll(limit=0) = (%v, %v), want empty", noDue, err)
	}

	t0 := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour)
	staleCutoff := t0.Add(1 * time.Hour)

	// Initial insert with empty payload and zero CollectedAt defaults safely.
	got1, err := UpsertServerStorageSnapshot(ctx, db, ServerStorageSnapshot{
		ServerID:         srv1,
		OverallStatus:    "healthy",
		ZFSCapability:    "available",
		MdadmCapability:  "unsupported",
		SMARTCapability:  "available",
		ZFSPoolCount:     1,
		SMARTDeviceCount: 2,
		Payload:          json.RawMessage(`{"schemaVersion":1,"zfs":{"capability":"available","pools":[{"name":"tank","health":"ONLINE"}]}}`),
		CollectedAt:      t0,
	})
	if err != nil {
		t.Fatalf("UpsertServerStorageSnapshot(insert srv1): %v", err)
	}
	if got1.ServerID != srv1 || got1.OverallStatus != "healthy" || got1.ZFSPoolCount != 1 {
		t.Fatalf("unexpected inserted snapshot: %+v", got1)
	}

	// Upsert again overwrites existing row cleanly.
	got1b, err := UpsertServerStorageSnapshot(ctx, db, ServerStorageSnapshot{
		ServerID:           srv1,
		OverallStatus:      "degraded",
		ZFSCapability:      "available",
		MdadmCapability:    "available",
		SMARTCapability:    "available",
		ZFSPoolCount:       1,
		ZFSDegradedCount:   1,
		MdadmArrayCount:    1,
		MdadmDegradedCount: 1,
		SMARTDeviceCount:   2,
		SMARTFailingCount:  0,
		SMARTStandbyCount:  1,
		Payload:            json.RawMessage(`{"schemaVersion":1}`),
		ErrorSummary:       "pool tank degraded",
		CollectedAt:        t0,
	})
	if err != nil {
		t.Fatalf("UpsertServerStorageSnapshot(update srv1): %v", err)
	}
	if got1b.OverallStatus != "degraded" || got1b.ZFSDegradedCount != 1 || got1b.MdadmDegradedCount != 1 || got1b.SMARTStandbyCount != 1 || got1b.ErrorSummary != "pool tank degraded" {
		t.Fatalf("unexpected updated snapshot: %+v", got1b)
	}

	// Insert fresh snapshot for srv2 with empty payload & zero CollectedAt.
	if _, err := UpsertServerStorageSnapshot(ctx, db, ServerStorageSnapshot{
		ServerID:        srv2,
		OverallStatus:   "unsupported",
		ZFSCapability:   "unsupported",
		MdadmCapability: "unsupported",
		SMARTCapability: "unsupported",
	}); err != nil {
		t.Fatalf("UpsertServerStorageSnapshot(insert srv2): %v", err)
	}

	// GetServerStorageSnapshot returns stored record.
	fetched, err := GetServerStorageSnapshot(ctx, db, srv1)
	if err != nil {
		t.Fatalf("GetServerStorageSnapshot(srv1): %v", err)
	}
	var gotPayload struct {
		SchemaVersion int `json:"schemaVersion"`
	}
	if err := json.Unmarshal(fetched.Payload, &gotPayload); err != nil {
		t.Fatalf("unmarshal fetched.Payload %q: %v", string(fetched.Payload), err)
	}
	if fetched.OverallStatus != "degraded" || gotPayload.SchemaVersion != 1 {
		t.Fatalf("fetched = %+v, schemaVersion = %d", fetched, gotPayload.SchemaVersion)
	}

	// ListServerStorageSnapshotsAll returns srv1 and srv2 ordered by server_id.
	all, err := ListServerStorageSnapshotsAll(ctx, db)
	if err != nil {
		t.Fatalf("ListServerStorageSnapshotsAll: %v", err)
	}
	if len(all) != 2 || all[0].ServerID != srv1 || all[1].ServerID != srv2 {
		t.Fatalf("all = %+v, want [srv1, srv2]", all)
	}

	// ListServerStorageSnapshotsByServerIDs isolates requested IDs.
	onlyOne, err := ListServerStorageSnapshotsByServerIDs(ctx, db, []int64{srv2})
	if err != nil || len(onlyOne) != 1 || onlyOne[0].ServerID != srv2 {
		t.Fatalf("onlyOne = (%+v, %v), want [srv2]", onlyOne, err)
	}

	// Due poll: srv3 (never polled, NULLS FIRST) then srv1 (stale at t0 <= staleCutoff). srv2 is fresh.
	due, err := ListServerIDsDueForStoragePoll(ctx, db, staleCutoff, 10)
	if err != nil {
		t.Fatalf("ListServerIDsDueForStoragePoll: %v", err)
	}
	if len(due) != 2 || due[0] != srv3 || due[1] != srv1 {
		t.Fatalf("due = %v, want [%d, %d]", due, srv3, srv1)
	}

	// Limit respected.
	dueLimited, err := ListServerIDsDueForStoragePoll(ctx, db, staleCutoff, 1)
	if err != nil || len(dueLimited) != 1 || dueLimited[0] != srv3 {
		t.Fatalf("dueLimited = (%v, %v), want [%d]", dueLimited, err, srv3)
	}

	// Updating srv1 collected_at to t1 makes only srv3 due.
	if _, err := UpsertServerStorageSnapshot(ctx, db, ServerStorageSnapshot{
		ServerID:        srv1,
		OverallStatus:   "healthy",
		ZFSCapability:   "available",
		MdadmCapability: "available",
		SMARTCapability: "available",
		CollectedAt:     t1,
	}); err != nil {
		t.Fatalf("refresh srv1: %v", err)
	}
	dueAfter, err := ListServerIDsDueForStoragePoll(ctx, db, staleCutoff, 10)
	if err != nil || len(dueAfter) != 1 || dueAfter[0] != srv3 {
		t.Fatalf("dueAfter = (%v, %v), want [%d]", dueAfter, err, srv3)
	}

	// ON DELETE CASCADE removes snapshot when server is deleted.
	if _, err := db.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, srv1); err != nil {
		t.Fatalf("delete srv1: %v", err)
	}
	if _, err := GetServerStorageSnapshot(ctx, db, srv1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected cascade delete for srv1, got err = %v", err)
	}
}

func TestServerStorageSnapshotCheckConstraints(t *testing.T) {
	ctx := context.Background()
	db := OpenTestDB(t)
	srv := insertTestServerForStorage(t, ctx, db, "storage-chk", "storage-chk.internal")

	badCases := []struct {
		name string
		snap ServerStorageSnapshot
	}{
		{
			name: "invalid overall_status",
			snap: ServerStorageSnapshot{
				ServerID: srv, OverallStatus: "exploding",
				ZFSCapability: "unsupported", MdadmCapability: "unsupported", SMARTCapability: "unsupported",
			},
		},
		{
			name: "invalid zfs_capability",
			snap: ServerStorageSnapshot{
				ServerID: srv, OverallStatus: "unknown",
				ZFSCapability: "maybe", MdadmCapability: "unsupported", SMARTCapability: "unsupported",
			},
		},
		{
			name: "negative zfs_pool_count",
			snap: ServerStorageSnapshot{
				ServerID: srv, OverallStatus: "unknown",
				ZFSCapability: "unsupported", MdadmCapability: "unsupported", SMARTCapability: "unsupported",
				ZFSPoolCount: -1,
			},
		},
		{
			name: "negative smart_failing_count",
			snap: ServerStorageSnapshot{
				ServerID: srv, OverallStatus: "unknown",
				ZFSCapability: "unsupported", MdadmCapability: "unsupported", SMARTCapability: "unsupported",
				SMARTFailingCount: -2,
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UpsertServerStorageSnapshot(ctx, db, tc.snap); err == nil {
				t.Fatalf("expected CHECK constraint failure for %s", tc.name)
			}
		})
	}
}
