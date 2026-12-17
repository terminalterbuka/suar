package triage

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"suar/internal/database"
	"suar/internal/server"
)

func seedTriageTestDB(t *testing.T) (*sql.DB, *Store, int64, int64) {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	var userID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('triage-admin', 'hash', 'admin', $1, $1)
		RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	var serverID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('triage-srv-01', '10.10.0.5', 22, 'suar-mon', 'ssh_key', 'reachable', $1, $1)
		RETURNING id`, now).Scan(&serverID); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	return db, NewStore(db), serverID, userID
}

func TestStoreRunsLifecyclePaginationAndPrune(t *testing.T) {
	ctx := context.Background()
	db, store, serverID, userID := seedTriageTestDB(t)
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	// Missing server returns server.ErrNoServer on list.
	if _, err := store.ListServerRuns(ctx, 999999, 20, 0); !errors.Is(err, server.ErrNoServer) {
		t.Fatalf("missing server err = %v, want server.ErrNoServer", err)
	}

	// Insert 3 runs across different times.
	var insertedIDs []int64
	for i := 0; i < 3; i++ {
		started := base.Add(time.Duration(i) * time.Hour)
		completed := started.Add(1500 * time.Millisecond)
		status := StatusClean
		if i == 2 {
			status = StatusWarning
		}
		saved, err := store.InsertRun(ctx, TriageRun{
			ServerID:          serverID,
			TriggerSource:     TriggerManual,
			TriggeredByUserID: &userID,
			OverallStatus:     status,
			WindowHours:       24,
			ChecksRequested:   []string{"dmesg", "failed_services"},
			Results: []CheckResult{
				{
					CheckID:       CheckDmesg,
					Label:         "Kernel & Dmesg Errors",
					Status:        status,
					Summary:       "test summary",
					Details:       map[string]any{"matchedLines": i},
					FindingsCount: i,
					WindowHours:   24,
					DurationMS:    42,
				},
			},
			SummaryText: "summary",
			StartedAt:   started,
			CompletedAt: completed,
			DurationMS:  1500,
		})
		if err != nil {
			t.Fatalf("InsertRun(%d): %v", i, err)
		}
		if saved.ID <= 0 {
			t.Fatalf("expected positive run ID, got %d", saved.ID)
		}
		insertedIDs = append(insertedIDs, saved.ID)
	}

	// GetRun returns exact payload including server name.
	got, err := store.GetRun(ctx, serverID, insertedIDs[2])
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if got.ServerName != "triage-srv-01" || got.OverallStatus != StatusWarning || len(got.Results) != 1 {
		t.Fatalf("unexpected GetRun result: %+v", got)
	}
	if _, err := store.GetRun(ctx, serverID, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing GetRun err = %v, want ErrNotFound", err)
	}

	// Pagination newest-first: page 1 (limit=2, offset=0), page 2 (limit=2, offset=2).
	p1, err := store.ListServerRuns(ctx, serverID, 2, 0)
	if err != nil {
		t.Fatalf("ListServerRuns p1: %v", err)
	}
	if p1.Total != 3 || len(p1.Items) != 2 {
		t.Fatalf("p1 total=%d len=%d, want 3/2", p1.Total, len(p1.Items))
	}
	if p1.Items[0].ID != insertedIDs[2] || p1.Items[1].ID != insertedIDs[1] {
		t.Fatalf("p1 ordering mismatch: got [%d, %d], want [%d, %d]", p1.Items[0].ID, p1.Items[1].ID, insertedIDs[2], insertedIDs[1])
	}

	p2, err := store.ListServerRuns(ctx, serverID, 2, 2)
	if err != nil {
		t.Fatalf("ListServerRuns p2: %v", err)
	}
	if p2.Total != 3 || len(p2.Items) != 1 || p2.Items[0].ID != insertedIDs[0] {
		t.Fatalf("unexpected p2: %+v", p2)
	}

	// PruneOldRuns removes only runs completed before cutoff.
	cutoff := base.Add(90 * time.Minute)
	pruned, err := store.PruneOldRuns(ctx, cutoff)
	if err != nil {
		t.Fatalf("PruneOldRuns: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned=%d, want 2", pruned)
	}
	afterPrune, err := store.ListServerRuns(ctx, serverID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if afterPrune.Total != 1 || afterPrune.Items[0].ID != insertedIDs[2] {
		t.Fatalf("afterPrune = %+v, want only run %d", afterPrune, insertedIDs[2])
	}

	// Verify ListSchedules & GetSchedule work against triage_schedules table.
	var schedID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO triage_schedules (name, enabled, scope_type, scope_id, checks, run_times, timezone, window_hours, delivery_mode, channel_ids)
		VALUES ('nightly-prod', TRUE, 'server', $1, '["dmesg","bruteforce"]'::jsonb, '["02:00"]'::jsonb, 'Asia/Jakarta', 24, 'only_on_findings', '[1]'::jsonb)
		RETURNING id`, serverID).Scan(&schedID); err != nil {
		t.Fatalf("insert schedule: %v", err)
	}
	scheds, err := store.ListSchedules(ctx)
	if err != nil {
		t.Fatalf("ListSchedules: %v", err)
	}
	if len(scheds) != 1 || scheds[0].ID != schedID || scheds[0].Name != "nightly-prod" {
		t.Fatalf("unexpected schedules: %+v", scheds)
	}
	sched, err := store.GetSchedule(ctx, schedID)
	if err != nil {
		t.Fatalf("GetSchedule: %v", err)
	}
	if len(sched.Checks) != 2 || len(sched.RunTimes) != 1 || sched.RunTimes[0] != "02:00" {
		t.Fatalf("unexpected GetSchedule: %+v", sched)
	}
}
