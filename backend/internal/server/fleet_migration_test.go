package server

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"suar/internal/database"
)

func openFleetDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := database.Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestFleetMigrationFreshDatabase(t *testing.T) {
	ctx := context.Background()
	db := openFleetDB(t, filepath.Join(t.TempDir(), "fresh.db"))

	applied, err := database.Migrate(ctx, db, database.Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	want := []int{1, 2, 3, 4, 5}
	if len(applied) != len(want) {
		t.Fatalf("applied = %v, want %v", applied, want)
	}
	for i := range want {
		if applied[i] != want[i] {
			t.Fatalf("applied = %v, want %v", applied, want)
		}
	}
	if v, _ := database.CurrentVersion(ctx, db); v != 5 {
		t.Fatalf("version = %d, want 5", v)
	}

	for _, table := range []string{
		"server_groups", "server_group_members",
		"server_tags", "server_tag_members",
		"server_monitoring_snapshots",
	} {
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s: count=%d err=%v", table, n, err)
		}
	}
	for _, index := range []string{
		"server_groups_name_key", "server_group_members_group",
		"server_tags_name_key", "server_tag_members_tag",
		"monitoring_snapshots_status",
	} {
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&n); err != nil || n != 1 {
			t.Fatalf("index %s: count=%d err=%v", index, n, err)
		}
	}
}

func TestFleetMigrationUpgradeFromV4PreservesData(t *testing.T) {
	ctx := context.Background()
	db := openFleetDB(t, filepath.Join(t.TempDir(), "v4.db"))

	_, err := db.ExecContext(ctx, `
		CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL
		);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'baseline', '2026-01-01T00:00:00Z'),
			(2, 'authentication', '2026-01-01T00:00:00Z'),
			(3, 'servers', '2026-01-01T00:00:00Z'),
			(4, 'audit_events', '2026-01-01T00:00:00Z');
		CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
		INSERT INTO servers (id, name) VALUES (1, 'web-01');
	`)
	if err != nil {
		t.Fatalf("prepare v4: %v", err)
	}

	applied, err := database.Migrate(ctx, db, database.Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 1 || applied[0] != 5 {
		t.Fatalf("applied = %v, want [5]", applied)
	}
	if v, _ := database.CurrentVersion(ctx, db); v != 5 {
		t.Fatalf("version = %d, want 5", v)
	}
	var name string
	if err := db.QueryRowContext(ctx, `SELECT name FROM servers WHERE id = 1`).Scan(&name); err != nil || name != "web-01" {
		t.Fatalf("server preserved: name=%q err=%v", name, err)
	}
}

func TestFleetMigrationCascadeBehavior(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	server, err := store.Create(ctx, nil, sampleServer("cascade-01"))
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, nil, Group{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	tag, err := store.CreateTag(ctx, nil, Tag{Name: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceServerGroups(ctx, nil, server.ID, []int64{group.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceServerTags(ctx, nil, server.ID, []int64{tag.ID}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "offline",
		CheckedAt:         time.Now().UTC(),
		ErrorCode:         SetValue("auth_failed"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, server.ID); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{"server_group_members", "server_tag_members", "server_monitoring_snapshots"} {
		var n int
		if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s count=%d err=%v", table, n, err)
		}
	}
	if _, err := store.GetGroup(ctx, group.ID); err != nil {
		t.Fatalf("group should remain after server delete: %v", err)
	}
	if _, err := store.GetTag(ctx, tag.ID); err != nil {
		t.Fatalf("tag should remain after server delete: %v", err)
	}
}
