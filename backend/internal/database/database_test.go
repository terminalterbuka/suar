package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestOpenCreatesFileAndDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "ops.db")
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	var fk int
	if err := db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d, err = %v", fk, err)
	}
}

func TestBuiltinMigrationsApplyAndAreIdempotent(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	applied, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) == 0 || applied[0] != 1 {
		t.Fatalf("applied = %v, want to start at 1", applied)
	}

	if _, err := db.Exec(`INSERT INTO app_settings (key, value, updated_at) VALUES ('k', 'v', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("baseline table missing: %v", err)
	}

	again, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("second run applied %v, want none", again)
	}
}

func TestMigrateAppliesInOrderAndRollsBackFailures(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fsys := fstest.MapFS{
		"0002_second.sql": {Data: []byte(`CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES a(id));`)},
		"0001_first.sql":  {Data: []byte(`CREATE TABLE a (id INTEGER PRIMARY KEY);`)},
		"README.md":       {Data: []byte(`ignored`)},
	}
	applied, err := Migrate(ctx, db, fsys)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 2 || applied[0] != 1 || applied[1] != 2 {
		t.Fatalf("applied = %v", applied)
	}

	fsys["0003_broken.sql"] = &fstest.MapFile{Data: []byte(`CREATE TABLE c (id INTEGER); THIS IS NOT SQL;`)}
	if _, err := Migrate(ctx, db, fsys); err == nil {
		t.Fatal("expected failure for broken migration")
	}
	if v, _ := CurrentVersion(ctx, db); v != 2 {
		t.Fatalf("version after failure = %d, want 2", v)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'c'`).Scan(&n)
	if n != 0 {
		t.Fatal("failed migration was not rolled back")
	}
}

func TestUpgradeFromV012Database(t *testing.T) {
	// A v0.1.2 database has the baseline applied and nothing else. The
	// upgrade applies every pending migration in order without touching
	// the baseline.
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`
		CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'baseline', '2026-09-26T00:00:00Z');
	`); err != nil {
		t.Fatal(err)
	}

	applied, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 4 || applied[0] != 2 || applied[1] != 3 || applied[2] != 4 || applied[3] != 5 {
		t.Fatalf("applied = %v, want [2 3 4 5]", applied)
	}

	// Authentication tables are usable and the baseline table is untouched.
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('admin', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA', 'admin', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("users table missing after upgrade: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO app_settings (key, value, updated_at) VALUES ('k', 'v', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("baseline table broken after upgrade: %v", err)
	}

	// Role values outside the supported set are rejected by the schema.
	if _, err := db.Exec(`INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('bad', 'x', 'superuser', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err == nil {
		t.Fatal("invalid role accepted by users.role CHECK")
	}
}

func TestUpgradeFromV021Database(t *testing.T) {
	// A v0.2.1 database has migrations 1 and 2 applied. The upgrade
	// applies 0003 and 0004 and leaves existing rows untouched.
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec(`
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
		INSERT INTO schema_migrations (version, name, applied_at) VALUES
			(1, 'baseline', '2026-09-26T00:00:00Z'),
			(2, 'authentication', '2026-10-01T00:00:00Z');
		CREATE TABLE users (
			id INTEGER PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL,
			role TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
		CREATE UNIQUE INDEX users_username_lower ON users (LOWER(username));
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
			VALUES ('admin', 'x', 'admin', '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z');
	`); err != nil {
		t.Fatal(err)
	}

	applied, err := Migrate(ctx, db, Migrations())
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 3 || applied[0] != 3 || applied[1] != 4 || applied[2] != 5 {
		t.Fatalf("applied = %v, want [3 4 5]", applied)
	}
	if v, _ := CurrentVersion(ctx, db); v != 5 {
		t.Fatalf("current version = %d, want 5", v)
	}
	// Pre-existing data survives.
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("users survived: count = %d err = %v", n, err)
	}
	// New tables are usable, including nullable capability versions.
	if _, err := db.Exec(`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv', 'srv.internal', 22, 'root', 'ssh_key', 'unknown', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("servers table missing after upgrade: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO capabilities (server_id, capability, available, version, detected_at)
		VALUES (1, 'sftp', 1, NULL, '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("capabilities with NULL version rejected: %v", err)
	}
	// The audit table (0004) is usable with its correlation index.
	if _, err := db.Exec(`INSERT INTO audit_events (user_id, action, resource_type, resource_id,
		outcome, correlation_id, created_at)
		VALUES (1, 'terminal.session.open', 'server', 1, 'connected', 'corr-upg', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("audit_events missing after upgrade: %v", err)
	}
}

func TestMigrateRejectsNewerDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	two := fstest.MapFS{
		"0001_a.sql": {Data: []byte(`CREATE TABLE a (id INTEGER);`)},
		"0002_b.sql": {Data: []byte(`CREATE TABLE b (id INTEGER);`)},
	}
	if _, err := Migrate(ctx, db, two); err != nil {
		t.Fatal(err)
	}
	delete(two, "0002_b.sql")
	if _, err := Migrate(ctx, db, two); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("expected newer-schema error, got %v", err)
	}
}

func TestLoadMigrationsValidatesNames(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"bad name":  {"init.sql": {Data: []byte(``)}},
		"zero":      {"0000_zero.sql": {Data: []byte(``)}},
		"duplicate": {"0001_a.sql": {Data: []byte(``)}, "0001_b.sql": {Data: []byte(``)}},
	}
	for name, fsys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadMigrations(fsys); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestReadOnlyTransactionDoesNotBlockWriter(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "readwrite.db")
	reader, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := Migrate(ctx, reader, Migrations()); err != nil {
		t.Fatal(err)
	}
	_, err = reader.ExecContext(ctx,
		`INSERT INTO app_settings (key, value, updated_at) VALUES ('k', 'v', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var value string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = 'k'`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "v" {
		t.Fatalf("read value = %q, want v", value)
	}

	writer, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(1500)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	writer.SetMaxOpenConns(1)
	var journal string
	if err := writer.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journal, "wal") {
		t.Fatalf("journal_mode = %q, want wal", journal)
	}
	_, err = writer.ExecContext(ctx,
		`INSERT INTO app_settings (key, value, updated_at) VALUES ('k2', 'v2', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatalf("writer blocked by reader transaction: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
