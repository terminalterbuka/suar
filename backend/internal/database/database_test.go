package database

import (
	"context"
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
