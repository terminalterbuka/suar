package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// EnvTestDatabaseURL is the environment variable supplying the PostgreSQL DSN
// for database-backed tests.
const EnvTestDatabaseURL = "SUAR_TEST_DATABASE_URL"

func requireTestDSN(t testing.TB) string {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(EnvTestDatabaseURL))
	if raw == "" {
		t.Fatalf("%s is not set; provide a PostgreSQL DSN (e.g. postgres://suar_test:suar_test@127.0.0.1:5432/suar_test?sslmode=disable) to run database tests", EnvTestDatabaseURL)
	}
	return raw
}

func randomTestSchema() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("generate test schema name: %v", err))
	}
	return "suar_test_" + hex.EncodeToString(buf)
}

func withSearchPath(rawDSN, schema string) (string, error) {
	u, err := url.Parse(rawDSN)
	if err != nil {
		return "", errorsNewRedacted(rawDSN, err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func errorsNewRedacted(rawDSN string, err error) error {
	return fmt.Errorf("invalid test DSN (%s): %w", RedactDSN(rawDSN), sanitizeError(err, rawDSN))
}

func createIsolatedSchema(t testing.TB, adminDSN string) string {
	t.Helper()
	schema := randomTestSchema()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	admin, err := Open(ctx, adminDSN, PoolConfig{MaxOpenConns: 1, MaxIdleConns: 0, ConnMaxLifetime: time.Minute})
	if err != nil {
		t.Fatalf("open admin test database: %v", err)
	}
	if _, err := admin.ExecContext(ctx, fmt.Sprintf(`CREATE SCHEMA "%s"`, schema)); err != nil {
		_ = admin.Close()
		t.Fatalf("create test schema %s: %v", schema, err)
	}
	_ = admin.Close()

	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		dropAdmin, err := Open(dropCtx, adminDSN, PoolConfig{MaxOpenConns: 1, MaxIdleConns: 0, ConnMaxLifetime: time.Minute})
		if err != nil {
			t.Logf("cleanup %s: open admin: %v", schema, err)
			return
		}
		defer dropAdmin.Close()
		if _, err := dropAdmin.ExecContext(dropCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, schema)); err != nil {
			t.Logf("cleanup %s: drop schema: %v", schema, err)
		}
	})
	return schema
}

// OpenBareTestDB creates an isolated PostgreSQL schema for t, opens a pool
// bound to that schema via search_path, and drops the schema in t.Cleanup.
// No migrations are applied.
func OpenBareTestDB(t testing.TB) *sql.DB {
	t.Helper()
	adminDSN := requireTestDSN(t)
	schema := createIsolatedSchema(t, adminDSN)

	schemaDSN, err := withSearchPath(adminDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	db, err := Open(ctx, schemaDSN, PoolConfig{
		MaxOpenConns:    5,
		MaxIdleConns:    1,
		ConnMaxLifetime: 5 * time.Minute,
		ConnMaxIdleTime: time.Minute,
	})
	if err != nil {
		t.Fatalf("open isolated test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// OpenTestDB creates an isolated PostgreSQL schema, runs all embedded
// migrations, and returns the ready-to-use pool. Cleanup drops the schema.
func OpenTestDB(t testing.TB) *sql.DB {
	t.Helper()
	db := OpenBareTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := Migrate(ctx, db, Migrations()); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	return db
}

// OpenTestDBPair creates one isolated, migrated PostgreSQL schema and opens two
// independent connection pools pointing to that schema. Both pools are closed
// before the schema is dropped in t.Cleanup.
func OpenTestDBPair(t testing.TB) (*sql.DB, *sql.DB) {
	t.Helper()
	adminDSN := requireTestDSN(t)
	schema := createIsolatedSchema(t, adminDSN)

	schemaDSN, err := withSearchPath(adminDSN, schema)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	poolCfg := PoolConfig{
		MaxOpenConns:    4,
		MaxIdleConns:    1,
		ConnMaxLifetime: 5 * time.Minute,
		ConnMaxIdleTime: time.Minute,
	}
	db1, err := Open(ctx, schemaDSN, poolCfg)
	if err != nil {
		t.Fatalf("open test db1: %v", err)
	}
	t.Cleanup(func() { _ = db1.Close() })

	if _, err := Migrate(ctx, db1, Migrations()); err != nil {
		t.Fatalf("migrate test pair: %v", err)
	}

	db2, err := Open(ctx, schemaDSN, poolCfg)
	if err != nil {
		t.Fatalf("open test db2: %v", err)
	}
	t.Cleanup(func() { _ = db2.Close() })
	return db1, db2
}
