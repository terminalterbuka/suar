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
	"sync"
	"sync/atomic"
	"time"
)

// TestTB is the minimal subset of testing.TB used by PostgreSQL test helpers,
// avoiding an import of package testing in production binaries.
type TestTB interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
	Cleanup(func())
}

var (
	sharedAdminMu  sync.Mutex
	sharedAdminDB  *sql.DB
	sharedAdminDSN string

	testSchemaSeq atomic.Uint64

	schemaPoolMu   sync.Mutex
	schemaPoolFree []*pooledTestSchema
)

type pooledTestSchema struct {
	name        string
	truncateSQL string
}

func getSharedAdminDB(t TestTB, adminDSN string) *sql.DB {
	t.Helper()
	sharedAdminMu.Lock()
	defer sharedAdminMu.Unlock()
	if sharedAdminDB != nil && sharedAdminDSN == adminDSN {
		return sharedAdminDB
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin, err := Open(ctx, adminDSN, PoolConfig{
		MaxOpenConns:    4,
		MaxIdleConns:    2,
		ConnMaxLifetime: 5 * time.Minute,
		ConnMaxIdleTime: time.Minute,
	})
	if err != nil {
		t.Fatalf("open shared admin test database: %v", err)
	}
	sharedAdminDB = admin
	sharedAdminDSN = adminDSN
	return sharedAdminDB
}

// EnvTestDatabaseURL is the environment variable supplying the PostgreSQL DSN
// for database-backed tests.
const EnvTestDatabaseURL = "SUAR_TEST_DATABASE_URL"

func requireTestDSN(t TestTB) string {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(EnvTestDatabaseURL))
	if raw == "" {
		t.Fatalf("%s is not set; provide a PostgreSQL DSN (e.g. postgres://suar_test:suar_test@127.0.0.1:5432/suar_test?sslmode=disable) to run database tests", EnvTestDatabaseURL)
	}
	return raw
}

func randomTestSchema() string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("generate test schema name: %v", err))
	}
	seq := testSchemaSeq.Add(1)
	return fmt.Sprintf("suar_test_%d_%d_%s", os.Getpid(), seq, hex.EncodeToString(buf))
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

func createIsolatedSchema(t TestTB, adminDSN string) string {
	t.Helper()
	schema := randomTestSchema()
	admin := getSharedAdminDB(t, adminDSN)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := admin.ExecContext(ctx, fmt.Sprintf(`CREATE SCHEMA "%s"`, schema)); err != nil {
		t.Fatalf("create test schema %s: %v", schema, err)
	}

	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		if _, err := admin.ExecContext(dropCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, schema)); err != nil {
			t.Logf("cleanup %s: drop schema: %v", schema, err)
		}
	})
	return schema
}

// OpenBareTestDB creates an isolated PostgreSQL schema for t, opens a pool
// bound to that schema via search_path, and drops the schema in t.Cleanup.
// No migrations are applied.
func OpenBareTestDB(t TestTB) *sql.DB {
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

// OpenTestDB borrows or creates an isolated, migrated PostgreSQL schema for t,
// opens a pool bound to that schema via search_path, and truncates all user
// tables on t.Cleanup before returning the schema to the per-process pool.
func OpenTestDB(t TestTB) *sql.DB {
	t.Helper()
	adminDSN := requireTestDSN(t)
	admin := getSharedAdminDB(t, adminDSN)

	var ps *pooledTestSchema
	schemaPoolMu.Lock()
	if n := len(schemaPoolFree); n > 0 {
		ps = schemaPoolFree[n-1]
		schemaPoolFree = schemaPoolFree[:n-1]
	}
	schemaPoolMu.Unlock()

	if ps == nil {
		schema := randomTestSchema()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, fmt.Sprintf(`CREATE SCHEMA "%s"`, schema)); err != nil {
			t.Fatalf("create pooled test schema %s: %v", schema, err)
		}
		schemaDSN, err := withSearchPath(adminDSN, schema)
		if err != nil {
			t.Fatal(err)
		}
		migDB, err := Open(ctx, schemaDSN, PoolConfig{MaxOpenConns: 2, MaxIdleConns: 1, ConnMaxLifetime: time.Minute})
		if err != nil {
			t.Fatalf("open pooled test schema %s for migration: %v", schema, err)
		}
		if _, err := Migrate(ctx, migDB, Migrations()); err != nil {
			_ = migDB.Close()
			t.Fatalf("migrate pooled test database: %v", err)
		}
		_ = migDB.Close()

		truncSQL, err := buildSchemaTruncateSQL(ctx, admin, schema)
		if err != nil {
			t.Fatalf("build truncate SQL for %s: %v", schema, err)
		}
		ps = &pooledTestSchema{name: schema, truncateSQL: truncSQL}
	}

	schemaDSN, err := withSearchPath(adminDSN, ps.name)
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
		t.Fatalf("open pooled test database %s: %v", ps.name, err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		if ps.truncateSQL != "" {
			if _, err := admin.ExecContext(cleanCtx, ps.truncateSQL); err != nil {
				t.Logf("cleanup %s: truncate failed (%v); dropping schema", ps.name, err)
				_, _ = admin.ExecContext(cleanCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, ps.name))
				return
			}
		}
		schemaPoolMu.Lock()
		schemaPoolFree = append(schemaPoolFree, ps)
		schemaPoolMu.Unlock()
	})
	return db
}

func buildSchemaTruncateSQL(ctx context.Context, admin *sql.DB, schema string) (string, error) {
	rows, err := admin.QueryContext(ctx,
		`SELECT tablename FROM pg_tables WHERE schemaname = $1 AND tablename <> 'schema_migrations' ORDER BY tablename`,
		schema,
	)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var tables []string
	for rows.Next() {
		var tbl string
		if err := rows.Scan(&tbl); err != nil {
			return "", err
		}
		tables = append(tables, fmt.Sprintf(`"%s"."%s"`, schema, tbl))
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(tables) == 0 {
		return "", nil
	}
	return "TRUNCATE TABLE " + strings.Join(tables, ", ") + " RESTART IDENTITY CASCADE", nil
}

// OpenTestDBPair creates one isolated, migrated PostgreSQL schema and opens two
// independent connection pools pointing to that schema. Both pools are closed
// before the schema is dropped in t.Cleanup.
func OpenTestDBPair(t TestTB) (*sql.DB, *sql.DB) {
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
