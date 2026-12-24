package database

import (
	"context"
	"testing"
	"time"
)

func TestServerBulkRepositoryOperations(t *testing.T) {
	ctx := context.Background()
	db := OpenTestDB(t)

	var userID, s1, s2, g1, t1, t2 int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('db-b1', '10.0.9.1', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('db-b2', '10.0.9.2', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&s2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('bulk-g1', 'bulk-g1', NOW(), NOW()) RETURNING id`,
	).Scan(&g1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES ('bulk-t1', 'bulk-t1', NOW()) RETURNING id`,
	).Scan(&t1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES ('bulk-t2', 'bulk-t2', NOW()) RETURNING id`,
	).Scan(&t2); err != nil {
		t.Fatal(err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	ids := []int64{s1, s2}

	// Empty tags shortcut returns 0, nil.
	if cnt, err := CountExistingTagsTx(ctx, tx, nil); err != nil || cnt != 0 {
		t.Fatalf("expected 0, nil for empty tags, got %d, %v", cnt, err)
	}
	if cnt, err := CountExistingTagsTx(ctx, tx, []int64{t1, t2, 999999}); err != nil || cnt != 2 {
		t.Fatalf("expected 2 existing tags, got %d, %v", cnt, err)
	}
	if cnt, err := CountExistingServersTx(ctx, tx, []int64{s1, s2, 999999}); err != nil || cnt != 2 {
		t.Fatalf("expected 2 existing servers, got %d, %v", cnt, err)
	}
	if ok, err := GroupExistsTx(ctx, tx, g1); err != nil || !ok {
		t.Fatalf("expected group exists=true, got %v, %v", ok, err)
	}
	if ok, err := GroupExistsTx(ctx, tx, 999999); err != nil || ok {
		t.Fatalf("expected missing group exists=false, got %v, %v", ok, err)
	}

	// Visibility
	if affected, err := BulkSetServersVisibilityTx(ctx, tx, ids, true); err != nil || affected != 2 {
		t.Fatalf("BulkSetServersVisibilityTx: affected=%d err=%v", affected, err)
	}

	// Group assign & clear
	if affected, err := BulkAssignServersGroupTx(ctx, tx, ids, &g1); err != nil || affected != 2 {
		t.Fatalf("BulkAssignServersGroupTx assign: affected=%d err=%v", affected, err)
	}
	if affected, err := BulkAssignServersGroupTx(ctx, tx, ids, nil); err != nil || affected != 2 {
		t.Fatalf("BulkAssignServersGroupTx clear: affected=%d err=%v", affected, err)
	}

	// Tags add (idempotent) + remove
	if err := BulkUpdateServersTagsTx(ctx, tx, ids, []int64{t1, t2}, nil); err != nil {
		t.Fatalf("BulkUpdateServersTagsTx add: %v", err)
	}
	if err := BulkUpdateServersTagsTx(ctx, tx, ids, []int64{t1}, []int64{t2}); err != nil {
		t.Fatalf("BulkUpdateServersTagsTx update: %v", err)
	}
	var tagCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_tag_members WHERE server_id = ANY($1)`, ids).Scan(&tagCount); err != nil {
		t.Fatal(err)
	}
	if tagCount != 2 {
		t.Fatalf("expected 2 tag memberships remaining, got %d", tagCount)
	}

	// Snooze timed + supersede with until cleared
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	if affected, err := BulkCreateServerSnoozesTx(ctx, tx, ids, now, &exp, "window", &userID); err != nil || affected != 2 {
		t.Fatalf("BulkCreateServerSnoozesTx timed: affected=%d err=%v", affected, err)
	}
	if affected, err := BulkCreateServerSnoozesTx(ctx, tx, ids, now.Add(time.Minute), nil, "manual", &userID); err != nil || affected != 2 {
		t.Fatalf("BulkCreateServerSnoozesTx until-cleared: affected=%d err=%v", affected, err)
	}
	var activeSnoozes int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_snoozes WHERE target_id = ANY($1) AND cleared_at IS NULL`, ids).Scan(&activeSnoozes); err != nil {
		t.Fatal(err)
	}
	if activeSnoozes != 2 {
		t.Fatalf("expected 2 active snoozes after supersede, got %d", activeSnoozes)
	}

	// Delete
	if affected, err := BulkDeleteServersTx(ctx, tx, ids); err != nil || affected != 2 {
		t.Fatalf("BulkDeleteServersTx: affected=%d err=%v", affected, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestJumpHostDependencyHelpers(t *testing.T) {
	ctx := context.Background()
	db := OpenTestDB(t)

	var bastion, web, dbSrv int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('jh-bastion', '10.10.0.1', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&bastion); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, jump_host_id, created_at, updated_at) VALUES ('jh-web', '10.10.0.2', 22, 'ops', 'password', 'unknown', $1, NOW(), NOW()) RETURNING id`,
		bastion,
	).Scan(&web); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('jh-db', '10.10.0.3', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&dbSrv); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_jump_hosts (server_id, jump_host_id, position) VALUES ($1, $2, 1), ($3, $2, 1)`,
		web, bastion, dbSrv,
	); err != nil {
		t.Fatal(err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	// Deleting only bastion -> both web (legacy + multi-hop) and dbSrv (multi-hop) reported.
	deps, err := FindExternalJumpHostDependentsTx(ctx, tx, []int64{bastion})
	if err != nil {
		t.Fatalf("FindExternalJumpHostDependentsTx: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("expected 2 external dependents, got %+v", deps)
	}

	// Deleting bastion + web -> only dbSrv remains external.
	deps, err = FindExternalJumpHostDependentsTx(ctx, tx, []int64{bastion, web})
	if err != nil {
		t.Fatalf("FindExternalJumpHostDependentsTx partial: %v", err)
	}
	if len(deps) != 1 || deps[0].DependentID != dbSrv {
		t.Fatalf("expected only jh-db dependent, got %+v", deps)
	}

	// Deleting bastion + web + dbSrv -> 0 external; clearing internal refs allows atomic bulk delete.
	allIDs := []int64{bastion, web, dbSrv}
	deps, err = FindExternalJumpHostDependentsTx(ctx, tx, allIDs)
	if err != nil || len(deps) != 0 {
		t.Fatalf("expected 0 external dependents, got %+v err=%v", deps, err)
	}
	if err := ClearInternalJumpHostRefsTx(ctx, tx, allIDs); err != nil {
		t.Fatalf("ClearInternalJumpHostRefsTx: %v", err)
	}
	if affected, err := BulkDeleteServersTx(ctx, tx, allIDs); err != nil || affected != 3 {
		t.Fatalf("BulkDeleteServersTx same-batch: affected=%d err=%v", affected, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
