package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

type testAuditWriter struct {
	mu                  sync.Mutex
	events              []audit.Event
	err                 error
	failFirstConcurrent bool
	calls               int
}

func (w *testAuditWriter) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	if w.err != nil {
		return w.err
	}
	if w.failFirstConcurrent && w.calls == 1 {
		return ErrConcurrentUpdate
	}
	w.events = append(w.events, e)
	return nil
}

func (w *testAuditWriter) count(action string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, e := range w.events {
		if e.Action == action {
			n++
		}
	}
	return n
}

func newOrgService(t *testing.T) (*sql.DB, *Store, *OrganizationService, *testAuditWriter) {
	t.Helper()
	db, store := testDB(t)
	writer := &testAuditWriter{}
	return db, store, NewOrganizationService(store, writer), writer
}

func auditRows(t *testing.T, db *sql.DB, action string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// insertGroupTx writes a group inside the caller's transaction without going
// through the service, so transaction-lifecycle tests can control the outcome.
func insertGroupTx(ctx context.Context, tx *sql.Tx, name string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := tx.ExecContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES (?, ?, ?, ?)`,
		name, name, now, now)
	return err
}

func TestOrganizationServiceGroupAuditAndNoopPatch(t *testing.T) {
	ctx := context.Background()
	_, _, svc, writer := newOrgService(t)

	group, err := svc.CreateGroup(ctx, 7, Group{Name: " Ops "})
	if err != nil {
		t.Fatal(err)
	}
	if group.NameKey != "ops" || writer.count(audit.ActionGroupCreated) != 1 {
		t.Fatalf("create group: %+v audits=%d", group, writer.count(audit.ActionGroupCreated))
	}
	if len(writer.events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(writer.events))
	}
	e := writer.events[0]
	if e.Action != audit.ActionGroupCreated || e.ResourceType != audit.ResourceTypeServerGroup ||
		e.Outcome != "success" || e.UserID == nil || *e.UserID != 7 ||
		e.ResourceID == nil || *e.ResourceID != group.ID || len(e.CorrelationID) != 32 {
		t.Fatalf("audit row = %+v", e)
	}
	metadataBytes, _ := json.Marshal(e.Metadata)
	if string(metadataBytes) != fmt.Sprintf(`{"action":"create","name":"%s"}`, group.Name) {
		t.Fatalf("metadata = %s", metadataBytes)
	}

	beforeUpdated := group.UpdatedAt
	sameName := group.Name
	same, err := svc.UpdateGroup(ctx, 7, group.ID, GroupPatch{Name: &sameName})
	if err != nil || !same.UpdatedAt.Equal(beforeUpdated) {
		t.Fatalf("noop patch changed group: %+v, %v", same, err)
	}
	if writer.count(audit.ActionGroupUpdated) != 0 {
		t.Fatal("noop patch wrote audit")
	}

	newDescription := "production"
	updated, err := svc.UpdateGroup(ctx, 7, group.ID, GroupPatch{Description: &newDescription})
	if err != nil || updated.Description == nil || *updated.Description != newDescription {
		t.Fatalf("update group: %+v, %v", updated, err)
	}
	if writer.count(audit.ActionGroupUpdated) != 1 {
		t.Fatal("actual patch did not write audit")
	}

	if err := svc.DeleteGroup(ctx, 7, group.ID); err != nil {
		t.Fatal(err)
	}
	if writer.count(audit.ActionGroupDeleted) != 1 {
		t.Fatal("delete did not write audit")
	}
}

func TestOrganizationServiceTagAuditAndNoopRename(t *testing.T) {
	ctx := context.Background()
	_, _, svc, writer := newOrgService(t)

	tag, err := svc.CreateTag(ctx, 7, Tag{Name: " PROD "})
	if err != nil {
		t.Fatal(err)
	}
	if writer.count(audit.ActionTagCreated) != 1 {
		t.Fatal("create tag audit missing")
	}
	if _, err := svc.UpdateTag(ctx, 7, tag.ID, "PROD"); err != nil {
		t.Fatal(err)
	}
	if writer.count(audit.ActionTagUpdated) != 0 {
		t.Fatal("noop rename wrote audit")
	}
	if _, err := svc.UpdateTag(ctx, 7, tag.ID, "Production"); err != nil {
		t.Fatal(err)
	}
	if writer.count(audit.ActionTagUpdated) != 1 {
		t.Fatal("rename did not write audit")
	}
	if err := svc.DeleteTag(ctx, 7, tag.ID); err != nil {
		t.Fatal(err)
	}
	if writer.count(audit.ActionTagDeleted) != 1 {
		t.Fatal("delete tag audit missing")
	}
}

func TestOrganizationServiceMembershipResourceIdentityAndNoop(t *testing.T) {
	ctx := context.Background()
	_, store, svc, writer := newOrgService(t)

	serverRow, err := store.Create(ctx, nil, sampleServer("member-01"))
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

	ids, changed, err := svc.ReplaceGroupServers(ctx, 7, group.ID, []int64{serverRow.ID})
	if err != nil || !changed || len(ids) != 1 {
		t.Fatalf("replace group servers: %v %v %v", ids, changed, err)
	}
	if writer.count(audit.ActionGroupMembersReplaced) != 1 {
		t.Fatal("group-centric audit missing")
	}
	for _, e := range writer.events {
		if e.Action == audit.ActionGroupMembersReplaced {
			if e.ResourceType != audit.ResourceTypeServerGroup || e.ResourceID == nil || *e.ResourceID != group.ID {
				t.Fatalf("group-centric resource = %+v", e)
			}
		}
	}

	_, changed, err = svc.ReplaceGroupServers(ctx, 7, group.ID, []int64{serverRow.ID})
	if err != nil || changed {
		t.Fatalf("noop replacement: changed=%v err=%v", changed, err)
	}
	if writer.count(audit.ActionGroupMembersReplaced) != 1 {
		t.Fatal("noop replacement wrote audit")
	}

	group2, err := store.CreateGroup(ctx, nil, Group{Name: "platform"})
	if err != nil {
		t.Fatal(err)
	}
	_, changed, err = svc.ReplaceServerGroups(ctx, 7, serverRow.ID, []int64{group2.ID})
	if err != nil || !changed {
		t.Fatalf("replace server groups: changed=%v err=%v", changed, err)
	}
	if writer.count(audit.ActionServerGroupsReplaced) != 1 {
		t.Fatal("server groups audit missing")
	}

	_, changed, err = svc.ReplaceServerTags(ctx, 7, serverRow.ID, []int64{tag.ID})
	if err != nil || !changed {
		t.Fatalf("replace server tags: changed=%v err=%v", changed, err)
	}
	if writer.count(audit.ActionServerTagsReplaced) != 1 {
		t.Fatal("server tags audit missing")
	}
	for _, e := range writer.events {
		if e.Action == audit.ActionServerGroupsReplaced || e.Action == audit.ActionServerTagsReplaced {
			if e.ResourceType != audit.ResourceTypeServer || e.ResourceID == nil || *e.ResourceID != serverRow.ID {
				t.Fatalf("server-centric resource = %+v", e)
			}
		}
	}
}

func TestOrganizationServiceAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	db, store, _, _ := newOrgService(t)
	writer := &testAuditWriter{err: errors.New("audit unavailable")}
	svc := NewOrganizationService(store, writer)

	if _, err := svc.CreateGroup(ctx, 7, Group{Name: "rollback"}); err == nil {
		t.Fatal("audit failure did not fail create")
	}
	var groups int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_groups WHERE name_key = ?`, "rollback").Scan(&groups); err != nil || groups != 0 {
		t.Fatalf("group mutation was not rolled back: %d, %v", groups, err)
	}
	if auditRows(t, db, audit.ActionGroupCreated) != 0 {
		t.Fatal("audit failure wrote event")
	}
}

func TestOrganizationServiceRetriesFullTransaction(t *testing.T) {
	ctx := context.Background()
	db, store, _, _ := newOrgService(t)
	writer := &testAuditWriter{failFirstConcurrent: true}
	svc := NewOrganizationService(store, writer)

	if _, err := svc.CreateGroup(ctx, 7, Group{Name: "retry"}); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if writer.calls != 2 {
		t.Fatalf("audit calls = %d, want 2", writer.calls)
	}
	if writer.count(audit.ActionGroupCreated) != 1 {
		t.Fatal("retry wrote wrong number of audit events")
	}
	var groups int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_groups WHERE name_key = ?`, "retry").Scan(&groups); err != nil || groups != 1 {
		t.Fatalf("group rows = %d, want 1: %v", groups, err)
	}
}

func TestOrganizationServiceConcurrentReplacement(t *testing.T) {
	ctx := context.Background()
	_, store, svc, writer := newOrgService(t)

	serverRow, err := store.Create(ctx, nil, sampleServer("concurrent"))
	if err != nil {
		t.Fatal(err)
	}
	g1, err := store.CreateGroup(ctx, nil, Group{Name: "g1"})
	if err != nil {
		t.Fatal(err)
	}
	g2, err := store.CreateGroup(ctx, nil, Group{Name: "g2"})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, set := range [][]int64{{g1.ID}, {g2.ID}} {
		wg.Add(1)
		go func(ids []int64) {
			defer wg.Done()
			<-start
			_, _, err := svc.ReplaceServerGroups(ctx, 7, serverRow.ID, ids)
			errs <- err
		}(set)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent replacement: %v", err)
		}
	}

	ids, err := store.ServerGroups(ctx, nil, serverRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || (ids[0] != g1.ID && ids[0] != g2.ID) {
		t.Fatalf("partial or invalid membership: %v", ids)
	}
	if writer.count(audit.ActionServerGroupsReplaced) != 2 {
		t.Fatalf("audit count = %d, want 2", writer.count(audit.ActionServerGroupsReplaced))
	}
}

func TestOrganizationServiceConcurrentSameReplacement(t *testing.T) {
	ctx := context.Background()
	_, store, svc, writer := newOrgService(t)

	serverRow, err := store.Create(ctx, nil, sampleServer("concurrent-same"))
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, nil, Group{Name: "same"})
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		changed bool
		err     error
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan result, 2)
	requested := []int64{group.ID}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, changed, err := svc.ReplaceServerGroups(ctx, 7, serverRow.ID, requested)
			results <- result{changed: changed, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	changedCount := 0
	for res := range results {
		if res.err != nil {
			t.Fatalf("concurrent same replacement: %v", res.err)
		}
		if res.changed {
			changedCount++
		}
	}
	if changedCount != 1 {
		t.Fatalf("changed results = %d, want exactly 1", changedCount)
	}

	ids, err := store.ServerGroups(ctx, nil, serverRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != group.ID {
		t.Fatalf("final membership = %v, want [%d]", ids, group.ID)
	}

	if writer.count(audit.ActionServerGroupsReplaced) != 1 {
		t.Fatalf("same replacement audit count = %d, want 1", writer.count(audit.ActionServerGroupsReplaced))
	}
	matched := 0
	for _, e := range writer.events {
		if e.Action != audit.ActionServerGroupsReplaced {
			continue
		}
		matched++
		if e.ResourceType != audit.ResourceTypeServer || e.ResourceID == nil || *e.ResourceID != serverRow.ID {
			t.Fatalf("audit resource = %+v, want server %d", e, serverRow.ID)
		}
	}
	if matched != 1 {
		t.Fatalf("matching audit events = %d, want 1", matched)
	}
}

func TestOrganizationServiceRetryExhausted(t *testing.T) {
	ctx := context.Background()
	db, store, _, _ := newOrgService(t)
	writer := &testAuditWriter{err: ErrConcurrentUpdate}
	svc := NewOrganizationService(store, writer)

	if _, err := svc.CreateGroup(ctx, 7, Group{Name: "retry-exhausted"}); !errors.Is(err, ErrConcurrentUpdate) {
		t.Fatalf("retry exhausted err = %v, want ErrConcurrentUpdate", err)
	}
	if writer.calls != organizationTxAttempts {
		t.Fatalf("audit calls = %d, want %d", writer.calls, organizationTxAttempts)
	}
	var groups int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_groups WHERE name_key = ?`, "retry-exhausted").Scan(&groups); err != nil || groups != 0 {
		t.Fatalf("failed retries wrote group: %d, %v", groups, err)
	}
}

func TestOrganizationServiceConcurrentDeleteConflict(t *testing.T) {
	ctx := context.Background()
	_, store, svc, writer := newOrgService(t)
	group, err := store.CreateGroup(ctx, nil, Group{Name: "delete-race"})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- svc.DeleteGroup(ctx, 7, group.ID)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	var success, notFound int
	for err := range errs {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrNoGroup):
			notFound++
		default:
			t.Fatalf("unexpected delete error: %v", err)
		}
	}
	if success != 1 || notFound != 1 {
		t.Fatalf("delete outcomes success=%d notFound=%d", success, notFound)
	}
	if writer.count(audit.ActionGroupDeleted) != 1 {
		t.Fatalf("delete audit count = %d, want 1", writer.count(audit.ActionGroupDeleted))
	}
}

func TestClassifySQLiteBusy(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "busy.db")
	db1, err := database.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()
	if _, err := database.Migrate(ctx, db1, database.Migrations()); err != nil {
		t.Fatal(err)
	}
	db2, err := database.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	_, _ = db1.Exec(`PRAGMA busy_timeout=0`)
	_, _ = db2.Exec(`PRAGMA busy_timeout=0`)

	tx, err := db1.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES (?, ?, ?, ?)`,
		"lock", "lock", time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	_, err = db2.BeginTx(ctx, nil)
	if err == nil || !errors.Is(classifyDBError(err, ""), ErrConcurrentUpdate) {
		t.Fatalf("busy error = %v, want ErrConcurrentUpdate", err)
	}
}

func TestClassifySQLiteForeignKey(t *testing.T) {
	ctx := context.Background()
	db, store := testDB(t)
	group, err := store.CreateGroup(ctx, nil, Group{Name: "fk-classifier"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES (?, ?, ?)`,
		999999, group.ID, time.Now().UTC().Format(time.RFC3339))
	if err == nil {
		t.Fatal("expected a foreign key violation from the driver")
	}
	classified := classifyDBError(err, "")
	if !errors.Is(classified, ErrForeignKeyConflict) {
		t.Fatalf("classified = %v, want ErrForeignKeyConflict", classified)
	}
	var dup ErrDuplicate
	if errors.As(classified, &dup) || errors.Is(classified, ErrDatabaseFailure) {
		t.Fatalf("foreign key violation misclassified: %v", classified)
	}
}

func TestClassifySQLiteCheckConstraintIsNotDuplicate(t *testing.T) {
	ctx := context.Background()
	db, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("check-classifier"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO server_monitoring_snapshots (server_id, operational_status, updated_at) VALUES (?, ?, ?)`,
		srv.ID, "invalid-status", time.Now().UTC().Format(time.RFC3339))
	if err == nil {
		t.Fatal("expected a CHECK constraint violation from the driver")
	}
	classified := classifyDBError(err, "")
	if !errors.Is(classified, ErrDatabaseFailure) {
		t.Fatalf("classified = %v, want ErrDatabaseFailure", classified)
	}
	var dup ErrDuplicate
	if errors.As(classified, &dup) {
		t.Fatalf("CHECK violation misclassified as duplicate: %v", classified)
	}
}

func TestOrganizationServicePanicRollsBackAndPropagates(t *testing.T) {
	ctx := context.Background()
	db, _, svc, _ := newOrgService(t)

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("callback panic was not propagated")
			}
		}()
		_ = svc.runTx(ctx, func(tx *sql.Tx) error {
			if err := insertGroupTx(ctx, tx, "panic"); err != nil {
				return err
			}
			panic("callback panic")
		})
	}()

	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_groups WHERE name_key = ?`, "panic").Scan(&n); err != nil || n != 0 {
		t.Fatalf("panic path left a partial mutation: %d, %v", n, err)
	}
}

func TestOrganizationServiceCallbackErrorRollsBack(t *testing.T) {
	ctx := context.Background()
	db, _, svc, writer := newOrgService(t)
	sentinel := errors.New("callback failed")

	err := svc.runTx(ctx, func(tx *sql.Tx) error {
		if err := insertGroupTx(ctx, tx, "callback-error"); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want the callback error", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_groups WHERE name_key = ?`, "callback-error").Scan(&n); err != nil || n != 0 {
		t.Fatalf("callback error left a partial mutation: %d, %v", n, err)
	}
	if len(writer.events) != 0 {
		t.Fatalf("callback error wrote audit: %+v", writer.events)
	}
}

func TestOrganizationServiceCommitSuccess(t *testing.T) {
	ctx := context.Background()
	db, _, svc, writer := newOrgService(t)

	if err := svc.runTx(ctx, func(tx *sql.Tx) error {
		return insertGroupTx(ctx, tx, "commit-success")
	}); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_groups WHERE name_key = ?`, "commit-success").Scan(&n); err != nil || n != 1 {
		t.Fatalf("committed rows = %d, want 1: %v", n, err)
	}
	if len(writer.events) != 0 {
		t.Fatalf("unexpected audit events: %+v", writer.events)
	}
}

func TestOrganizationServiceCommitFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	db, _, svc, writer := newOrgService(t)
	// SQLite enforces FKs at statement time by default. Deferring them makes
	// the violation surface from COMMIT, exercising runTx's commit error path.
	if _, err := db.Exec(`PRAGMA defer_foreign_keys=ON`); err != nil {
		t.Fatal(err)
	}

	var insertErr error
	err := svc.runTx(ctx, func(tx *sql.Tx) error {
		_, insertErr = tx.ExecContext(ctx,
			`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES (?, ?, ?)`,
			999999, 888888, time.Now().UTC().Format(time.RFC3339))
		return insertErr
	})
	if insertErr != nil {
		t.Fatalf("deferred insert failed at statement time, not commit: %v", insertErr)
	}
	if !errors.Is(err, ErrForeignKeyConflict) {
		t.Fatalf("commit failure err = %v, want ErrForeignKeyConflict", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM server_group_members WHERE server_id = ?`, 999999).Scan(&n); err != nil || n != 0 {
		t.Fatalf("failed commit left a partial mutation: %d, %v", n, err)
	}
	if len(writer.events) != 0 {
		t.Fatalf("failed commit wrote audit: %+v", writer.events)
	}
}
