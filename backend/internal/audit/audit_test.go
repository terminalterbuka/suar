package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"suar/internal/database"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	return NewStore(database.OpenTestDB(t))
}

func TestInsertAndReadBack(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	uid := int64(7)
	sid := int64(3)
	created := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	err := store.Insert(ctx, Event{
		UserID:        &uid,
		Action:        ActionSessionOpen,
		ResourceType:  ResourceTypeServer,
		ResourceID:    &sid,
		Outcome:       "connected",
		CorrelationID: "abc123",
		CreatedAt:     created,
	})
	if err != nil {
		t.Fatalf("insert open: %v", err)
	}
	err = store.Insert(ctx, Event{
		UserID:        &uid,
		Action:        ActionSessionClose,
		ResourceType:  ResourceTypeServer,
		ResourceID:    &sid,
		Outcome:       "closed",
		CorrelationID: "abc123",
		Metadata:      map[string]any{"duration_ms": 1200, "close_reason": "exit"},
		CreatedAt:     created.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("insert close: %v", err)
	}

	var action, outcome, correlation, source, metadata string
	var userID, resourceID int64
	err = store.db.QueryRowContext(ctx, `SELECT action, outcome, correlation_id, source, user_id,
		resource_id, metadata FROM audit_events WHERE action = $1`, ActionSessionClose).
		Scan(&action, &outcome, &correlation, &source, &userID, &resourceID, &metadata)
	if err != nil {
		t.Fatalf("read close: %v", err)
	}
	if action != ActionSessionClose || outcome != "closed" || correlation != "abc123" ||
		source != SourceWeb || userID != 7 || resourceID != 3 {
		t.Fatalf("close row = %q %q %q source=%q user=%d res=%d", action, outcome, correlation, source, userID, resourceID)
	}
	var gotMeta map[string]any
	if err := json.Unmarshal([]byte(metadata), &gotMeta); err != nil {
		t.Fatalf("unmarshal metadata %q: %v", metadata, err)
	}
	if len(gotMeta) != 2 || gotMeta["close_reason"] != "exit" || gotMeta["duration_ms"] != float64(1200) {
		t.Fatalf("metadata = %v", gotMeta)
	}
}

func TestInsertAllowsNilActorAndMonitoringActions(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	err := store.Insert(ctx, Event{
		Action:        ActionMonitoringRefreshCompleted,
		ResourceType:  ResourceTypeServer,
		ResourceID:    func() *int64 { id := int64(42); return &id }(),
		Outcome:       OutcomeSuccess,
		CorrelationID: "0123456789abcdef0123456789abcdef",
		Metadata:      map[string]any{"job_id": "j1", "server_id": 42, "status": "completed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var actor sql.NullInt64
	var action, resourceType, outcome, correlation string
	if err := store.db.QueryRowContext(ctx, `SELECT user_id, action, resource_type, outcome, correlation_id
		FROM audit_events WHERE action = $1`, ActionMonitoringRefreshCompleted).Scan(
		&actor, &action, &resourceType, &outcome, &correlation); err != nil {
		t.Fatal(err)
	}
	if actor.Valid {
		t.Fatalf("nil actor stored as %d", actor.Int64)
	}
	if action != ActionMonitoringRefreshCompleted || resourceType != ResourceTypeServer ||
		outcome != OutcomeSuccess || correlation != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("row = %q %q %q %q", action, resourceType, outcome, correlation)
	}
}

func TestInsertTxUsesCallerTransaction(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = store.InsertTx(ctx, tx, Event{Action: "test.tx", Outcome: "success", CorrelationID: "tx-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = $1`, "test.tx").Scan(&n); err != nil || n != 0 {
		t.Fatalf("rollback left audit rows: %d, %v", n, err)
	}

	tx, err = store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertTx(ctx, tx, Event{Action: "test.tx", Outcome: "success", CorrelationID: "tx-2"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action = $1`, "test.tx").Scan(&n); err != nil || n != 1 {
		t.Fatalf("commit stored %d audit rows, want 1: %v", n, err)
	}
}

func TestCloseInterruptedSessions(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	// Two interrupted sessions and one that already closed cleanly.
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	for _, correlation := range []string{"orphan-1", "orphan-2"} {
		if err := store.Insert(ctx, Event{Action: ActionSessionOpen, Outcome: "connected",
			CorrelationID: correlation, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Insert(ctx, Event{Action: ActionSessionOpen, Outcome: "connected",
		CorrelationID: "paired", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.Insert(ctx, Event{Action: ActionSessionClose, Outcome: "closed",
		CorrelationID: "paired", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	recovered, err := store.CloseInterruptedSessions(ctx, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if recovered != 2 {
		t.Fatalf("recovered = %d, want 2", recovered)
	}

	var n int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action = $1 AND outcome = $2`, ActionSessionClose, OutcomeInterrupted).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("interrupted closes = %d, want 2", n)
	}
	// The cleanly closed session got no synthetic close.
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE correlation_id = 'paired'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("paired session events = %d, want 2", n)
	}

	// Idempotent: a second startup run recovers nothing.
	recovered, err = store.CloseInterruptedSessions(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("second recovery: %v", err)
	}
	if recovered != 0 {
		t.Fatalf("second recovery = %d, want 0", recovered)
	}
}

func TestNoEventsTableFailsCleanly(t *testing.T) {
	// A database without the migration must error, not panic (the schema
	// is created by the embedded runner in production; this guards a
	// mis-wired store).
	ctx := context.Background()
	db := database.OpenBareTestDB(t)
	store := NewStore(db)
	err := store.Insert(ctx, Event{Action: ActionSessionOpen, Outcome: "connected", CorrelationID: "x"})
	if err == nil {
		t.Fatal("insert without schema succeeded")
	}
	if _, err := store.CloseInterruptedSessions(ctx, time.Now()); err == nil {
		t.Fatal("recovery without schema succeeded")
	}
	if _, err := store.CloseInterruptedLogStreams(ctx, time.Now()); err == nil {
		t.Fatal("log stream recovery without schema succeeded")
	}
}

func TestCloseInterruptedLogStreams(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	now := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	for _, correlation := range []string{"log-orphan-1", "log-orphan-2"} {
		if err := store.Insert(ctx, Event{
			Action: ActionLogsStreamOpen, Outcome: "opened",
			CorrelationID: correlation, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Insert(ctx, Event{
		Action: ActionLogsStreamOpen, Outcome: "opened",
		CorrelationID: "log-paired", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Insert(ctx, Event{
		Action: ActionLogsStreamClose, Outcome: "closed",
		CorrelationID: "log-paired", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	recovered, err := store.CloseInterruptedLogStreams(ctx, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if recovered != 2 {
		t.Fatalf("recovered = %d, want 2", recovered)
	}

	var n int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE action = $1 AND outcome = $2`, ActionLogsStreamClose, OutcomeInterrupted).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("interrupted closes = %d, want 2", n)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events
		WHERE correlation_id = 'log-paired'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("paired log stream events = %d, want 2", n)
	}

	recovered, err = store.CloseInterruptedLogStreams(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("second recovery: %v", err)
	}
	if recovered != 0 {
		t.Fatalf("second recovery = %d, want 0", recovered)
	}
}

func TestMetadataOmitted(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	if err := store.Insert(ctx, Event{Action: ActionSessionOpen, Outcome: "connected",
		CorrelationID: "m1", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var metadata sql.NullString
	if err := store.db.QueryRowContext(ctx, `SELECT metadata FROM audit_events
		WHERE correlation_id = 'm1'`).Scan(&metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Valid {
		t.Fatalf("metadata = %q, want NULL", metadata.String)
	}
}

func TestInsertSourceValidationAndMCP(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	if err := store.Insert(ctx, Event{
		Action:        ActionMCPToolCall,
		ResourceType:  ResourceTypeMCPTool,
		Outcome:       OutcomeSuccess,
		CorrelationID: "mcp-1",
		Source:        SourceMCP,
	}); err != nil {
		t.Fatalf("insert mcp event: %v", err)
	}
	var gotSource string
	if err := store.db.QueryRowContext(ctx, `SELECT source FROM audit_events WHERE correlation_id = 'mcp-1'`).Scan(&gotSource); err != nil {
		t.Fatal(err)
	}
	if gotSource != SourceMCP {
		t.Fatalf("source = %q, want %q", gotSource, SourceMCP)
	}
	if err := store.Insert(ctx, Event{
		Action:        ActionMCPToolCall,
		ResourceType:  ResourceTypeMCPTool,
		Outcome:       OutcomeSuccess,
		CorrelationID: "bad-src",
		Source:        "cli",
	}); err == nil {
		t.Fatal("expected error for invalid source")
	}
}
