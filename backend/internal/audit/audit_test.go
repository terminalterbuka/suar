package audit

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"suar/internal/database"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return NewStore(db)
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

	var action, outcome, correlation, metadata string
	var userID, resourceID int64
	err = store.db.QueryRowContext(ctx, `SELECT action, outcome, correlation_id, user_id,
		resource_id, metadata FROM audit_events WHERE action = ?`, ActionSessionClose).
		Scan(&action, &outcome, &correlation, &userID, &resourceID, &metadata)
	if err != nil {
		t.Fatalf("read close: %v", err)
	}
	if action != ActionSessionClose || outcome != "closed" || correlation != "abc123" ||
		userID != 7 || resourceID != 3 {
		t.Fatalf("close row = %q %q %q user=%d res=%d", action, outcome, correlation, userID, resourceID)
	}
	if metadata != `{"close_reason":"exit","duration_ms":1200}` {
		t.Fatalf("metadata = %q", metadata)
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
		WHERE action = ? AND outcome = ?`, ActionSessionClose, OutcomeInterrupted).Scan(&n); err != nil {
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
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "bare.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := NewStore(db)
	err = store.Insert(ctx, Event{Action: ActionSessionOpen, Outcome: "connected", CorrelationID: "x"})
	if err == nil {
		t.Fatal("insert without schema succeeded")
	}
	if _, err := store.CloseInterruptedSessions(ctx, time.Now()); err == nil {
		t.Fatal("recovery without schema succeeded")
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
