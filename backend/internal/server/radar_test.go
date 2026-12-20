package server

import (
	"context"
	"database/sql"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
)

type countingExecer struct {
	inner   dbExecer
	queries atomic.Int64
}

func (c *countingExecer) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	c.queries.Add(1)
	return c.inner.ExecContext(ctx, query, args...)
}

func (c *countingExecer) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	c.queries.Add(1)
	return c.inner.QueryContext(ctx, query, args...)
}

func (c *countingExecer) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	c.queries.Add(1)
	return c.inner.QueryRowContext(ctx, query, args...)
}

func TestLoadRadarSnapshotSingleQueryAndEmpty(t *testing.T) {
	db := database.OpenTestDB(t)
	store := NewStore(db)
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// Empty fleet
	counter := &countingExecer{inner: db}
	snap, err := store.LoadRadarSnapshot(ctx, counter, NormalizeRadarQuery(RadarQuery{}), now)
	if err != nil {
		t.Fatalf("empty snapshot failed: %v", err)
	}
	if counter.queries.Load() != 1 {
		t.Fatalf("empty query count = %d, want 1", counter.queries.Load())
	}
	if snap.Nodes == nil || len(snap.Nodes) != 0 {
		t.Fatalf("expected non-nil empty nodes, got %#v", snap.Nodes)
	}
	if snap.Groups == nil || len(snap.Groups) != 0 {
		t.Fatalf("expected non-nil empty groups, got %#v", snap.Groups)
	}
	if snap.Summary.Total != 0 {
		t.Fatalf("expected total 0, got %+v", snap.Summary)
	}

	// Populate multiple servers + jump hosts + groups + tags
	for i := 0; i < 6; i++ {
		if _, err := store.Create(ctx, nil, Server{
			Name:       "node-" + string(rune('a'+i)),
			Hostname:   "10.0.0." + string(rune('1'+i)),
			Port:       22,
			Username:   "deploy",
			AuthMethod: AuthMethodPassword,
			Status:     StatusUnknown,
		}); err != nil {
			t.Fatalf("create server %d: %v", i, err)
		}
	}

	counter.queries.Store(0)
	snap, err = store.LoadRadarSnapshot(ctx, counter, NormalizeRadarQuery(RadarQuery{}), now)
	if err != nil {
		t.Fatalf("populated snapshot failed: %v", err)
	}
	if counter.queries.Load() != 1 {
		t.Fatalf("populated query count = %d, want 1 (O(1) no N+1)", counter.queries.Load())
	}
	if snap.Summary.Total != 6 || len(snap.Nodes) != 6 {
		t.Fatalf("unexpected total/nodes: summary=%+v len=%d", snap.Summary, len(snap.Nodes))
	}
	if snap.Summary.Unknown != 6 {
		t.Fatalf("expected 6 unknown nodes, got %+v", snap.Summary)
	}
}

func TestLoadRadarSnapshotScopeFilterEmpty(t *testing.T) {
	db := database.OpenTestDB(t)
	store := NewStore(db)
	ctx := auth.WithScopeFilter(context.Background(), auth.AccessScopeFilter{Unrestricted: false})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	if _, err := store.Create(context.Background(), nil, Server{
		Name: "hidden", Hostname: "10.0.0.9", Port: 22,
		Username: "deploy", AuthMethod: AuthMethodPassword, Status: StatusUnknown,
	}); err != nil {
		t.Fatal(err)
	}

	snap, err := store.LoadRadarSnapshot(ctx, db, NormalizeRadarQuery(RadarQuery{}), now)
	if err != nil {
		t.Fatalf("scoped empty snapshot failed: %v", err)
	}
	if snap.Summary.Total != 0 || len(snap.Nodes) != 0 || len(snap.Groups) != 0 {
		t.Fatalf("expected fully empty scoped snapshot, got %+v", snap)
	}
}
