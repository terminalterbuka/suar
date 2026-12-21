package server

import (
	"context"
	"testing"
	"time"

	"suar/internal/database"
)

func TestComputeSLAAndMTTR(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	oldServer := now.Add(-40 * 24 * time.Hour)

	// 1. No incidents -> 100% SLA, nil MTTR.
	if got := ComputeSLA(now, oldServer, nil, 24*time.Hour); got != 100 {
		t.Fatalf("expected 100, got %v", got)
	}
	if got := ComputeMTTR(now, nil, 30*24*time.Hour); got != nil {
		t.Fatalf("expected nil MTTR, got %v", *got)
	}

	// 2. Incident crossing 24h boundary: started 25h ago, ended 23h ago -> 1h downtime inside 24h window.
	end1 := now.Add(-23 * time.Hour)
	dur1 := int64(2 * 3600)
	incs := []UptimeIncident{
		{StartedAt: now.Add(-25 * time.Hour), EndedAt: &end1, DurationSeconds: &dur1},
	}
	// 23/24 = 95.8333... -> 95.83
	if got := ComputeSLA(now, oldServer, incs, 24*time.Hour); got != 95.83 {
		t.Fatalf("expected 95.83, got %v", got)
	}
	if got := ComputeMTTR(now, incs, 30*24*time.Hour); got == nil || *got != dur1 {
		t.Fatalf("expected MTTR=%d, got %v", dur1, got)
	}

	// 3. Open incident (ended_at == nil): started 6h ago on a server created 12h ago -> 50.0% SLA.
	newServer := now.Add(-12 * time.Hour)
	openIncs := []UptimeIncident{
		{StartedAt: now.Add(-6 * time.Hour), EndedAt: nil},
	}
	if got := ComputeSLA(now, newServer, openIncs, 24*time.Hour); got != 50.0 {
		t.Fatalf("expected 50.0 for new server with 6h open incident, got %v", got)
	}
}

func TestExtractMaxInodePercent(t *testing.T) {
	if _, _, ok := ExtractMaxInodePercent(nil); ok {
		t.Fatal("expected ok=false for nil DiskData")
	}
	if _, _, ok := ExtractMaxInodePercent(&DiskData{Filesystems: []DiskEntry{{MountPoint: "/"}}}); ok {
		t.Fatal("expected ok=false when no inode data exists")
	}
	p1, p2 := 42.5, 91.2
	pct, mount, ok := ExtractMaxInodePercent(&DiskData{
		Filesystems: []DiskEntry{
			{MountPoint: "/", InodesPercent: &p1},
			{MountPoint: "/var", InodesPercent: &p2},
		},
	})
	if !ok || pct != 91.2 || mount != "/var" {
		t.Fatalf("got (%v, %q, %v), want (91.2, \"/var\", true)", pct, mount, ok)
	}
}

func TestUptimeIncidentLifecycleDB(t *testing.T) {
	ctx := context.Background()
	db := database.OpenBareTestDB(t)
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	var srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('uptime-node-01', '10.0.0.10', 22, 'ops', 'password', 'unknown', NOW(), NOW())
		RETURNING id`).Scan(&srvID); err != nil {
		t.Fatalf("insert test server: %v", err)
	}

	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	reason := "ssh_timeout"

	// 1. Offline poll opens exactly one incident.
	if err := recordUptimeIncidentTx(ctx, db, srvID, "offline", &reason, t0); err != nil {
		t.Fatalf("record offline 1: %v", err)
	}
	// 2. Repeated offline poll is idempotent (partial unique index prevents duplicates).
	if err := recordUptimeIncidentTx(ctx, db, srvID, "offline", &reason, t0.Add(time.Minute)); err != nil {
		t.Fatalf("record offline 2: %v", err)
	}
	var openCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_uptime_incidents WHERE server_id = $1 AND ended_at IS NULL`, srvID).Scan(&openCount); err != nil {
		t.Fatalf("count open: %v", err)
	}
	if openCount != 1 {
		t.Fatalf("expected 1 open incident, got %d", openCount)
	}

	// 3. Recovery closes the incident with duration_seconds >= 0.
	t1 := t0.Add(5 * time.Minute)
	if err := recordUptimeIncidentTx(ctx, db, srvID, "online", nil, t1); err != nil {
		t.Fatalf("record online: %v", err)
	}
	var dur int64
	if err := db.QueryRowContext(ctx, `SELECT duration_seconds FROM server_uptime_incidents WHERE server_id = $1`, srvID).Scan(&dur); err != nil {
		t.Fatalf("query duration: %v", err)
	}
	if dur != 300 {
		t.Fatalf("expected duration_seconds=300, got %d", dur)
	}
}
