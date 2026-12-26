package server

import (
	"context"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/maintenance"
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

func TestComputeSLAWithExclusions(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	oldServer := now.Add(-40 * 24 * time.Hour)

	// 4h outage inside 24h window: [06:00, 10:00]
	end := now.Add(-2 * time.Hour)
	incs := []UptimeIncident{
		{StartedAt: now.Add(-6 * time.Hour), EndedAt: &end},
	}

	// Partial maintenance exclusion [07:00, 09:00] -> 2h excluded, 2h remaining downtime => 22/24 = 91.67%
	excls := []maintenance.Interval{
		{Start: now.Add(-5 * time.Hour), End: now.Add(-3 * time.Hour)},
	}
	sla, excludedSec := ComputeSLAWithExclusions(now, oldServer, incs, excls, 24*time.Hour)
	if sla != 91.67 || excludedSec != 7200 {
		t.Fatalf("partial exclusion: sla=%v excludedSec=%d, want 91.67 and 7200", sla, excludedSec)
	}

	// Full containment exclusion [05:00, 11:00] -> 4h excluded, 0 remaining => 100.0%
	fullExcl := []maintenance.Interval{
		{Start: now.Add(-7 * time.Hour), End: now.Add(-1 * time.Hour)},
	}
	sla, excludedSec = ComputeSLAWithExclusions(now, oldServer, incs, fullExcl, 24*time.Hour)
	if sla != 100.0 || excludedSec != 14400 {
		t.Fatalf("full exclusion: sla=%v excludedSec=%d, want 100.0 and 14400", sla, excludedSec)
	}
}

func TestGetServerUptimeWithMaintenanceExclusionDB(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	createdAt := now.Add(-40 * 24 * time.Hour)

	var srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('sla-maint-node', '10.0.0.20', 22, 'ops', 'password', 'unknown', $1, $1)
		RETURNING id`, createdAt).Scan(&srvID); err != nil {
		t.Fatalf("insert server: %v", err)
	}

	// Insert a 6-hour outage inside the last 24h: [04:00, 10:00].
	outStart := now.Add(-8 * time.Hour)
	outEnd := now.Add(-2 * time.Hour)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_uptime_incidents (server_id, status, started_at, ended_at, duration_seconds, reason, created_at)
		VALUES ($1, 'offline', $2, $3, 21600, 'reboot', $2)`, srvID, outStart, outEnd); err != nil {
		t.Fatalf("insert incident: %v", err)
	}

	auditStore := audit.NewStore(db)
	maintSvc := maintenance.NewService(db, auditStore, func() time.Time { return now })
	srvStore := NewStore(db)
	srvStore.SetClock(func() time.Time { return now })
	srvStore.SetMaintenanceProvider(maintSvc)

	// 1. Window with exclude_from_sla = false does NOT alter SLA.
	wStart := now.Add(-7 * time.Hour)
	wEnd := now.Add(-3 * time.Hour) // 4h overlap
	win, err := maintSvc.Create(ctx, nil, maintenance.UpsertInput{
		Name:           "No SLA Exclusion",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &wStart,
		EndsAt:         &wEnd,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: false,
	})
	if err != nil {
		t.Fatalf("create window: %v", err)
	}

	summaryNoExcl, err := srvStore.GetServerUptime(ctx, srvID, 30, 50)
	if err != nil {
		t.Fatalf("GetServerUptime (no excl): %v", err)
	}
	// 18/24 = 75.00%
	if summaryNoExcl.SLA24h != 75.0 || summaryNoExcl.MaintenanceExcludedSeconds != 0 {
		t.Fatalf("expected SLA24h=75.0 excluded=0, got SLA24h=%v excluded=%d", summaryNoExcl.SLA24h, summaryNoExcl.MaintenanceExcludedSeconds)
	}

	// 2. Enable exclude_from_sla = true -> 4h subtracted, leaving 2h downtime => 22/24 = 91.67%, excluded=14400s.
	if _, err := maintSvc.Update(ctx, nil, win.ID, maintenance.UpsertInput{
		Name:           "With SLA Exclusion",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &wStart,
		EndsAt:         &wEnd,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("update window: %v", err)
	}

	summaryExcl, err := srvStore.GetServerUptime(ctx, srvID, 30, 50)
	if err != nil {
		t.Fatalf("GetServerUptime (with excl): %v", err)
	}
	if summaryExcl.SLA24h != 91.67 || summaryExcl.MaintenanceExcludedSeconds != 14400 {
		t.Fatalf("expected SLA24h=91.67 excluded=14400, got SLA24h=%v excluded=%d", summaryExcl.SLA24h, summaryExcl.MaintenanceExcludedSeconds)
	}
	if summaryExcl.SLA7d <= summaryNoExcl.SLA7d || summaryExcl.SLA30d <= summaryNoExcl.SLA30d {
		t.Fatalf("expected 7d and 30d SLA to improve with exclusion: before=(%v,%v) after=(%v,%v)",
			summaryNoExcl.SLA7d, summaryNoExcl.SLA30d, summaryExcl.SLA7d, summaryExcl.SLA30d)
	}
}
