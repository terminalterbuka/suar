package maintenance

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
)

type failingAudit struct {
	err error
}

func (f failingAudit) InsertTx(_ context.Context, _ *sql.Tx, _ audit.Event) error {
	return f.err
}

func seedTestTopology(t *testing.T, db *sql.DB) (server1, server2, groupID, tagID, userID int64) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('maint-admin', 'hash', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-a', '10.0.0.1', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&server1); err != nil {
		t.Fatalf("seed server1: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-b', '10.0.0.2', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&server2); err != nil {
		t.Fatalf("seed server2: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('prod', 'prod', $1, $1) RETURNING id`, now).Scan(&groupID); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_tags (name, name_key, created_at)
		VALUES ('web', 'web', $1) RETURNING id`, now).Scan(&tagID); err != nil {
		t.Fatalf("seed tag: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`, server1, groupID, now); err != nil {
		t.Fatalf("seed group member: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id, created_at) VALUES ($1, $2, $3)`, server2, tagID, now); err != nil {
		t.Fatalf("seed tag member: %v", err)
	}
	return server1, server2, groupID, tagID, userID
}

func TestMigration0032CheckConstraints(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Now().UTC()

	badQueries := []struct {
		name  string
		query string
		args  []any
	}{
		{
			name:  "one_time ends_at <= starts_at",
			query: `INSERT INTO maintenance_windows (name, schedule_type, starts_at, ends_at, target_type) VALUES ('bad', 'one_time', $1, $1, 'all')`,
			args:  []any{now},
		},
		{
			name:  "recurring duration 0",
			query: `INSERT INTO maintenance_windows (name, schedule_type, cron_expr, duration_minutes, target_type) VALUES ('bad', 'recurring', '0 2 * * *', 0, 'all')`,
		},
		{
			name:  "recurring duration > 10080",
			query: `INSERT INTO maintenance_windows (name, schedule_type, cron_expr, duration_minutes, target_type) VALUES ('bad', 'recurring', '0 2 * * *', 10081, 'all')`,
		},
		{
			name:  "target_type all with target_id",
			query: `INSERT INTO maintenance_windows (name, schedule_type, starts_at, ends_at, target_type, target_id) VALUES ('bad', 'one_time', $1, $2, 'all', 1)`,
			args:  []any{now, now.Add(time.Hour)},
		},
		{
			name:  "target_type server without target_id",
			query: `INSERT INTO maintenance_windows (name, schedule_type, starts_at, ends_at, target_type) VALUES ('bad', 'one_time', $1, $2, 'server')`,
			args:  []any{now, now.Add(time.Hour)},
		},
	}

	for _, tc := range badQueries {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, tc.query, tc.args...); err == nil {
				t.Fatalf("expected CHECK constraint failure for %s", tc.name)
			}
		})
	}
}

func TestStoreAndServiceCRUDAndQueries(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	srv1, srv2, groupID, tagID, userID := seedTestTopology(t, db)

	fixedNow := time.Date(2026, 9, 10, 2, 30, 0, 0, time.UTC)
	auditStore := audit.NewStore(db)
	svc := NewService(db, auditStore, func() time.Time { return fixedNow })

	// Create one_time window active right now targeting group (covers srv1).
	w1, err := svc.Create(ctx, &userID, UpsertInput{
		Name:           "Prod Maintenance",
		Description:    "Kernel upgrades",
		Enabled:        true,
		ScheduleType:   ScheduleTypeOneTime,
		StartsAt:       timePtr(fixedNow.Add(-30 * time.Minute)),
		EndsAt:         timePtr(fixedNow.Add(30 * time.Minute)),
		Timezone:       "UTC",
		TargetType:     TargetTypeGroup,
		TargetID:       &groupID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	})
	if err != nil {
		t.Fatalf("Create w1: %v", err)
	}
	if w1.Status != StatusActive || w1.TargetName != "prod" {
		t.Fatalf("unexpected w1 view: status=%s targetName=%q", w1.Status, w1.TargetName)
	}

	// Create recurring window active right now targeting tag (covers srv2), suppress_alerts=false.
	w2, err := svc.Create(ctx, &userID, UpsertInput{
		Name:            "Web Rolling",
		Enabled:         true,
		ScheduleType:    ScheduleTypeRecurring,
		CronExpr:        strPtr("0 2 * * *"),
		DurationMinutes: intPtr(60),
		Timezone:        "UTC",
		TargetType:      TargetTypeTag,
		TargetID:        &tagID,
		SuppressAlerts:  false,
		ExcludeFromSLA:  true,
	})
	if err != nil {
		t.Fatalf("Create w2: %v", err)
	}
	if w2.Status != StatusActive || w2.TargetName != "web" {
		t.Fatalf("unexpected w2 view: status=%s targetName=%q", w2.Status, w2.TargetName)
	}

	// Non-existent target -> ErrTargetNotFound.
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:         "Missing Target",
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     timePtr(fixedNow),
		EndsAt:       timePtr(fixedNow.Add(time.Hour)),
		TargetType:   TargetTypeServer,
		TargetID:     int64Ptr(999999),
	}); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("expected ErrTargetNotFound, got %v", err)
	}

	// List & Get
	list, err := svc.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("List: len=%d err=%v", len(list), err)
	}
	got, err := svc.Get(ctx, w1.ID)
	if err != nil || got.ID != w1.ID {
		t.Fatalf("Get: %v %v", got, err)
	}
	if _, err := svc.Get(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing: got %v want ErrNotFound", err)
	}

	// SuppressedServerIDs: srv1 is suppressed, srv2 is NOT (suppress_alerts=false).
	targets, err := svc.ListAllServerTargets(ctx)
	if err != nil || len(targets) != 2 {
		t.Fatalf("ListAllServerTargets: len=%d err=%v", len(targets), err)
	}
	suppressed, err := svc.SuppressedServerIDs(ctx, targets, fixedNow)
	if err != nil {
		t.Fatalf("SuppressedServerIDs: %v", err)
	}
	if !suppressed[srv1] || suppressed[srv2] {
		t.Fatalf("unexpected suppressed map: %+v", suppressed)
	}

	// ActiveWindowsForServer with filters.
	activeSrv2Suppress, err := svc.ActiveWindowsForServer(ctx, targets[1], fixedNow, ActiveFilter{SuppressAlertsOnly: true})
	if err != nil || len(activeSrv2Suppress) != 0 {
		t.Fatalf("expected 0 suppress windows for srv2, got %d err=%v", len(activeSrv2Suppress), err)
	}
	activeSrv2SLA, err := svc.ActiveWindowsForServer(ctx, targets[1], fixedNow, ActiveFilter{ExcludeFromSLAOnly: true})
	if err != nil || len(activeSrv2SLA) != 1 {
		t.Fatalf("expected 1 SLA window for srv2, got %d err=%v", len(activeSrv2SLA), err)
	}

	// InMaintenanceByServerIDs: both srv1 and srv2 are in maintenance.
	inMaint, err := svc.InMaintenanceByServerIDs(ctx, []int64{srv1, srv2}, fixedNow)
	if err != nil || !inMaint[srv1] || !inMaint[srv2] {
		t.Fatalf("InMaintenanceByServerIDs: %+v err=%v", inMaint, err)
	}

	// ActiveSummary
	summary, err := svc.ActiveSummary(ctx, targets, fixedNow)
	if err != nil || len(summary.Windows) != 2 || len(summary.AffectedServerIDs) != 2 {
		t.Fatalf("ActiveSummary: %+v err=%v", summary, err)
	}

	// Scoped targets for groupID only -> returns only srv1.
	scopedTargets, err := svc.ListScopedServerTargets(ctx, auth.AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     []int64{groupID},
	})
	if err != nil || len(scopedTargets) != 1 || scopedTargets[0].ServerID != srv1 {
		t.Fatalf("ListScopedServerTargets: %+v err=%v", scopedTargets, err)
	}
	// Unrestricted & empty filter paths
	allScoped, err := svc.ListScopedServerTargets(ctx, auth.AccessScopeFilter{Unrestricted: true})
	if err != nil || len(allScoped) != 2 {
		t.Fatalf("unrestricted ListScopedServerTargets: len=%d err=%v", len(allScoped), err)
	}
	emptyScoped, err := svc.ListScopedServerTargets(ctx, auth.AccessScopeFilter{Unrestricted: false})
	if err != nil || len(emptyScoped) != 0 {
		t.Fatalf("empty ListScopedServerTargets: len=%d err=%v", len(emptyScoped), err)
	}

	// Update non-existent window -> ErrNotFound
	if _, err := svc.Update(ctx, &userID, 999999, UpsertInput{
		Name:         "Missing",
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     timePtr(fixedNow),
		EndsAt:       timePtr(fixedNow.Add(time.Hour)),
		TargetType:   TargetTypeAll,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Update missing: got %v want ErrNotFound", err)
	}
	// Missing group/tag target -> ErrTargetNotFound
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:         "Missing Group",
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     timePtr(fixedNow),
		EndsAt:       timePtr(fixedNow.Add(time.Hour)),
		TargetType:   TargetTypeGroup,
		TargetID:     int64Ptr(999999),
	}); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("Create missing group: got %v want ErrTargetNotFound", err)
	}
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:         "Missing Tag",
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     timePtr(fixedNow),
		EndsAt:       timePtr(fixedNow.Add(time.Hour)),
		TargetType:   TargetTypeTag,
		TargetID:     int64Ptr(999999),
	}); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("Create missing tag: got %v want ErrTargetNotFound", err)
	}

	// SLAExclusionIntervalsForServer over 24h for srv1 -> 1h interval.
	excls, err := svc.SLAExclusionIntervalsForServer(ctx, srv1, fixedNow.Add(-24*time.Hour), fixedNow.Add(time.Hour))
	if err != nil || len(excls) != 1 || excls[0].End.Sub(excls[0].Start) != time.Hour {
		t.Fatalf("SLAExclusionIntervalsForServer: %+v err=%v", excls, err)
	}

	// Update w1 -> disable it
	updated, err := svc.Update(ctx, &userID, w1.ID, UpsertInput{
		Name:           "Prod Maintenance Updated",
		Enabled:        false,
		ScheduleType:   ScheduleTypeOneTime,
		StartsAt:       timePtr(fixedNow.Add(-30 * time.Minute)),
		EndsAt:         timePtr(fixedNow.Add(30 * time.Minute)),
		Timezone:       "UTC",
		TargetType:     TargetTypeGroup,
		TargetID:       &groupID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	})
	if err != nil || updated.Status != StatusDisabled || updated.Name != "Prod Maintenance Updated" {
		t.Fatalf("Update: %+v err=%v", updated, err)
	}

	// Delete w1 & verify audit trail
	if err := svc.Delete(ctx, &userID, w1.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := svc.Delete(ctx, &userID, w1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete again: got %v want ErrNotFound", err)
	}

	var auditCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE resource_type = $1`, audit.ResourceTypeMaintenanceWindow).Scan(&auditCount); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if auditCount != 4 { // 2 creates + 1 update + 1 delete
		t.Fatalf("auditCount = %d, want 4", auditCount)
	}
}

func TestStoreFailClosedAudit(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 9, 10, 2, 0, 0, 0, time.UTC)

	nilAuditSvc := NewService(db, nil, func() time.Time { return now })
	_, err := nilAuditSvc.Create(ctx, nil, UpsertInput{
		Name:         "No Audit",
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     timePtr(now),
		EndsAt:       timePtr(now.Add(time.Hour)),
		TargetType:   TargetTypeAll,
	})
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable for nil audit, got %v", err)
	}

	failAuditSvc := NewService(db, failingAudit{err: errors.New("db write blocked")}, func() time.Time { return now })
	_, err = failAuditSvc.Create(ctx, nil, UpsertInput{
		Name:         "Failing Audit",
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     timePtr(now),
		EndsAt:       timePtr(now.Add(time.Hour)),
		TargetType:   TargetTypeAll,
	})
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable for failing audit, got %v", err)
	}

	// Confirm rollback left 0 rows.
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM maintenance_windows`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 rows after fail-closed rollback, got %d", count)
	}
}

func TestIsProbeInMaintenance(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	var userID, srv1, srv2, grp1, grp2, tag1 int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('probe-maint-admin', 'x', 'admin', NOW(), NOW()) RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, created_at, updated_at)
		VALUES ('pm-srv-1', '10.1.0.1', 22, 'ops', 'password', NOW(), NOW()) RETURNING id`).Scan(&srv1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, created_at, updated_at)
		VALUES ('pm-srv-2', '10.1.0.2', 22, 'ops', 'password', NOW(), NOW()) RETURNING id`).Scan(&srv2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('PM Group 1', 'pm-group-1', NOW(), NOW()) RETURNING id`).Scan(&grp1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('PM Group 2', 'pm-group-2', NOW(), NOW()) RETURNING id`).Scan(&grp2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_tags (name, name_key, created_at)
		VALUES ('edge', 'edge', NOW()) RETURNING id`).Scan(&tag1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2)`, srv1, grp1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1, $2)`, srv2, tag1); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	svc := NewService(db, audit.NewStore(db), func() time.Time { return now })

	// No active windows -> false
	inMaint, err := svc.IsProbeInMaintenance(ctx, &srv1, nil, now)
	if err != nil || inMaint {
		t.Fatalf("no windows: inMaint=%v err=%v", inMaint, err)
	}

	// Window with exclude_from_sla = false must NOT mark probe in maintenance for SLA.
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:           "Alerts Only Window",
		Enabled:        true,
		ScheduleType:   ScheduleTypeOneTime,
		StartsAt:       timePtr(now.Add(-10 * time.Minute)),
		EndsAt:         timePtr(now.Add(10 * time.Minute)),
		TargetType:     TargetTypeAll,
		SuppressAlerts: true,
		ExcludeFromSLA: false,
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, nil, nil, now); err != nil || ok {
		t.Fatalf("exclude_from_sla=false should return false: ok=%v err=%v", ok, err)
	}

	// Group window covers group probe AND server probe belonging to grp1, not srv2 or global.
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:           "Group 1 SLA Window",
		Enabled:        true,
		ScheduleType:   ScheduleTypeOneTime,
		StartsAt:       timePtr(now.Add(-10 * time.Minute)),
		EndsAt:         timePtr(now.Add(10 * time.Minute)),
		TargetType:     TargetTypeGroup,
		TargetID:       &grp1,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, &srv1, nil, now); err != nil || !ok {
		t.Fatalf("srv1 in grp1 should be in maintenance: ok=%v err=%v", ok, err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, nil, &grp1, now); err != nil || !ok {
		t.Fatalf("grp1 probe should be in maintenance: ok=%v err=%v", ok, err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, nil, &grp2, now); err != nil || ok {
		t.Fatalf("grp2 probe should not be in maintenance: ok=%v err=%v", ok, err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, &srv2, nil, now); err != nil || ok {
		t.Fatalf("srv2 probe should not be in maintenance: ok=%v err=%v", ok, err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, nil, nil, now); err != nil || ok {
		t.Fatalf("global probe should not match group window: ok=%v err=%v", ok, err)
	}

	// Tag window covers srv2 probe.
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:           "Edge Tag Window",
		Enabled:        true,
		ScheduleType:   ScheduleTypeOneTime,
		StartsAt:       timePtr(now.Add(-10 * time.Minute)),
		EndsAt:         timePtr(now.Add(10 * time.Minute)),
		TargetType:     TargetTypeTag,
		TargetID:       &tag1,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, &srv2, nil, now); err != nil || !ok {
		t.Fatalf("srv2 with edge tag should be in maintenance: ok=%v err=%v", ok, err)
	}

	// Global window covers global probe too.
	if _, err := svc.Create(ctx, &userID, UpsertInput{
		Name:           "Global SLA Window",
		Enabled:        true,
		ScheduleType:   ScheduleTypeOneTime,
		StartsAt:       timePtr(now.Add(-10 * time.Minute)),
		EndsAt:         timePtr(now.Add(10 * time.Minute)),
		TargetType:     TargetTypeAll,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.IsProbeInMaintenance(ctx, nil, nil, now); err != nil || !ok {
		t.Fatalf("global probe should match TargetTypeAll window: ok=%v err=%v", ok, err)
	}
}
