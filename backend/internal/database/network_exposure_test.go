package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestServerNetworkExposureRepositoryAndMigration0030(t *testing.T) {
	ctx := context.Background()
	db := OpenTestDB(t)

	// Verify alert_rules accepts all 17 conditions including public_port_drift & firewall_inactive.
	allConditions := []string{
		"server_offline", "server_degraded", "cpu_high", "memory_high", "disk_high",
		"disk_inode", "net_rx_high", "net_tx_high", "temp_high", "service_down",
		"probe_down", "tls_expiring", "zfs_degraded", "raid_degraded", "smart_failing",
		"public_port_drift", "firewall_inactive",
	}
	for i, cond := range allConditions {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO alert_rules (name, scope_type, condition, severity, enabled, created_at, updated_at)
			 VALUES ($1, 'all', $2, 'warning', TRUE, NOW(), NOW())`,
			"rule-"+cond, cond,
		); err != nil {
			t.Fatalf("condition %d (%s) rejected: %v", i, cond, err)
		}
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO alert_rules (name, scope_type, condition, severity, enabled, created_at, updated_at)
		 VALUES ('bad-rule', 'all', 'invalid_condition_xyz', 'warning', TRUE, NOW(), NOW())`,
	); err == nil {
		t.Fatal("expected invalid condition to be rejected by alert_rules_condition_check")
	}

	var s1, s2 int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		 VALUES ('net-s1', '10.0.5.1', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&s1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		 VALUES ('net-s2', '10.0.5.2', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&s2); err != nil {
		t.Fatal(err)
	}

	// Missing snapshot returns sql.ErrNoRows.
	if _, err := GetServerNetworkSnapshot(ctx, db, s1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows, got %v", err)
	}

	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	snap := ServerNetworkSnapshotRecord{
		ServerID:              s1,
		OverallStatus:         "healthy",
		SocketsCapability:     "available",
		FirewallCapability:    "available",
		FirewallBackend:       "ufw",
		FirewallStatus:        "active",
		TotalListeningCount:   4,
		WildcardPortCount:     2,
		PublicPortCount:       1,
		PrivatePortCount:      0,
		LoopbackPortCount:     1,
		DriftPortCount:        0,
		SensitiveExposedCount: 0,
		PayloadJSON:           json.RawMessage(`{"schemaVersion":1}`),
		CollectedAt:           now,
	}
	if err := UpsertServerNetworkSnapshot(ctx, db, snap); err != nil {
		t.Fatalf("UpsertServerNetworkSnapshot: %v", err)
	}
	// Upsert update path with empty payload defaults to {}.
	snap.OverallStatus = "drift"
	snap.DriftPortCount = 1
	snap.PayloadJSON = nil
	snap.CollectedAt = time.Time{}
	if err := UpsertServerNetworkSnapshot(ctx, db, snap); err != nil {
		t.Fatalf("UpsertServerNetworkSnapshot update: %v", err)
	}

	got, err := GetServerNetworkSnapshot(ctx, db, s1)
	if err != nil {
		t.Fatalf("GetServerNetworkSnapshot: %v", err)
	}
	if got.OverallStatus != "drift" || got.DriftPortCount != 1 || string(got.PayloadJSON) != "{}" {
		t.Fatalf("unexpected snapshot: %+v", got)
	}

	// List summaries (all + by IDs + empty shortcut).
	allSums, err := ListServerNetworkSnapshots(ctx, db)
	if err != nil || len(allSums) != 1 || allSums[0].ServerID != s1 {
		t.Fatalf("ListServerNetworkSnapshots = %+v err=%v", allSums, err)
	}
	byIDs, err := ListServerNetworkSnapshotsByIDs(ctx, db, []int64{s1, 999999})
	if err != nil || len(byIDs) != 1 || byIDs[0].ServerID != s1 {
		t.Fatalf("ListServerNetworkSnapshotsByIDs = %+v err=%v", byIDs, err)
	}
	if empty, err := ListServerNetworkSnapshotsByIDs(ctx, db, nil); err != nil || len(empty) != 0 {
		t.Fatalf("empty ListServerNetworkSnapshotsByIDs = %+v err=%v", empty, err)
	}

	// Due poll query: both s1 (collected at now) and s2 (no snapshot) are due relative to now+1h.
	if none, err := ListServerIDsDueForNetworkPoll(ctx, db, now, 0); err != nil || len(none) != 0 {
		t.Fatalf("ListServerIDsDueForNetworkPoll(limit=0) = %+v err=%v", none, err)
	}
	due, err := ListServerIDsDueForNetworkPoll(ctx, db, now.Add(time.Hour), 10)
	if err != nil || len(due) != 2 || due[0] != s2 {
		t.Fatalf("expected s2 (NULL collected_at) first among due IDs, got %+v err=%v", due, err)
	}

	// Uninitialized baseline returns Initialized=false.
	base0, err := GetServerNetworkBaseline(ctx, db, s2)
	if err != nil || base0.Initialized || len(base0.Entries) != 0 {
		t.Fatalf("expected uninitialized baseline, got %+v err=%v", base0, err)
	}

	// InitializeServerNetworkBaselineIfUnset with 0 ports still marks initialized=TRUE & is idempotent.
	initNow, err := InitializeServerNetworkBaselineIfUnset(ctx, db, s2, nil)
	if err != nil || !initNow {
		t.Fatalf("expected first zero-port init true, got %v err=%v", initNow, err)
	}
	initAgain, err := InitializeServerNetworkBaselineIfUnset(ctx, db, s2, []NetworkBaselineEntry{{Protocol: "tcp", Port: 22}})
	if err != nil || initAgain {
		t.Fatalf("expected second init false, got %v err=%v", initAgain, err)
	}
	base2, err := GetServerNetworkBaseline(ctx, db, s2)
	if err != nil || !base2.Initialized || base2.Source != "auto" || len(base2.Entries) != 0 {
		t.Fatalf("expected initialized auto empty baseline, got %+v err=%v", base2, err)
	}

	// ReplaceServerNetworkBaseline sets source='manual' and replaces entries atomically.
	replaced, err := ReplaceServerNetworkBaseline(ctx, db, s1, []NetworkBaselineEntry{
		{Protocol: "tcp", Port: 443, Note: "https"},
		{Protocol: "tcp", Port: 22, Note: "ssh"},
	})
	if err != nil || !replaced.Initialized || replaced.Source != "manual" || len(replaced.Entries) != 2 {
		t.Fatalf("ReplaceServerNetworkBaseline = %+v err=%v", replaced, err)
	}
	if replaced.Entries[0].Port != 22 || replaced.Entries[1].Port != 443 {
		t.Fatalf("expected deterministic port order, got %+v", replaced.Entries)
	}

	// Verify ON DELETE CASCADE removes snapshot, baseline state, and baseline entries.
	if _, err := db.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, s1); err != nil {
		t.Fatal(err)
	}
	if _, err := GetServerNetworkSnapshot(ctx, db, s1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected snapshot cascaded, got %v", err)
	}
	afterDel, err := GetServerNetworkBaseline(ctx, db, s1)
	if err != nil || afterDel.Initialized || len(afterDel.Entries) != 0 {
		t.Fatalf("expected baseline cascaded, got %+v err=%v", afterDel, err)
	}
}
