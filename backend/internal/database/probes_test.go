package database

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestEndpointProbesCRUDConstraintsAndScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := OpenTestDB(t)

	var srv1, srv2, grp1, grp2 int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, created_at, updated_at) VALUES ('p-srv-1', 'p1.example.internal', 22, 'ops', 'password', NOW(), NOW()) RETURNING id`).Scan(&srv1); err != nil {
		t.Fatalf("seed srv1: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, created_at, updated_at) VALUES ('p-srv-2', 'p2.example.internal', 22, 'ops', 'password', NOW(), NOW()) RETURNING id`).Scan(&srv2); err != nil {
		t.Fatalf("seed srv2: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('Prod', 'prod', NOW(), NOW()) RETURNING id`).Scan(&grp1); err != nil {
		t.Fatalf("seed grp1: %v", err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('Stage', 'stage', NOW(), NOW()) RETURNING id`).Scan(&grp2); err != nil {
		t.Fatalf("seed grp2: %v", err)
	}

	// 1. Create global, server-scoped, and group-scoped probes
	globalProbe, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "Global API",
		ProbeType:         "https",
		Target:            "https://api.example.com/health",
		IntervalSec:       300,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create global probe: %v", err)
	}

	srvProbe, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "Edge TLS",
		ProbeType:         "tls",
		Target:            "edge.example.com:443",
		ServerID:          &srv1,
		IntervalSec:       120,
		TimeoutMS:         3000,
		HTTPMethod:        "HEAD",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 299,
		FollowRedirects:   false,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		SNIServerName:     "edge.example.com",
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create server probe: %v", err)
	}

	grpProbe, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "Prod TCP",
		ProbeType:         "tcp",
		Target:            "db.example.com:5432",
		GroupID:           &grp1,
		IntervalSec:       60,
		TimeoutMS:         2000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       14,
		TLSCritDays:       3,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create group probe: %v", err)
	}

	// 2. Unique case-insensitive name constraint
	if _, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "global api",
		ProbeType:         "http",
		Target:            "http://dup.example.com",
		IntervalSec:       300,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	}); err == nil {
		t.Fatal("expected unique violation on LOWER(name)")
	}

	// 3. Mutually exclusive scope constraint (server_id AND group_id)
	if _, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "Invalid Scope",
		ProbeType:         "http",
		Target:            "http://bad.example.com",
		ServerID:          &srv1,
		GroupID:           &grp1,
		IntervalSec:       300,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	}); err == nil {
		t.Fatal("expected CHECK violation when both server_id and group_id are set")
	}

	// 4. Invalid status range & TLS days CHECK constraints
	if _, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "Bad Status Range",
		ProbeType:         "http",
		Target:            "http://bad-status.example.com",
		IntervalSec:       300,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 400,
		ExpectedStatusMax: 200,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	}); err == nil {
		t.Fatal("expected CHECK violation for expected_status_max < expected_status_min")
	}
	if _, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "Bad TLS Days",
		ProbeType:         "tls",
		Target:            "bad-tls.example.com:443",
		IntervalSec:       300,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		TLSVerify:         true,
		TLSWarnDays:       7,
		TLSCritDays:       30,
		Enabled:           true,
	}); err == nil {
		t.Fatal("expected CHECK violation for tls_crit_days > tls_warn_days")
	}

	// 5. GetByID & GetByName (case-insensitive) + NotFound
	gotID, err := GetEndpointProbeByID(ctx, db, globalProbe.ID)
	if err != nil || gotID.Name != "Global API" {
		t.Fatalf("GetEndpointProbeByID: got=%+v err=%v", gotID, err)
	}
	gotName, err := GetEndpointProbeByName(ctx, db, "global api")
	if err != nil || gotName.ID != globalProbe.ID {
		t.Fatalf("GetEndpointProbeByName: got=%+v err=%v", gotName, err)
	}
	if _, err := GetEndpointProbeByID(ctx, db, 999999); !errors.Is(err, ErrEndpointProbeNotFound) {
		t.Fatalf("expected ErrEndpointProbeNotFound, got %v", err)
	}
	if _, err := GetEndpointProbeByName(ctx, db, "does-not-exist"); !errors.Is(err, ErrEndpointProbeNotFound) {
		t.Fatalf("expected ErrEndpointProbeNotFound, got %v", err)
	}

	// 6. ListAll vs ListScoped (global probe MUST NOT leak!)
	all, err := ListEndpointProbesAll(ctx, db)
	if err != nil || len(all) != 3 {
		t.Fatalf("ListEndpointProbesAll: len=%d err=%v", len(all), err)
	}
	scopedEmpty, err := ListEndpointProbesScoped(ctx, db, nil, nil)
	if err != nil || len(scopedEmpty) != 0 {
		t.Fatalf("ListEndpointProbesScoped empty: len=%d err=%v", len(scopedEmpty), err)
	}
	scopedOther, err := ListEndpointProbesScoped(ctx, db, []int64{srv2}, []int64{grp2})
	if err != nil || len(scopedOther) != 0 {
		t.Fatalf("ListEndpointProbesScoped out-of-scope: len=%d err=%v", len(scopedOther), err)
	}
	scopedMatch, err := ListEndpointProbesScoped(ctx, db, []int64{srv1}, nil)
	if err != nil || len(scopedMatch) != 1 || scopedMatch[0].ID != srvProbe.ID {
		t.Fatalf("ListEndpointProbesScoped server match: got=%+v err=%v", scopedMatch, err)
	}
	scopedGrp, err := ListEndpointProbesScoped(ctx, db, nil, []int64{grp1})
	if err != nil || len(scopedGrp) != 1 || scopedGrp[0].ID != grpProbe.ID {
		t.Fatalf("ListEndpointProbesScoped group match: got=%+v err=%v", scopedGrp, err)
	}

	// 7. RecordEndpointProbeResult atomicity + snapshot update + batch recent + prune
	status200 := 200
	days := 45
	notBefore := time.Now().UTC().Add(-45 * 24 * time.Hour).Truncate(time.Second)
	notAfter := time.Now().UTC().Add(45 * 24 * time.Hour).Truncate(time.Second)
	oldTime := time.Now().UTC().Add(-40 * 24 * time.Hour).Truncate(time.Second)
	newTime := time.Now().UTC().Add(-1 * time.Minute).Truncate(time.Second)

	if _, err := RecordEndpointProbeResult(ctx, db, EndpointProbeResult{
		ProbeID:   globalProbe.ID,
		Status:    "down",
		LatencyMS: 5000,
		ErrorCode: "timeout",
		CheckedAt: oldTime,
	}); err != nil {
		t.Fatalf("record old result: %v", err)
	}
	if _, err := RecordEndpointProbeResult(ctx, db, EndpointProbeResult{
		ProbeID:          globalProbe.ID,
		Status:           "up",
		LatencyMS:        42,
		HTTPStatus:       &status200,
		TLSNotBefore:     &notBefore,
		TLSNotAfter:      &notAfter,
		TLSIssuer:        "Let's Encrypt",
		TLSSubject:       "api.example.com",
		TLSSANs:          []string{"api.example.com"},
		TLSDaysRemaining: &days,
		CheckedAt:        newTime,
	}); err != nil {
		t.Fatalf("record new result: %v", err)
	}
	if _, err := RecordEndpointProbeResult(ctx, db, EndpointProbeResult{
		ProbeID:   999999,
		Status:    "down",
		LatencyMS: 10,
	}); err == nil {
		t.Fatal("expected FK error for nonexistent probe_id")
	}

	updatedSnap, err := GetEndpointProbeByID(ctx, db, globalProbe.ID)
	if err != nil {
		t.Fatalf("reload snapshot: %v", err)
	}
	if updatedSnap.LastStatus != "up" || updatedSnap.LastLatencyMS == nil || *updatedSnap.LastLatencyMS != 42 ||
		updatedSnap.LastHTTPStatus == nil || *updatedSnap.LastHTTPStatus != 200 || updatedSnap.LastTLSNotAfter == nil {
		t.Fatalf("unexpected snapshot after RecordEndpointProbeResult: %+v", updatedSnap)
	}

	// Batch recent results
	emptyRecent, err := ListRecentEndpointProbeResults(ctx, db, nil, 5)
	if err != nil || len(emptyRecent) != 0 {
		t.Fatalf("empty recent: got=%+v err=%v", emptyRecent, err)
	}
	recent, err := ListRecentEndpointProbeResults(ctx, db, []int64{globalProbe.ID, srvProbe.ID}, 1)
	if err != nil {
		t.Fatalf("ListRecentEndpointProbeResults: %v", err)
	}
	if len(recent[globalProbe.ID]) != 1 || recent[globalProbe.ID][0].Status != "up" {
		t.Fatalf("unexpected recent results: %+v", recent)
	}

	// Prune old result
	if _, err := PruneEndpointProbeResults(ctx, db, 0); err == nil {
		t.Fatal("expected error for non-positive retentionDays")
	}
	pruned, err := PruneEndpointProbeResults(ctx, db, 30)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneEndpointProbeResults: pruned=%d err=%v, want 1", pruned, err)
	}

	// 8. Update & Delete
	upd, err := UpdateEndpointProbe(ctx, db, globalProbe.ID, EndpointProbeInput{
		Name:              "Global API Renamed",
		ProbeType:         "https",
		Target:            "https://api.example.com/ready",
		IntervalSec:       120,
		TimeoutMS:         4000,
		HTTPMethod:        "HEAD",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 299,
		FollowRedirects:   false,
		TLSVerify:         true,
		TLSWarnDays:       21,
		TLSCritDays:       5,
		Enabled:           false,
	})
	if err != nil || upd.Name != "Global API Renamed" || upd.Enabled {
		t.Fatalf("UpdateEndpointProbe: got=%+v err=%v", upd, err)
	}
	if _, err := UpdateEndpointProbe(ctx, db, 999999, EndpointProbeInput{
		Name: "Missing", ProbeType: "http", Target: "http://x.example.com",
		IntervalSec: 300, TimeoutMS: 5000, HTTPMethod: "GET",
		ExpectedStatusMin: 200, ExpectedStatusMax: 399, TLSWarnDays: 30, TLSCritDays: 7,
	}); !errors.Is(err, ErrEndpointProbeNotFound) {
		t.Fatalf("expected ErrEndpointProbeNotFound on update, got %v", err)
	}

	if err := DeleteEndpointProbe(ctx, db, globalProbe.ID); err != nil {
		t.Fatalf("DeleteEndpointProbe: %v", err)
	}
	if err := DeleteEndpointProbe(ctx, db, globalProbe.ID); !errors.Is(err, ErrEndpointProbeNotFound) {
		t.Fatalf("expected ErrEndpointProbeNotFound on second delete, got %v", err)
	}

	// 9. ListDueEndpointProbes: never-checked, due, not-due, disabled, limit
	dueNow := time.Now().UTC().Truncate(time.Second)
	past := dueNow.Add(-10 * time.Minute)
	future := dueNow.Add(-1 * time.Second)
	if _, err := db.ExecContext(ctx, `UPDATE endpoint_probes SET last_checked_at = $1 WHERE id = $2`, past, grpProbe.ID); err != nil {
		t.Fatalf("mark grpProbe due: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE endpoint_probes SET last_checked_at = $1, interval_sec = 300 WHERE id = $2`, future, srvProbe.ID); err != nil {
		t.Fatalf("mark srvProbe not due: %v", err)
	}
	dueEmpty, err := ListDueEndpointProbes(ctx, db, dueNow, 0)
	if err != nil || len(dueEmpty) != 0 {
		t.Fatalf("ListDueEndpointProbes limit 0: len=%d err=%v", len(dueEmpty), err)
	}
	dueList, err := ListDueEndpointProbes(ctx, db, dueNow, 10)
	if err != nil {
		t.Fatalf("ListDueEndpointProbes: %v", err)
	}
	if len(dueList) != 1 || dueList[0].ID != grpProbe.ID {
		t.Fatalf("expected only grpProbe due, got %+v", dueList)
	}
}

func TestMigration0037ProbeRollupBackfill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := OpenBareTestDB(t)
	allMigs := Migrations()
	entries, err := fs.ReadDir(allMigs, ".")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	upTo36 := fstest.MapFS{}
	upTo37 := fstest.MapFS{}
	var m37SQL string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := fs.ReadFile(allMigs, entry.Name())
		if err != nil {
			t.Fatalf("read migration %s: %v", entry.Name(), err)
		}
		if strings.HasPrefix(entry.Name(), "0037_") {
			m37SQL = string(data)
			upTo37[entry.Name()] = &fstest.MapFile{Data: data}
			continue
		}
		if entry.Name() > "0037_" {
			continue
		}
		upTo36[entry.Name()] = &fstest.MapFile{Data: data}
		upTo37[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if m37SQL == "" {
		t.Fatal("migration 0037 not found in embedded migrations")
	}
	if _, err := Migrate(ctx, db, upTo36); err != nil {
		t.Fatalf("migrate to 36: %v", err)
	}

	var probeID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target)
		VALUES ('Backfill Probe', 'https', 'https://backfill.example.com')
		RETURNING id`).Scan(&probeID); err != nil {
		t.Fatalf("seed probe: %v", err)
	}

	hour1 := time.Now().UTC().Truncate(time.Hour).Add(-4 * time.Hour)
	hour2 := hour1.Add(time.Hour)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO endpoint_probe_results (probe_id, status, latency_ms, checked_at) VALUES
			($1, 'up', 100, $2),
			($1, 'degraded', 200, $3),
			($1, 'down', 300, $4),
			($1, 'up', 50, $5)`,
		probeID,
		hour1.Add(5*time.Minute),
		hour1.Add(20*time.Minute),
		hour1.Add(45*time.Minute),
		hour2.Add(10*time.Minute),
	); err != nil {
		t.Fatalf("seed raw probe results: %v", err)
	}

	applied, err := Migrate(ctx, db, upTo37)
	if err != nil {
		t.Fatalf("apply migration 37: %v", err)
	}
	if len(applied) != 1 || applied[0] != 37 {
		t.Fatalf("applied = %v, want [37]", applied)
	}

	// Verify in_maintenance defaults to FALSE on existing rows.
	var maintTrue int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM endpoint_probe_results WHERE in_maintenance = TRUE`).Scan(&maintTrue); err != nil || maintTrue != 0 {
		t.Fatalf("in_maintenance true count = %d, err = %v, want 0", maintTrue, err)
	}

	buckets, err := ListEndpointProbeHourlyRollups(ctx, db, probeID, hour1.Add(-time.Hour), hour2.Add(time.Hour))
	if err != nil {
		t.Fatalf("ListEndpointProbeHourlyRollups: %v", err)
	}
	if len(buckets) != 2 {
		t.Fatalf("len(buckets) = %d, want 2: %+v", len(buckets), buckets)
	}
	b1 := buckets[0]
	if !b1.BucketStart.Equal(hour1) || b1.TotalChecks != 3 || b1.UpChecks != 1 || b1.DegradedChecks != 1 || b1.DownChecks != 1 || b1.MaintenanceChecks != 0 {
		t.Fatalf("unexpected backfilled hour1 bucket: %+v", b1)
	}
	if b1.UptimePct == nil || *b1.UptimePct != 66.67 {
		t.Fatalf("hour1 UptimePct = %v, want 66.67", b1.UptimePct)
	}
	if b1.AvgLatencyMS == nil || *b1.AvgLatencyMS != 200 || b1.MaxLatencyMS == nil || *b1.MaxLatencyMS != 300 {
		t.Fatalf("hour1 latency = avg:%v max:%v, want avg:200 max:300", b1.AvgLatencyMS, b1.MaxLatencyMS)
	}
	b2 := buckets[1]
	if !b2.BucketStart.Equal(hour2) || b2.TotalChecks != 1 || b2.UpChecks != 1 || b2.UptimePct == nil || *b2.UptimePct != 100.0 {
		t.Fatalf("unexpected backfilled hour2 bucket: %+v", b2)
	}

	// Idempotent re-run of migration 37 SQL must not double-count.
	if _, err := db.ExecContext(ctx, m37SQL); err != nil {
		t.Fatalf("re-execute migration 37 SQL: %v", err)
	}
	bucketsAgain, err := ListEndpointProbeHourlyRollups(ctx, db, probeID, hour1.Add(-time.Hour), hour2.Add(time.Hour))
	if err != nil || len(bucketsAgain) != 2 || bucketsAgain[0].TotalChecks != 3 {
		t.Fatalf("idempotency violated: %+v err=%v", bucketsAgain, err)
	}
}

func TestEndpointProbeSLARollupsMaintenanceAndPruning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := OpenTestDB(t)

	pActive, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "SLA Active",
		ProbeType:         "https",
		Target:            "https://sla.example.com",
		IntervalSec:       60,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create pActive: %v", err)
	}
	pMaintOnly, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "SLA Maint Only",
		ProbeType:         "tcp",
		Target:            "maint.example.com:443",
		IntervalSec:       60,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create pMaintOnly: %v", err)
	}
	pEmpty, err := CreateEndpointProbe(ctx, db, EndpointProbeInput{
		Name:              "SLA Empty",
		ProbeType:         "tcp",
		Target:            "empty.example.com:443",
		IntervalSec:       60,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	})
	if err != nil {
		t.Fatalf("create pEmpty: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Minute)
	within24h := now.Add(-2 * time.Hour)
	within7d := now.Add(-3 * 24 * time.Hour)
	within30d := now.Add(-15 * 24 * time.Hour)
	oldRollup := now.Add(-100 * 24 * time.Hour)

	// Record checks for pActive:
	// - 24h: 1 up (100ms), 1 degraded (200ms), 1 down (300ms), 1 down in_maintenance (5000ms)
	//   -> effective=3, available=2 -> 66.67%, avg_latency=200, max_latency=300, maint=1, total=4
	// - 3d ago: 2 up (50ms, 150ms) -> 7d total effective=5, available=4 -> 80.0%
	// - 15d ago: 1 down (400ms) -> 30d total effective=6, available=4 -> 66.67%
	// - 100d ago: 1 down (outside 30d, pruned by 90d retention)
	samples := []EndpointProbeResult{
		{ProbeID: pActive.ID, Status: "down", LatencyMS: 900, CheckedAt: oldRollup},
		{ProbeID: pActive.ID, Status: "down", LatencyMS: 400, CheckedAt: within30d},
		{ProbeID: pActive.ID, Status: "up", LatencyMS: 50, CheckedAt: within7d},
		{ProbeID: pActive.ID, Status: "up", LatencyMS: 150, CheckedAt: within7d.Add(5 * time.Minute)},
		{ProbeID: pActive.ID, Status: "down", LatencyMS: 5000, InMaintenance: true, CheckedAt: within24h},
		{ProbeID: pActive.ID, Status: "up", LatencyMS: 100, CheckedAt: within24h.Add(1 * time.Minute)},
		{ProbeID: pActive.ID, Status: "degraded", LatencyMS: 200, CheckedAt: within24h.Add(2 * time.Minute)},
		{ProbeID: pActive.ID, Status: "down", LatencyMS: 300, CheckedAt: within24h.Add(3 * time.Minute)},
		// pMaintOnly has only maintenance checks -> UptimePct must remain nil!
		{ProbeID: pMaintOnly.ID, Status: "down", LatencyMS: 4500, InMaintenance: true, CheckedAt: within24h},
	}
	for _, s := range samples {
		if _, err := RecordEndpointProbeResult(ctx, db, s); err != nil {
			t.Fatalf("RecordEndpointProbeResult: %v", err)
		}
	}

	// Empty probeIDs returns empty map without error.
	emptyMap, err := GetEndpointProbeSLASummaries(ctx, db, nil, now)
	if err != nil || len(emptyMap) != 0 {
		t.Fatalf("empty SLA summary: got=%+v err=%v", emptyMap, err)
	}

	summaries, err := GetEndpointProbeSLASummaries(ctx, db, []int64{pActive.ID, pMaintOnly.ID, pEmpty.ID}, now)
	if err != nil {
		t.Fatalf("GetEndpointProbeSLASummaries: %v", err)
	}

	act := summaries[pActive.ID]
	if act.Window24h.UptimePct == nil || *act.Window24h.UptimePct != 66.67 ||
		act.Window24h.TotalChecks != 4 || act.Window24h.UpChecks != 1 || act.Window24h.DegradedChecks != 1 ||
		act.Window24h.DownChecks != 1 || act.Window24h.MaintenanceChecks != 1 ||
		act.Window24h.AvgLatencyMS == nil || *act.Window24h.AvgLatencyMS != 200 ||
		act.Window24h.MaxLatencyMS == nil || *act.Window24h.MaxLatencyMS != 300 {
		t.Fatalf("unexpected 24h SLA window: %+v", act.Window24h)
	}
	if act.Window7d.UptimePct == nil || *act.Window7d.UptimePct != 80.0 ||
		act.Window7d.TotalChecks != 6 || act.Window7d.UpChecks != 3 || act.Window7d.DegradedChecks != 1 ||
		act.Window7d.DownChecks != 1 || act.Window7d.MaintenanceChecks != 1 {
		t.Fatalf("unexpected 7d SLA window: %+v", act.Window7d)
	}
	if act.Window30d.UptimePct == nil || *act.Window30d.UptimePct != 66.67 ||
		act.Window30d.TotalChecks != 7 || act.Window30d.DownChecks != 2 || act.Window30d.MaintenanceChecks != 1 {
		t.Fatalf("unexpected 30d SLA window: %+v", act.Window30d)
	}

	// Maintenance-only probe must have nil uptime_pct and nil avg_latency_ms (never fake 100%).
	mo := summaries[pMaintOnly.ID]
	if mo.Window24h.UptimePct != nil || mo.Window24h.MaintenanceChecks != 1 || mo.Window24h.TotalChecks != 1 || mo.Window24h.AvgLatencyMS != nil {
		t.Fatalf("expected nil uptime_pct for maintenance-only probe 24h, got %+v", mo.Window24h)
	}
	if mo.Window7d.UptimePct != nil || mo.Window30d.UptimePct != nil {
		t.Fatalf("expected nil uptime_pct for maintenance-only probe 7d/30d, got %+v", mo)
	}

	// Zero-check probe has nil uptime_pct across all windows.
	em := summaries[pEmpty.ID]
	if em.Window24h.UptimePct != nil || em.Window7d.UptimePct != nil || em.Window30d.UptimePct != nil {
		t.Fatalf("expected nil uptime_pct for empty probe, got %+v", em)
	}

	// Rollup pruning: rejects <=0, deletes 100d bucket while retaining 15d/3d/2h buckets.
	if _, err := PruneEndpointProbeRollups(ctx, db, 0); err == nil {
		t.Fatal("expected error for non-positive rollup retentionDays")
	}
	pruned, err := PruneEndpointProbeRollups(ctx, db, 90)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneEndpointProbeRollups: pruned=%d err=%v, want 1", pruned, err)
	}

	// Pause via SetEndpointProbeEnabledTx and verify paused probe is never returned by ListDueEndpointProbes.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := SetEndpointProbeEnabledTx(ctx, tx, pEmpty.ID, false)
	if err != nil || paused.Enabled {
		t.Fatalf("SetEndpointProbeEnabledTx(false): got=%+v err=%v", paused, err)
	}
	if _, err := SetEndpointProbeEnabledTx(ctx, tx, 999999, false); !errors.Is(err, ErrEndpointProbeNotFound) {
		t.Fatalf("expected ErrEndpointProbeNotFound, got %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	due, err := ListDueEndpointProbes(ctx, db, now.Add(time.Hour), 20)
	if err != nil {
		t.Fatalf("ListDueEndpointProbes: %v", err)
	}
	for _, d := range due {
		if d.ID == pEmpty.ID {
			t.Fatalf("paused probe %d must never be returned as due", pEmpty.ID)
		}
	}
}
