package database

import (
	"context"
	"errors"
	"testing"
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
