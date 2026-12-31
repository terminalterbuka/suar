package probes

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"suar/internal/database"
)

func TestMigration0040DefaultsConstraintsAndIdempotency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenBareTestDB(t)
	allMigs := database.Migrations()
	entries, err := fs.ReadDir(allMigs, ".")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}

	upTo39 := fstest.MapFS{}
	upTo40 := fstest.MapFS{}
	var m40SQL string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := fs.ReadFile(allMigs, entry.Name())
		if err != nil {
			t.Fatalf("read migration %s: %v", entry.Name(), err)
		}
		if strings.HasPrefix(entry.Name(), "0040_") {
			m40SQL = string(data)
			upTo40[entry.Name()] = &fstest.MapFile{Data: data}
			continue
		}
		if entry.Name() > "0040_" {
			continue
		}
		upTo39[entry.Name()] = &fstest.MapFile{Data: data}
		upTo40[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if m40SQL == "" {
		t.Fatal("migration 0040 not found in embedded migrations")
	}

	if _, err := database.Migrate(ctx, db, upTo39); err != nil {
		t.Fatalf("migrate to 39: %v", err)
	}

	// Seed an existing probe before 0040 to confirm safe 'off' default on upgrade.
	var existingProbeID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target)
		VALUES ('Pre-Upgrade Probe', 'https', 'https://pre.example.com')
		RETURNING id`).Scan(&existingProbeID); err != nil {
		t.Fatalf("seed pre-upgrade probe: %v", err)
	}

	applied, err := database.Migrate(ctx, db, upTo40)
	if err != nil {
		t.Fatalf("apply migration 40: %v", err)
	}
	if len(applied) != 1 || applied[0] != 40 {
		t.Fatalf("applied = %v, want [40]", applied)
	}

	// Verify existing probe defaults cleanly to security_audit_mode = 'off'.
	probe, err := database.GetEndpointProbeByID(ctx, db, existingProbeID)
	if err != nil {
		t.Fatalf("GetEndpointProbeByID: %v", err)
	}
	if probe.SecurityAuditMode != string(SecurityAuditModeOff) ||
		probe.SecurityGrade != nil ||
		probe.SecurityScore != nil ||
		probe.SecurityDriftDetected ||
		probe.SecurityAuditedAt != nil ||
		probe.SecurityLegacyTLSCheckedAt != nil {
		t.Fatalf("unexpected post-0040 defaults on existing probe: %+v", probe)
	}

	// Re-executing 0040 SQL must be idempotent.
	if _, err := db.ExecContext(ctx, m40SQL); err != nil {
		t.Fatalf("migration 0040 is not idempotent: %v", err)
	}

	// CHECK constraints on endpoint_probes MUST reject invalid mode, grade, and score.
	if _, err := db.ExecContext(ctx, `UPDATE endpoint_probes SET security_audit_mode = 'strict' WHERE id = $1`, existingProbeID); err == nil {
		t.Fatal("expected CHECK violation for invalid security_audit_mode")
	}
	if _, err := db.ExecContext(ctx, `UPDATE endpoint_probes SET security_grade = 'E' WHERE id = $1`, existingProbeID); err == nil {
		t.Fatal("expected CHECK violation for invalid security_grade")
	}
	if _, err := db.ExecContext(ctx, `UPDATE endpoint_probes SET security_score = -1 WHERE id = $1`, existingProbeID); err == nil {
		t.Fatal("expected CHECK violation for negative security_score")
	}
	if _, err := db.ExecContext(ctx, `UPDATE endpoint_probes SET security_score = 101 WHERE id = $1`, existingProbeID); err == nil {
		t.Fatal("expected CHECK violation for security_score > 100")
	}

	// CHECK constraints on probe_security_snapshots MUST reject invalid grade and score.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO probe_security_snapshots (probe_id, grade, score, audited_at, updated_at)
		VALUES ($1, 'Z', 80, NOW(), NOW())`, existingProbeID); err == nil {
		t.Fatal("expected CHECK violation for invalid snapshot grade")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO probe_security_snapshots (probe_id, grade, score, audited_at, updated_at)
		VALUES ($1, 'A', 120, NOW(), NOW())`, existingProbeID); err == nil {
		t.Fatal("expected CHECK violation for invalid snapshot score > 100")
	}
}

func TestSecurityStoreLifecycleUpsertDriftAcceptAndCascade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	store := NewSecurityStore(db)

	probe, err := database.CreateEndpointProbe(ctx, db, database.EndpointProbeInput{
		Name:              "Audit Target",
		ProbeType:         ProbeTypeHTTPS,
		Target:            "https://audit.example.com/health",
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
		t.Fatalf("CreateEndpointProbe: %v", err)
	}

	// Before any audit: GetProbeSecuritySnapshot and AcceptProbeSecurityBaseline return ErrProbeSecuritySnapshotNotFound.
	if _, err := store.GetProbeSecuritySnapshot(ctx, probe.ID); !errors.Is(err, ErrProbeSecuritySnapshotNotFound) {
		t.Fatalf("expected ErrProbeSecuritySnapshotNotFound, got %v", err)
	}
	if _, err := store.AcceptProbeSecurityBaseline(ctx, probe.ID); !errors.Is(err, ErrProbeSecuritySnapshotNotFound) {
		t.Fatalf("expected ErrProbeSecuritySnapshotNotFound on accept, got %v", err)
	}

	// Nonexistent probe_id fails FK constraint cleanly.
	if _, err := store.UpsertProbeSecuritySnapshot(ctx, ProbeSecuritySnapshot{
		ProbeID:   999999,
		Grade:     "A",
		Score:     100,
		AuditedAt: time.Now().UTC(),
	}, nil); err == nil {
		t.Fatal("expected FK error for nonexistent probe_id")
	}

	// 1. First audit upsert (grade A / score 100, auto-baseline, no drift, legacyTLSCheckedAt=nil).
	t1 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	strongHeaders, _ := EvaluateHeaders(map[string][]string{
		"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
		"Content-Security-Policy":   {"default-src 'self'; frame-ancestors 'none'"},
		"X-Content-Type-Options":    {"nosniff"},
		"Referrer-Policy":           {"strict-origin-when-cross-origin"},
		"Permissions-Policy":        {"camera=()"},
	}, HeaderEvaluationOptions{IsHTTPS: true})

	firstSnap := ProbeSecuritySnapshot{
		ProbeID: probe.ID,
		Grade:   "A",
		Score:   100,
		TLSSummary: TLSSummary{
			Applicable:        true,
			NegotiatedVersion: "TLS 1.3",
			CipherSuite:       "TLS_AES_128_GCM_SHA256",
			Verified:          true,
			ChainComplete:     true,
		},
		HeaderSummary: strongHeaders,
		Findings:      []Finding{},
		AuditedAt:     t1,
	}
	if err := ApplyBaselineAndDrift(nil, &firstSnap); err != nil {
		t.Fatalf("ApplyBaselineAndDrift(first): %v", err)
	}

	saved1, err := store.UpsertProbeSecuritySnapshot(ctx, firstSnap, nil)
	if err != nil {
		t.Fatalf("UpsertProbeSecuritySnapshot(1): %v", err)
	}
	if saved1.BaselineHash == "" || saved1.DriftDetected {
		t.Fatalf("unexpected saved1: %+v", saved1)
	}

	// Verify endpoint_probes summary columns updated atomically.
	p1, err := database.GetEndpointProbeByID(ctx, db, probe.ID)
	if err != nil {
		t.Fatalf("GetEndpointProbeByID(1): %v", err)
	}
	if p1.SecurityGrade == nil || *p1.SecurityGrade != "A" ||
		p1.SecurityScore == nil || *p1.SecurityScore != 100 ||
		p1.SecurityDriftDetected ||
		p1.SecurityAuditedAt == nil || !p1.SecurityAuditedAt.Equal(t1) ||
		p1.SecurityLegacyTLSCheckedAt != nil {
		t.Fatalf("unexpected probe summary after first upsert: %+v", p1)
	}

	// 2. Second audit upsert with HSTS removed (drift detected!) + legacyTLSCheckedAt set.
	t2 := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	regressedHeaders, regFindings := EvaluateHeaders(map[string][]string{
		"Content-Security-Policy": {"default-src 'self'; frame-ancestors 'none'"},
		"X-Content-Type-Options":  {"nosniff"},
		"Referrer-Policy":         {"strict-origin-when-cross-origin"},
		"Permissions-Policy":      {"camera=()"},
	}, HeaderEvaluationOptions{IsHTTPS: true})
	score2, grade2 := ScoreFindings(regFindings)

	secondSnap := ProbeSecuritySnapshot{
		ProbeID:       probe.ID,
		Grade:         grade2,
		Score:         score2,
		TLSSummary:    saved1.TLSSummary,
		HeaderSummary: regressedHeaders,
		Findings:      regFindings,
		AuditedAt:     t2,
	}
	secondSnap.TLSSummary.LegacyTLSChecked = true
	if err := ApplyBaselineAndDrift(&saved1, &secondSnap); err != nil {
		t.Fatalf("ApplyBaselineAndDrift(second): %v", err)
	}
	if !secondSnap.DriftDetected || len(secondSnap.DriftSummary) != 1 || secondSnap.DriftSummary[0].Field != "headers.strict_transport_security" {
		t.Fatalf("expected HSTS drift, got %+v", secondSnap.DriftSummary)
	}

	saved2, err := store.UpsertProbeSecuritySnapshot(ctx, secondSnap, &t2)
	if err != nil {
		t.Fatalf("UpsertProbeSecuritySnapshot(2): %v", err)
	}

	// Verify single-row upsert (no table bloat).
	var rowCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM probe_security_snapshots WHERE probe_id = $1`, probe.ID).Scan(&rowCount); err != nil || rowCount != 1 {
		t.Fatalf("snapshot row count = %d, err = %v, want 1", rowCount, err)
	}

	fetched, err := store.GetProbeSecuritySnapshot(ctx, probe.ID)
	if err != nil {
		t.Fatalf("GetProbeSecuritySnapshot: %v", err)
	}
	if fetched.Grade != "B" || fetched.Score != 80 || !fetched.DriftDetected || len(fetched.DriftSummary) != 1 {
		t.Fatalf("unexpected fetched snapshot: %+v", fetched)
	}
	if fetched.BaselineHash != saved1.BaselineHash {
		t.Fatalf("baseline hash changed before acceptance: %q vs %q", fetched.BaselineHash, saved1.BaselineHash)
	}

	p2, err := database.GetEndpointProbeByID(ctx, db, probe.ID)
	if err != nil {
		t.Fatalf("GetEndpointProbeByID(2): %v", err)
	}
	if p2.SecurityGrade == nil || *p2.SecurityGrade != "B" ||
		p2.SecurityScore == nil || *p2.SecurityScore != 80 ||
		!p2.SecurityDriftDetected ||
		p2.SecurityLegacyTLSCheckedAt == nil || !p2.SecurityLegacyTLSCheckedAt.Equal(t2) {
		t.Fatalf("unexpected probe summary after second upsert: %+v", p2)
	}

	// 3. AcceptProbeSecurityBaseline resets drift, recomputes canonical hash, and updates endpoint_probes.
	accepted, err := store.AcceptProbeSecurityBaseline(ctx, probe.ID)
	if err != nil {
		t.Fatalf("AcceptProbeSecurityBaseline: %v", err)
	}
	wantPosture := BuildBaselinePosture(saved2.TLSSummary, saved2.HeaderSummary)
	wantHash, err := CanonicalBaselineHash(wantPosture)
	if err != nil {
		t.Fatalf("CanonicalBaselineHash: %v", err)
	}
	if accepted.DriftDetected || len(accepted.DriftSummary) != 0 {
		t.Fatalf("expected drift cleared after accept, got %+v", accepted)
	}
	if accepted.BaselineHash != wantHash || accepted.BaselineHash == saved1.BaselineHash {
		t.Fatalf("expected new baseline hash %q (not old %q), got %q", wantHash, saved1.BaselineHash, accepted.BaselineHash)
	}

	p3, err := database.GetEndpointProbeByID(ctx, db, probe.ID)
	if err != nil {
		t.Fatalf("GetEndpointProbeByID(3): %v", err)
	}
	if p3.SecurityDriftDetected {
		t.Fatalf("expected endpoint_probes.security_drift_detected=false after accept, got true")
	}

	// 4. Deleting the probe MUST cascade-delete probe_security_snapshots.
	if err := database.DeleteEndpointProbe(ctx, db, probe.ID); err != nil {
		t.Fatalf("DeleteEndpointProbe: %v", err)
	}
	if _, err := store.GetProbeSecuritySnapshot(ctx, probe.ID); !errors.Is(err, ErrProbeSecuritySnapshotNotFound) {
		t.Fatalf("expected snapshot cascade-deleted, got err=%v", err)
	}
}
