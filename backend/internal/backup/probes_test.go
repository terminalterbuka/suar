package backup

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

func TestBackupProbesValidationAndBackwardCompat(t *testing.T) {
	// Standalone Probes selection is valid.
	if err := ValidateSelection(ExportSelection{Probes: true}); err != nil {
		t.Fatalf("expected standalone probes selection valid: %v", err)
	}

	// Invalid probe payloads rejected.
	bad := &BundlePayload{
		Selection: ExportSelection{Probes: true},
		Probes: []ProbeEntry{
			{Ref: "p-1", Name: "bad-scheme", ProbeType: "https", Target: "http://example.com", IntervalSec: 300, TimeoutMS: 5000, HTTPMethod: "GET", ExpectedStatusMin: 200, ExpectedStatusMax: 399, TLSWarnDays: 30, TLSCritDays: 7},
		},
	}
	if err := ValidatePayload(bad); err == nil {
		t.Fatal("expected error for mismatched probe scheme")
	}

	// v2.5.x archive omitting "probes" field opens and validates cleanly.
	legacyJSON := `{
		"format": "suar-backup",
		"version": 1,
		"selection": {"servers": false, "watchlists": false, "alerts": true, "runbooks": false},
		"alertChannels": [{"ref": "ch-1", "name": "ops-wh", "kind": "webhook", "enabled": true, "config": {"url": "https://hooks.example.com/1"}}],
		"alertRules": [{"ref": "ar-1", "name": "probe-down", "enabled": true, "severity": "critical", "condition": "probe_down", "consecutiveSamples": 1, "cooldownMinutes": 15, "notifyOnResolve": true, "scopeType": "all", "channelRefs": ["ch-1"]}]
	}`
	var legacy BundlePayload
	if err := json.Unmarshal([]byte(legacyJSON), &legacy); err != nil {
		t.Fatalf("unmarshal legacy payload: %v", err)
	}
	if err := ValidatePayload(&legacy); err != nil {
		t.Fatalf("expected legacy payload without probes to validate: %v", err)
	}
}

func TestBackupProbesExportPreviewRestoreAndScopeWarning(t *testing.T) {
	ctx := context.Background()
	srcDB := database.OpenTestDB(t)
	dstDB := database.OpenTestDB(t)
	srcVault := newTestVault(t)
	dstVault := newTestVault(t)
	srcAudit := audit.NewStore(srcDB)
	dstAudit := audit.NewStore(dstDB)

	srcStore := NewStore(srcDB, srcVault, srcAudit, "2.6.0")
	dstStore := NewStore(dstDB, dstVault, dstAudit, "2.6.0")

	var userID, grpID int64
	if err := srcDB.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := srcDB.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('edge-group', 'edge-group', NOW(), NOW()) RETURNING id`,
	).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	p, err := database.CreateEndpointProbe(ctx, srcDB, database.EndpointProbeInput{
		Name:              "Edge TLS",
		ProbeType:         "tls",
		Target:            "edge.example.com:443",
		GroupID:           &grpID,
		IntervalSec:       120,
		TimeoutMS:         4000,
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
		t.Fatal(err)
	}
	// Seed runtime result to ensure overwrite resets last_*.
	if _, err := database.RecordEndpointProbeResult(ctx, srcDB, database.EndpointProbeResult{
		ProbeID: p.ID, Status: "up", LatencyMS: 42, CheckedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Standalone probes export (servers=false).
	pass := "correct horse battery staple"
	raw, err := srcStore.Export(ctx, ExportRequest{
		Selection:  ExportSelection{Probes: true},
		Passphrase: pass,
	}, Actor{UserID: &userID})
	if err != nil {
		t.Fatalf("export probes: %v", err)
	}

	// Preview on empty dstDB flags create + scope warning (group missing).
	prev, err := dstStore.Preview(ctx, raw, pass, ConflictModeSkip)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if prev.Counts.Probes != 1 || prev.Create.Probes != 1 {
		t.Fatalf("expected 1 probe to create, got counts=%+v create=%+v", prev.Counts, prev.Create)
	}
	if len(prev.Warnings) == 0 {
		t.Fatalf("expected scope warning when external group missing")
	}

	// Restore on dstDB creates standalone probe.
	res, err := dstStore.Restore(ctx, raw, pass, ConflictModeSkip, Actor{UserID: &userID})
	if err != nil {
		t.Fatalf("restore create: %v", err)
	}
	if res.Created.Probes != 1 {
		t.Fatalf("expected 1 created probe, got %+v", res.Created)
	}
	restored, err := database.GetEndpointProbeByName(ctx, dstDB, "Edge TLS")
	if err != nil {
		t.Fatalf("lookup restored probe: %v", err)
	}
	if restored.GroupID != nil {
		t.Fatalf("expected missing group to restore standalone, got %v", *restored.GroupID)
	}

	// Modify dst probe + record runtime snapshot, then verify skip vs overwrite.
	if _, err := database.RecordEndpointProbeResult(ctx, dstDB, database.EndpointProbeResult{
		ProbeID: restored.ID, Status: "down", LatencyMS: 99, ErrorCode: "timeout", CheckedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	skipRes, err := dstStore.Restore(ctx, raw, pass, ConflictModeSkip, Actor{UserID: &userID})
	if err != nil {
		t.Fatalf("restore skip: %v", err)
	}
	if skipRes.Skipped.Probes != 1 {
		t.Fatalf("expected 1 skipped probe, got %+v", skipRes.Skipped)
	}
	owRes, err := dstStore.Restore(ctx, raw, pass, ConflictModeOverwrite, Actor{UserID: &userID})
	if err != nil {
		t.Fatalf("restore overwrite: %v", err)
	}
	if owRes.Updated.Probes != 1 {
		t.Fatalf("expected 1 updated probe, got %+v", owRes.Updated)
	}
	afterOW, err := database.GetEndpointProbeByName(ctx, dstDB, "Edge TLS")
	if err != nil {
		t.Fatal(err)
	}
	if afterOW.LastStatus != "unknown" || afterOW.LastCheckedAt != nil || afterOW.LastErrorCode != "" {
		t.Fatalf("expected overwrite to reset last_* columns, got status=%s checked=%v err=%q", afterOW.LastStatus, afterOW.LastCheckedAt, afterOW.LastErrorCode)
	}
}
