package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
	"suar/internal/storage"
)

func TestStorageAlertRulesLifecycleScopeSnoozeAndNoFalsePositives(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}

	var webhookHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditW,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
		Clock:             func() time.Time { return now },
	})

	var userID, grpID, tagID, srvID, otherSrvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('prod', 'prod', NOW(), NOW()) RETURNING id`,
	).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_tags (name, name_key, created_at) VALUES ('storage', 'storage', NOW()) RETURNING id`,
	).Scan(&tagID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('nas-1', '10.0.0.10', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('web-2', '10.0.0.20', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&otherSrvID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, NOW())`, srvID, grpID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id, created_at) VALUES ($1, $2, NOW())`, srvID, tagID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	notifySilent := false
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "storage-wh",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}

	// Threshold MUST be rejected for all 3 storage conditions.
	badThreshold := 1.0
	for _, cond := range []string{ConditionZFSDegraded, ConditionRAIDDegraded, ConditionSMARTFailing} {
		if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
			Name:       "bad-" + cond,
			Severity:   SeverityCritical,
			Condition:  cond,
			Threshold:  &badThreshold,
			ScopeType:  ScopeAll,
			ChannelIDs: []int64{ch.ID},
		}); err == nil {
			t.Fatalf("expected error when %s includes threshold", cond)
		}
	}

	// Create 3 rules exercising group, tag, and server scopes.
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "zfs-deg-group",
		Severity:        SeverityCritical,
		Condition:       ConditionZFSDegraded,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeGroup,
		ScopeID:         &grpID,
		ChannelIDs:      []int64{ch.ID},
	}); err != nil {
		t.Fatalf("create zfs rule: %v", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "raid-deg-tag",
		Severity:        SeverityWarning,
		Condition:       ConditionRAIDDegraded,
		NotifyOnResolve: &notifySilent,
		ScopeType:       ScopeTag,
		ScopeID:         &tagID,
		ChannelIDs:      []int64{ch.ID},
	}); err != nil {
		t.Fatalf("create raid rule: %v", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "smart-fail-server",
		Severity:        SeverityCritical,
		Condition:       ConditionSMARTFailing,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{ch.ID},
	}); err != nil {
		t.Fatalf("create smart rule: %v", err)
	}

	// 1. Out-of-scope server produces zero alerts.
	svc.NotifyStorageSnapshot(ctx, database.ServerStorageSnapshot{
		ServerID:           otherSrvID,
		OverallStatus:      "failing",
		ZFSCapability:      "available",
		MdadmCapability:    "available",
		SMARTCapability:    "available",
		ZFSDegradedCount:   1,
		MdadmDegradedCount: 1,
		SMARTFailingCount:  1,
	})
	if got := webhookHits.Load(); got != 0 {
		t.Fatalf("expected 0 hits for out-of-scope server, got %d", got)
	}

	// 2. Non-available capabilities (VPS unsupported / permission_denied / error) & standby/warning produce ZERO alerts.
	svc.NotifyStorageSnapshot(ctx, database.ServerStorageSnapshot{
		ServerID:           srvID,
		OverallStatus:      "permission_denied",
		ZFSCapability:      "unsupported",
		MdadmCapability:    "permission_denied",
		SMARTCapability:    "error",
		ZFSDegradedCount:   1,
		MdadmDegradedCount: 1,
		SMARTFailingCount:  1,
	})
	svc.NotifyStorageSnapshot(ctx, database.ServerStorageSnapshot{
		ServerID:          srvID,
		OverallStatus:     "degraded",
		ZFSCapability:     "unsupported",
		MdadmCapability:   "unsupported",
		SMARTCapability:   "available",
		SMARTDeviceCount:  2,
		SMARTFailingCount: 0,
		SMARTStandbyCount: 1,
		Payload:           json.RawMessage(`{"schemaVersion":1,"smart":{"capability":"available","devices":[{"devicePath":"/dev/sda","health":"standby"},{"devicePath":"/dev/sdb","health":"warning"}]}}`),
	})
	if got := webhookHits.Load(); got != 0 {
		t.Fatalf("expected 0 false-positive hits, got %d", got)
	}

	// 3. All 3 subsystems firing with rich JSON payload -> 3 webhook hits.
	degradedPayload := json.RawMessage(`{
		"schemaVersion": 1,
		"zfs": {"capability": "available", "pools": [{"name": "tank", "health": "DEGRADED"}, {"name": "rpool", "health": "ONLINE", "readErrors": 2}]},
		"mdadm": {"capability": "available", "arrays": [{"name": "md0", "state": "active", "degraded": true, "bitmap": "U_"}, {"name": "md1", "state": "inactive"}]},
		"smart": {"capability": "available", "devices": [{"devicePath": "/dev/sdc", "health": "failed"}]}
	}`)
	failingSnap := database.ServerStorageSnapshot{
		ServerID:           srvID,
		OverallStatus:      "failing",
		ZFSCapability:      "available",
		MdadmCapability:    "available",
		SMARTCapability:    "available",
		ZFSPoolCount:       2,
		ZFSDegradedCount:   2,
		MdadmArrayCount:    2,
		MdadmDegradedCount: 2,
		SMARTDeviceCount:   1,
		SMARTFailingCount:  1,
		Payload:            degradedPayload,
	}
	svc.NotifyStorageSnapshot(ctx, failingSnap)
	if got := webhookHits.Load(); got != 3 {
		t.Fatalf("expected 3 firing hits, got %d", got)
	}

	// 4. Repeat firing snapshot is deduplicated (still 3 hits).
	svc.NotifyStorageSnapshot(ctx, failingSnap)
	if got := webhookHits.Load(); got != 3 {
		t.Fatalf("expected deduplicated 3 hits, got %d", got)
	}

	// 5. Recovery: zfs & smart notify resolve (+2 -> 5 hits), raid resolves silently (NotifyOnResolve=false).
	healthySnap := database.ServerStorageSnapshot{
		ServerID:        srvID,
		OverallStatus:   "healthy",
		ZFSCapability:   "available",
		MdadmCapability: "available",
		SMARTCapability: "available",
	}
	svc.NotifyStorageSnapshot(ctx, healthySnap)
	if got := webhookHits.Load(); got != 5 {
		t.Fatalf("expected 5 hits after recovery (2 resolved + 1 silent), got %d", got)
	}

	// 6. Active server snooze suppresses new firing alerts.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at) VALUES ('server', $1, 'maint', $2, $3)`,
		srvID, now.Add(-time.Minute), now.Add(time.Hour),
	); err != nil {
		t.Fatal(err)
	}
	svc.NotifyStorageSnapshot(ctx, failingSnap)
	if got := webhookHits.Load(); got != 5 {
		t.Fatalf("expected snoozed firing alert suppressed (still 5 hits), got %d", got)
	}
}

func TestStorageAlertEmptyDetailsAndScopeHelpers(t *testing.T) {
	// Exercise empty-detail branches of evaluateStorageCondition directly.
	snap := database.ServerStorageSnapshot{
		ZFSCapability:      "available",
		MdadmCapability:    "available",
		SMARTCapability:    "available",
		ZFSDegradedCount:   1,
		MdadmDegradedCount: 1,
		SMARTFailingCount:  1,
	}
	for _, cond := range []string{ConditionZFSDegraded, ConditionRAIDDegraded, ConditionSMARTFailing} {
		eval, firing, msg := evaluateStorageCondition(cond, "srv", snap, storage.SnapshotPayload{})
		if !eval || !firing || msg == "" {
			t.Fatalf("cond %s = (%v,%v,%q)", cond, eval, firing, msg)
		}
	}
	if eval, _, _ := evaluateStorageCondition("unknown", "srv", snap, storage.SnapshotPayload{}); eval {
		t.Fatal("expected unknown condition not evaluated")
	}
	if storageRuleMatchesScope(storageAlertRule{ScopeType: ScopeAll}, 1, nil, nil) != true {
		t.Fatal("ScopeAll should always match")
	}
	if storageRuleMatchesScope(storageAlertRule{ScopeType: ScopeGroup}, 1, nil, nil) != false {
		t.Fatal("ScopeGroup with nil ScopeID should not match")
	}
	if storageRuleMatchesScope(storageAlertRule{ScopeType: ScopeTag}, 1, nil, nil) != false {
		t.Fatal("ScopeTag with nil ScopeID should not match")
	}
	if storageRuleMatchesScope(storageAlertRule{ScopeType: "bogus"}, 1, nil, nil) != false {
		t.Fatal("bogus scope should not match")
	}
	// Nil service guard.
	var nilSvc *Service
	if err := nilSvc.EvaluateStorageSnapshot(context.Background(), snap); err != nil {
		t.Fatalf("nil service returned error: %v", err)
	}
}

func TestStorageAlertPersistenceAcrossRestartAndOverview(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}

	var webhookHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	now := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	mkSvc := func() *Service {
		return NewService(ServiceOptions{
			DB:                db,
			Vault:             v,
			Audit:             auditW,
			AllowInsecureHTTP: true,
			HTTPTimeout:       3 * time.Second,
			Clock:             func() time.Time { return now },
		})
	}

	var userID, srvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('nas-restart', '10.0.0.11', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	svc1 := mkSvc()
	enabled := true
	notifyResolve := true
	ch, err := svc1.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "wh", Kind: KindWebhook, Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := svc1.CreateRule(ctx, userID, CreateRuleInput{
		Name: "zfs-deg", Enabled: &enabled, Severity: SeverityCritical,
		Condition: ConditionZFSDegraded, NotifyOnResolve: &notifyResolve,
		ScopeType: ScopeAll, ChannelIDs: []int64{ch.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	degradedSnap := database.ServerStorageSnapshot{
		ServerID: srvID, OverallStatus: "degraded", ZFSCapability: "available",
		ZFSPoolCount: 1, ZFSDegradedCount: 1,
	}
	if err := svc1.EvaluateStorageSnapshot(ctx, degradedSnap); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 firing webhook, got %d", webhookHits.Load())
	}

	// Simulate restart with a brand-new Service instance over the same DB.
	svc2 := mkSvc()
	if err := svc2.EvaluateStorageSnapshot(ctx, degradedSnap); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected no duplicate firing after restart, got %d hits", webhookHits.Load())
	}

	ov, err := svc2.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Summary.FiringCount != 1 || len(ov.Firing) != 1 || ov.Firing[0].RuleID != rule.ID || ov.Firing[0].ServerID != srvID {
		t.Fatalf("expected firing storage alert in Overview, got %+v", ov)
	}
	if _, err := svc2.AcknowledgeState(ctx, userID, rule.ID, srvID); err != nil {
		t.Fatalf("AcknowledgeState: %v", err)
	}

	healthySnap := database.ServerStorageSnapshot{
		ServerID: srvID, OverallStatus: "healthy", ZFSCapability: "available",
		ZFSPoolCount: 1, ZFSDegradedCount: 0,
	}
	if err := svc2.EvaluateStorageSnapshot(ctx, healthySnap); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 2 {
		t.Fatalf("expected resolve webhook after recovery, got %d hits", webhookHits.Load())
	}
	ov2, err := svc2.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov2.Summary.FiringCount != 0 {
		t.Fatalf("expected 0 firing after resolve, got %d", ov2.Summary.FiringCount)
	}
}
