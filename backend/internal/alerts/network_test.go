package alerts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
	"suar/internal/network"
)

func TestNetworkAlertRulesLifecycleSnoozeAndNoFalsePositives(t *testing.T) {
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

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditW,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
		Clock:             func() time.Time { return now },
	})

	var userID, grpID, srvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('edge', 'edge', NOW(), NOW()) RETURNING id`,
	).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('edge-1', '10.0.50.1', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, NOW())`, srvID, grpID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "net-wh",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}

	// Threshold MUST be rejected for binary network conditions.
	badThreshold := 1.0
	for _, cond := range []string{ConditionPublicPortDrift, ConditionFirewallInactive} {
		if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
			Name:       "bad-" + cond,
			Severity:   SeverityWarning,
			Condition:  cond,
			Threshold:  &badThreshold,
			ScopeType:  ScopeAll,
			ChannelIDs: []int64{ch.ID},
		}); err == nil {
			t.Fatalf("expected threshold rejection for %s", cond)
		}
	}

	// Create valid binary rules.
	driftRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "port-drift-rule",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionPublicPortDrift,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeGroup,
		ScopeID:         &grpID,
		ChannelIDs:      []int64{ch.ID},
	})
	if err != nil {
		t.Fatalf("CreateRule public_port_drift: %v", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "fw-inactive-rule",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionFirewallInactive,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{ch.ID},
	}); err != nil {
		t.Fatalf("CreateRule firewall_inactive: %v", err)
	}

	// 1. Non-available capabilities (unsupported VPS, permission_denied, error) MUST NOT fire.
	for _, capState := range []network.CapabilityState{network.CapabilityUnsupported, network.CapabilityPermissionDenied, network.CapabilityError} {
		if err := svc.EvaluateNetworkSnapshot(ctx, network.CollectedResult{
			ServerID: srvID,
			Snapshot: database.ServerNetworkSnapshotRecord{ServerID: srvID, DriftPortCount: 2},
			Payload: network.SnapshotPayload{
				SocketsCapability: capState,
				Firewall:          network.FirewallInfo{Capability: capState, Backend: network.FirewallBackendNone, Status: network.FirewallStatusUnsupported},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if webhookHits.Load() != 0 {
		t.Fatalf("expected 0 hits for non-available capabilities, got %d", webhookHits.Load())
	}

	// 2. Active snooze suppresses firing.
	exp := now.Add(time.Hour)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at, created_by, created_at) VALUES ('server', $1, 'maint', $2, $3, $4, $2)`,
		srvID, now, exp, userID,
	); err != nil {
		t.Fatal(err)
	}
	driftRes := network.CollectedResult{
		ServerID: srvID,
		Snapshot: database.ServerNetworkSnapshotRecord{ServerID: srvID, DriftPortCount: 2},
		Payload: network.SnapshotPayload{
			SocketsCapability: network.CapabilityAvailable,
			DriftPorts: []network.DriftPort{
				{Protocol: "tcp", Port: 6379},
				{Protocol: "tcp", Port: 9200},
			},
			Firewall: network.FirewallInfo{Capability: network.CapabilityAvailable, Backend: network.FirewallBackendUFW, Status: network.FirewallStatusInactive},
		},
	}
	if err := svc.EvaluateNetworkSnapshot(ctx, driftRes); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 0 {
		t.Fatalf("expected snooze to suppress notifications, got %d", webhookHits.Load())
	}

	// 3. Clear snooze -> both rules fire once (dedup on repeated call).
	if _, err := db.ExecContext(ctx, `DELETE FROM alert_snoozes WHERE target_id = $1`, srvID); err != nil {
		t.Fatal(err)
	}
	svc.NotifyNetworkSnapshot(ctx, driftRes)
	svc.NotifyNetworkSnapshot(ctx, driftRes)
	if got := webhookHits.Load(); got != 2 {
		t.Fatalf("expected 2 firing webhooks (1 drift + 1 fw), got %d", got)
	}

	// 4. Resolve both -> NotifyOnResolve sends 2 resolved webhooks.
	cleanRes := network.CollectedResult{
		ServerID: srvID,
		Snapshot: database.ServerNetworkSnapshotRecord{ServerID: srvID, DriftPortCount: 0},
		Payload: network.SnapshotPayload{
			SocketsCapability: network.CapabilityAvailable,
			Firewall:          network.FirewallInfo{Capability: network.CapabilityAvailable, Backend: network.FirewallBackendUFW, Status: network.FirewallStatusActive},
		},
	}
	if err := svc.EvaluateNetworkSnapshot(ctx, cleanRes); err != nil {
		t.Fatal(err)
	}
	if got := webhookHits.Load(); got != 4 {
		t.Fatalf("expected 4 total webhooks (2 fire + 2 resolve), got %d", got)
	}

	// Verify >5 drift ports summary formatting.
	_, firing, summary := evaluateNetworkCondition(ConditionPublicPortDrift, "srv-x", network.CollectedResult{
		Snapshot: database.ServerNetworkSnapshotRecord{DriftPortCount: 6},
		Payload: network.SnapshotPayload{
			SocketsCapability: network.CapabilityAvailable,
			DriftPorts: []network.DriftPort{
				{Protocol: "tcp", Port: 1}, {Protocol: "tcp", Port: 2}, {Protocol: "tcp", Port: 3},
				{Protocol: "tcp", Port: 4}, {Protocol: "tcp", Port: 5}, {Protocol: "tcp", Port: 6},
			},
		},
	})
	if !firing || !strings.Contains(summary, "and 1 more") {
		t.Fatalf("unexpected truncated drift summary: firing=%v summary=%q", firing, summary)
	}

	// Verify fallback summary branches & unknown condition.
	if ev, fir, sum := evaluateNetworkCondition(ConditionPublicPortDrift, "srv-x", network.CollectedResult{
		Snapshot: database.ServerNetworkSnapshotRecord{DriftPortCount: 2},
		Payload:  network.SnapshotPayload{SocketsCapability: network.CapabilityAvailable},
	}); !ev || !fir || !strings.Contains(sum, "2 new public ports") {
		t.Fatalf("unexpected empty-list drift summary: %v %v %q", ev, fir, sum)
	}
	if ev, fir, sum := evaluateNetworkCondition(ConditionFirewallInactive, "srv-x", network.CollectedResult{
		Payload: network.SnapshotPayload{Firewall: network.FirewallInfo{Backend: network.FirewallBackendNone, Status: network.FirewallStatusInactive}},
	}); !ev || !fir || !strings.Contains(sum, "Host firewall is inactive") {
		t.Fatalf("unexpected backend-none inactive summary: %v %v %q", ev, fir, sum)
	}
	if ev, fir, sum := evaluateNetworkCondition(ConditionFirewallInactive, "srv-x", network.CollectedResult{
		Payload: network.SnapshotPayload{Firewall: network.FirewallInfo{Backend: network.FirewallBackendNone, Status: network.FirewallStatusActive}},
	}); !ev || fir || !strings.Contains(sum, "Host firewall is active") {
		t.Fatalf("unexpected backend-none active summary: %v %v %q", ev, fir, sum)
	}
	if ev, _, _ := evaluateNetworkCondition("unknown_cond", "srv-x", network.CollectedResult{}); ev {
		t.Fatal("expected unknown condition to not evaluate")
	}

	// Resolve with notifyOnResolve=false clears state silently.
	ev, err := svc.applySimpleAlertStateTransition(ctx, driftRule.ID, srvID, true, false, false, "drift", now)
	if err != nil || ev != EventFiring {
		t.Fatalf("expected firing, got %q (err=%v)", ev, err)
	}
	ev, err = svc.applySimpleAlertStateTransition(ctx, driftRule.ID, srvID, false, false, false, "ok", now)
	if err != nil || ev != "" {
		t.Fatalf("expected silent resolve when notifyOnResolve=false, got %q (err=%v)", ev, err)
	}

	// Non-matching server scope and nil receiver return nil cleanly.
	var nilSvc *Service
	if err := nilSvc.EvaluateNetworkSnapshot(ctx, cleanRes); err != nil {
		t.Fatal(err)
	}
	var otherSrvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('other-1', '10.0.50.9', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&otherSrvID); err != nil {
		t.Fatal(err)
	}
	if err := svc.EvaluateNetworkSnapshot(ctx, network.CollectedResult{ServerID: otherSrvID}); err != nil {
		t.Fatal(err)
	}
	// Rule with 0 channels is skipped cleanly.
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name: "drift-no-ch", Severity: SeverityInfo, Condition: ConditionPublicPortDrift,
		ScopeType: ScopeServer, ScopeID: &otherSrvID, ChannelIDs: []int64{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.EvaluateNetworkSnapshot(ctx, network.CollectedResult{
		ServerID: otherSrvID,
		Snapshot: database.ServerNetworkSnapshotRecord{ServerID: otherSrvID, DriftPortCount: 1},
		Payload:  network.SnapshotPayload{SocketsCapability: network.CapabilityAvailable},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluateNetworkSnapshotNoRulesAndCancel(t *testing.T) {
	db := database.OpenTestDB(t)
	svc := NewService(ServiceOptions{DB: db, Vault: newTestVault(t), Audit: &failingAuditWriter{}})
	if err := svc.EvaluateNetworkSnapshot(context.Background(), network.CollectedResult{ServerID: 1}); err != nil {
		t.Fatalf("expected nil with no rules, got %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	svc.NotifyNetworkSnapshot(cancelled, network.CollectedResult{ServerID: 1})
}

func TestNetworkAlertPersistenceAcrossRestartAndOverview(t *testing.T) {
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

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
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
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('edge-restart', '10.0.50.9', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	svc1 := mkSvc()
	enabled := true
	notifyResolve := true
	ch, err := svc1.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "net-wh", Kind: KindWebhook, Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := svc1.CreateRule(ctx, userID, CreateRuleInput{
		Name: "port-drift", Enabled: &enabled, Severity: SeverityWarning,
		Condition: ConditionPublicPortDrift, NotifyOnResolve: &notifyResolve,
		ScopeType: ScopeAll, ChannelIDs: []int64{ch.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	driftRes := network.CollectedResult{
		ServerID: srvID,
		Snapshot: database.ServerNetworkSnapshotRecord{ServerID: srvID, DriftPortCount: 1},
		Payload: network.SnapshotPayload{
			SocketsCapability: network.CapabilityAvailable,
			DriftPorts:        []network.DriftPort{{Protocol: "tcp", Port: 6379}},
		},
	}
	if err := svc1.EvaluateNetworkSnapshot(ctx, driftRes); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 firing webhook, got %d", webhookHits.Load())
	}

	// Simulate restart with a second Service instance.
	svc2 := mkSvc()
	if err := svc2.EvaluateNetworkSnapshot(ctx, driftRes); err != nil {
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
		t.Fatalf("expected firing network alert in Overview, got %+v", ov)
	}
	if _, err := svc2.AcknowledgeState(ctx, userID, rule.ID, srvID); err != nil {
		t.Fatalf("AcknowledgeState: %v", err)
	}

	cleanRes := network.CollectedResult{
		ServerID: srvID,
		Snapshot: database.ServerNetworkSnapshotRecord{ServerID: srvID, DriftPortCount: 0},
		Payload:  network.SnapshotPayload{SocketsCapability: network.CapabilityAvailable},
	}
	if err := svc2.EvaluateNetworkSnapshot(ctx, cleanRes); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 2 {
		t.Fatalf("expected resolve webhook after drift cleared, got %d hits", webhookHits.Load())
	}
}
