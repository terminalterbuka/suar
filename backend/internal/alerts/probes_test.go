package alerts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

func TestProbeAlertRulesLifecycleSnoozeAndDelivery(t *testing.T) {
	ResetProbeAlertStates()
	t.Cleanup(ResetProbeAlertStates)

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

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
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
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('prod', 'prod', NOW(), NOW()) RETURNING id`,
	).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('srv-1', '10.0.0.1', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "probe-webhook",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}

	// probe_down rejects threshold; tls_expiring accepts 0..365.
	badThreshold := 5.0
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "bad-probe-down",
		Enabled:    &enabled,
		Severity:   SeverityCritical,
		Condition:  ConditionProbeDown,
		Threshold:  &badThreshold,
		ScopeType:  ScopeAll,
		ChannelIDs: []int64{ch.ID},
	}); err == nil {
		t.Fatal("expected error when probe_down specifies threshold")
	}

	downRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "probe-down-rule",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionProbeDown,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{ch.ID},
	})
	if err != nil {
		t.Fatalf("create probe_down rule: %v", err)
	}

	daysThresh := 14.0
	tlsRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "tls-expiring-rule",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionTLSExpiring,
		Threshold:       &daysThresh,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeGroup,
		ScopeID:         &grpID,
		ChannelIDs:      []int64{ch.ID},
	})
	if err != nil {
		t.Fatalf("create tls_expiring rule: %v", err)
	}
	if downRule.Condition != ConditionProbeDown || tlsRule.Condition != ConditionTLSExpiring {
		t.Fatalf("unexpected rule conditions: %s %s", downRule.Condition, tlsRule.Condition)
	}

	// 1. Firing -> delivered once
	evDown := ProbeAlertEvent{
		ProbeID: 101, ProbeName: "api-health", ProbeType: "https", Target: "https://api.example.com",
		ServerID: &srvID, Status: "down", ErrorCode: "timeout", ErrorMessage: "dial timed out",
	}
	if err := svc.NotifyProbeResult(ctx, evDown); err != nil {
		t.Fatalf("notify down 1: %v", err)
	}
	// Duplicate firing does not re-send
	if err := svc.NotifyProbeResult(ctx, evDown); err != nil {
		t.Fatalf("notify down 2: %v", err)
	}
	if got := webhookHits.Load(); got != 1 {
		t.Fatalf("expected 1 webhook delivery after dedup, got %d", got)
	}

	// 2. Recovery -> sends resolved notification
	evUp := evDown
	evUp.Status = "up"
	evUp.ErrorCode = ""
	evUp.ErrorMessage = ""
	if err := svc.NotifyProbeResult(ctx, evUp); err != nil {
		t.Fatalf("notify up: %v", err)
	}
	if got := webhookHits.Load(); got != 2 {
		t.Fatalf("expected 2 webhook deliveries after resolve, got %d", got)
	}

	// 3. Active snooze suppresses TLS expiring alert on matching group
	if _, err := db.ExecContext(ctx,
		`INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at, created_by, created_at) VALUES ('group', $1, 'maintenance', $4, $2, $3, $4)`,
		grpID, now.Add(time.Hour), userID, now,
	); err != nil {
		t.Fatalf("insert snooze: %v", err)
	}
	daysLeft := 5
	evTLS := ProbeAlertEvent{
		ProbeID: 202, ProbeName: "edge-tls", ProbeType: "tls", Target: "edge.example.com:443",
		GroupID: &grpID, Status: "degraded", TLSDaysRemaining: &daysLeft, TLSWarnDays: 30, ErrorCode: "tls_expiring_critical",
	}
	if err := svc.NotifyProbeResult(ctx, evTLS); err != nil {
		t.Fatalf("notify snoozed tls: %v", err)
	}
	if got := webhookHits.Load(); got != 2 {
		t.Fatalf("expected snoozed alert to suppress webhook, got %d", got)
	}

	// Delivery history persisted for firing + resolved
	var delivCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_deliveries WHERE delivery_status = 'sent'`).Scan(&delivCount); err != nil {
		t.Fatal(err)
	}
	if delivCount != 2 {
		t.Fatalf("expected 2 sent alert_deliveries rows, got %d", delivCount)
	}
}
