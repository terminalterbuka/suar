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

func TestProbeAlertEdgeBranchesAndDefaultThresholds(t *testing.T) {
	ctx := context.Background()
	// Nil receiver is a safe no-op.
	var nilSvc *Service
	if err := nilSvc.NotifyProbeResult(ctx, ProbeAlertEvent{ProbeID: 1, Status: "down"}); err != nil {
		t.Fatalf("expected nil error on nil Service: %v", err)
	}

	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}

	var webhookHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	now := time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC)
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditW,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
		Clock:             func() time.Time { return now },
	})

	// No enabled probe rules yet -> safe no-op.
	if err := svc.NotifyProbeResult(ctx, ProbeAlertEvent{ProbeID: 1, Status: "down"}); err != nil {
		t.Fatalf("expected nil error with no rules: %v", err)
	}

	var userID, grpID, otherGrpID, srvID, otherSrvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('grp-a', 'grp-a', NOW(), NOW()) RETURNING id`,
	).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('grp-b', 'grp-b', NOW(), NOW()) RETURNING id`,
	).Scan(&otherGrpID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('srv-a', '10.0.0.2', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('srv-b', '10.0.0.3', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&otherSrvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	disabled := false
	notifyResolve := true
	noResolve := false

	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "edge-wh",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "disabled-wh",
		Kind:    KindWebhook,
		Enabled: &disabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Rule using default probe.TLSWarnDays (Threshold nil) with NotifyOnResolve=true.
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "tls-default-warn",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionTLSExpiring,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeGroup,
		ScopeID:         &grpID,
		ChannelIDs:      []int64{ch.ID},
	}); err != nil {
		t.Fatal(err)
	}
	// probe_down rule with NotifyOnResolve=false for server scope.
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "down-no-resolve",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionProbeDown,
		NotifyOnResolve: &noResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{ch.ID},
	}); err != nil {
		t.Fatal(err)
	}
	// probe_down rule wired ONLY to a disabled channel.
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "down-no-active-channel",
		Enabled:    &enabled,
		Severity:   SeverityWarning,
		Condition:  ConditionProbeDown,
		ScopeType:  ScopeServer,
		ScopeID:    &otherSrvID,
		ChannelIDs: []int64{disabledCh.ID},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Scope mismatch returns cleanly without sending.
	if err := svc.NotifyProbeResult(ctx, ProbeAlertEvent{
		ProbeID: 10, ProbeName: "unmatched", ProbeType: "tls", Target: "x.example.com:443",
		GroupID: &otherGrpID, Status: "down", ErrorCode: "tls_cert_expired",
	}); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 0 {
		t.Fatalf("expected 0 hits on scope mismatch, got %d", webhookHits.Load())
	}

	// 2. tls_expiring default warn days: expiring -> firing (1), renewed -> resolved (2).
	daysSoon := 10
	evTLS := ProbeAlertEvent{
		ProbeID: 20, ProbeName: "edge-tls-def", ProbeType: "tls", Target: "edge.example.com:443",
		GroupID: &grpID, Status: "degraded", TLSDaysRemaining: &daysSoon, TLSWarnDays: 30,
	}
	if err := svc.NotifyProbeResult(ctx, evTLS); err != nil {
		t.Fatal(err)
	}
	daysRenewed := 90
	evTLS.Status = "up"
	evTLS.TLSDaysRemaining = &daysRenewed
	if err := svc.NotifyProbeResult(ctx, evTLS); err != nil {
		t.Fatal(err)
	}
	// tls_cert_expired without TLSDaysRemaining -> firing (3).
	evExpired := ProbeAlertEvent{
		ProbeID: 21, ProbeName: "expired-tls", ProbeType: "tls", Target: "old.example.com:443",
		GroupID: &grpID, Status: "down", ErrorCode: "tls_cert_expired", ErrorMessage: "certificate expired",
	}
	if err := svc.NotifyProbeResult(ctx, evExpired); err != nil {
		t.Fatal(err)
	}
	if got := webhookHits.Load(); got != 3 {
		t.Fatalf("expected 3 hits from tls_expiring lifecycle, got %d", got)
	}

	// 3. probe_down with empty error details + NotifyOnResolve=false -> fires once (4), resolves silently.
	evDown := ProbeAlertEvent{
		ProbeID: 30, ProbeName: "quiet-resolve", ProbeType: "tcp", Target: "db.example.com:5432",
		ServerID: &srvID, Status: "down",
	}
	if err := svc.NotifyProbeResult(ctx, evDown); err != nil {
		t.Fatal(err)
	}
	evUp := evDown
	evUp.Status = "up"
	if err := svc.NotifyProbeResult(ctx, evUp); err != nil {
		t.Fatal(err)
	}
	if got := webhookHits.Load(); got != 4 {
		t.Fatalf("expected 4 hits with silent resolve, got %d", got)
	}

	// 4. Unknown status skips cleanly; rule with only disabled channel skips cleanly.
	evUnknown := evDown
	evUnknown.Status = "unknown"
	if err := svc.NotifyProbeResult(ctx, evUnknown); err != nil {
		t.Fatal(err)
	}
	if err := svc.NotifyProbeResult(ctx, ProbeAlertEvent{
		ProbeID: 40, ProbeName: "no-channel", ProbeType: "tcp", Target: "x.example.com:443",
		ServerID: &otherSrvID, Status: "down",
	}); err != nil {
		t.Fatal(err)
	}
	if got := webhookHits.Load(); got != 4 {
		t.Fatalf("expected still 4 hits, got %d", got)
	}

	// 5. Unknown scope type matches nothing.
	if probeRuleMatchesScope(probeAlertRule{ScopeType: "invalid"}, evDown) {
		t.Fatal("expected unknown scope type to return false")
	}
	// 6. evaluateProbeCondition default branch returns empty summary.
	if _, _, summary := evaluateProbeCondition(probeAlertRule{Condition: "cpu_high"}, evDown); summary != "" {
		t.Fatalf("expected empty summary for non-probe condition, got %q", summary)
	}
}

func TestProbeAlertInstanceIsolationAndHydrationAcrossRestart(t *testing.T) {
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

	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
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

	var userID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}

	svc1 := mkSvc()
	enabled := true
	notifyResolve := true
	ch, err := svc1.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "probe-wh", Kind: KindWebhook, Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: srv.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := svc1.CreateRule(ctx, userID, CreateRuleInput{
		Name: "probe-down-rule", Enabled: &enabled, Severity: SeverityCritical,
		Condition: ConditionProbeDown, NotifyOnResolve: &notifyResolve,
		ScopeType: ScopeAll, ChannelIDs: []int64{ch.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	evDown := ProbeAlertEvent{
		ProbeID: 77, ProbeName: "api-health", ProbeType: "https",
		Target: "https://api.example.test", Status: "down", ErrorCode: "timeout",
	}
	if err := svc1.NotifyProbeResult(ctx, evDown); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected 1 firing webhook, got %d", webhookHits.Load())
	}

	// Simulate restart: new Service instance hydrates StateFiring from alert_deliveries.
	svc2 := mkSvc()
	if err := svc2.NotifyProbeResult(ctx, evDown); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 1 {
		t.Fatalf("expected no duplicate firing after restart hydration, got %d hits", webhookHits.Load())
	}

	// Recovery on restarted instance sends resolved notification.
	evUp := ProbeAlertEvent{
		ProbeID: 77, ProbeName: "api-health", ProbeType: "https",
		Target: "https://api.example.test", Status: "up",
	}
	if err := svc2.NotifyProbeResult(ctx, evUp); err != nil {
		t.Fatal(err)
	}
	if webhookHits.Load() != 2 {
		t.Fatalf("expected resolve webhook after recovery, got %d hits", webhookHits.Load())
	}

	// Prune helpers clean up cached keys safely.
	svc2.PruneProbeState(77)
	svc2.PruneProbeRuleState(rule.ID)
	var nilSvc *Service
	nilSvc.PruneProbeState(77)
	nilSvc.PruneProbeRuleState(rule.ID)
}
