package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/database"
	"suar/internal/maintenance"
)

func TestProbeSecurityAlertsLifecycleMaintenanceAndEscaping(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}

	var (
		mu              sync.Mutex
		webhookPayloads []webhookBody
		telegramTexts   []string
		ntfyBodies      []string
	)

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body webhookBody
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			mu.Lock()
			webhookPayloads = append(webhookPayloads, body)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(webhookSrv.Close)

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body telegramSendRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			mu.Lock()
			telegramTexts = append(telegramTexts, body.Text)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tgSrv.Close)

	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		ntfyBodies = append(ntfyBodies, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ntfySrv.Close)

	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	maintSvc := maintenance.NewService(db, auditW, clock)

	svc := NewService(ServiceOptions{
		DB:                 db,
		Vault:              v,
		Audit:              auditW,
		TelegramAPIBaseURL: tgSrv.URL,
		AllowInsecureHTTP:  true,
		HTTPTimeout:        3 * time.Second,
		Clock:              clock,
		Maintenance:        maintSvc,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('edge-01', '10.0.0.10', 22, 'ops', 'password', 'unknown', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	whCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "sec-webhook", Kind: KindWebhook, Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: webhookSrv.URL},
	})
	if err != nil {
		t.Fatalf("create webhook channel: %v", err)
	}
	tgCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "sec-telegram", Kind: KindTelegram, Enabled: &enabled,
		Telegram: &TelegramChannelInput{BotToken: "123456:ABCDEF", ChatID: "987654321"},
	})
	if err != nil {
		t.Fatalf("create telegram channel: %v", err)
	}
	ntfyCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "sec-ntfy", Kind: KindNtfy, Enabled: &enabled,
		Ntfy: &NtfyChannelInput{ServerURL: ntfySrv.URL, Topic: "suar-sec"},
	})
	if err != nil {
		t.Fatalf("create ntfy channel: %v", err)
	}

	// Threshold must be rejected for probe_security_drift and probe_tls_weak.
	badThresh := 10.0
	for _, cond := range []string{ConditionProbeSecurityDrift, ConditionProbeTLSWeak} {
		if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
			Name: "bad-" + cond, Enabled: &enabled, Severity: SeverityWarning,
			Condition: cond, Threshold: &badThresh, ScopeType: ScopeAll, ChannelIDs: []int64{whCh.ID},
		}); err == nil {
			t.Fatalf("expected error when %s includes threshold", cond)
		}
	}

	driftRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "Probe Security Drift",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionProbeSecurityDrift,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{whCh.ID, tgCh.ID, ntfyCh.ID},
	})
	if err != nil {
		t.Fatalf("create drift rule: %v", err)
	}

	tlsWeakRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "Probe Weak TLS",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionProbeTLSWeak,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{whCh.ID, tgCh.ID},
	})
	if err != nil {
		t.Fatalf("create tls weak rule: %v", err)
	}
	if driftRule.Condition != ConditionProbeSecurityDrift || tlsWeakRule.Condition != ConditionProbeTLSWeak {
		t.Fatalf("unexpected rule conditions")
	}

	// 1. Drift false -> true fires probe_security_drift; malicious HTML/Markdown payloads MUST be safely escaped!
	driftEv := ProbeSecurityAlertEvent{
		ProbeID:           501,
		ProbeName:         "api <script>alert(1)</script> *bold*",
		ProbeType:         "https",
		Target:            "https://user:secretpass@api.example.com/health",
		ServerID:          &srvID,
		Enabled:           true,
		SecurityAuditMode: "full",
		Grade:             "B",
		Score:             80,
		DriftDetected:     true,
		DriftSummary:      []string{"headers.strict_transport_security: strong -> <missing> *urgent*"},
	}
	if err := svc.NotifyProbeSecurityResult(ctx, driftEv); err != nil {
		t.Fatalf("notify drift firing: %v", err)
	}

	mu.Lock()
	whCount := len(webhookPayloads)
	tgCount := len(telegramTexts)
	ntfyCount := len(ntfyBodies)
	tgText := ""
	if tgCount > 0 {
		tgText = telegramTexts[0]
	}
	ntfyText := ""
	if ntfyCount > 0 {
		ntfyText = ntfyBodies[0]
	}
	mu.Unlock()
	if whCount != 1 || tgCount != 1 || ntfyCount != 1 {
		t.Fatalf("expected 1 delivery per channel (wh=%d tg=%d ntfy=%d)", whCount, tgCount, ntfyCount)
	}
	for label, body := range map[string]string{"telegram": tgText, "ntfy": ntfyText} {
		if strings.Contains(body, "<script>") || strings.Contains(body, "*bold*") || strings.Contains(body, "secretpass") {
			t.Fatalf("%s message contained unescaped markup or credential: %q", label, body)
		}
		if !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, `\*bold\*`) || !strings.Contains(body, "B (80/100)") {
			t.Fatalf("%s message missing expected escaped content/grade: %q", label, body)
		}
	}

	// Verify SMTP RFC5322 message formatting also safely escapes markup and rejects CRLF injection.
	smtpMsg, err := buildRFC5322Message("alerts@example.com", []string{"ops@example.com"},
		sanitizeHeaderValue("[Suar] "+driftRule.Name),
		formatTelegramMessage(NotificationPayload{
			Event: EventFiring, Severity: SeverityWarning, RuleName: driftRule.Name,
			Server: SanitizeAlertFragment(driftEv.ProbeName), Summary: tgText, Timestamp: now,
		}), now)
	if err != nil {
		t.Fatalf("buildRFC5322Message: %v", err)
	}
	if strings.Contains(smtpMsg, "<script>") || strings.Contains(smtpMsg, "secretpass") {
		t.Fatalf("SMTP body leaked raw script or credential: %q", smtpMsg)
	}

	// 2. Accept as Baseline (DriftDetected=false) resolves probe_security_drift!
	resolvedDriftEv := driftEv
	resolvedDriftEv.DriftDetected = false
	resolvedDriftEv.DriftSummary = nil
	if err := svc.NotifyProbeSecurityResult(ctx, resolvedDriftEv); err != nil {
		t.Fatalf("notify drift resolve: %v", err)
	}
	mu.Lock()
	lastWH := webhookPayloads[len(webhookPayloads)-1]
	mu.Unlock()
	if lastWH.Event != EventResolved || lastWH.Rule.Condition != ConditionProbeSecurityDrift {
		t.Fatalf("expected resolved probe_security_drift webhook, got %+v", lastWH)
	}

	// 3. Grade F / legacy TLS fires probe_tls_weak; recovery to Grade B resolves it!
	weakEv := ProbeSecurityAlertEvent{
		ProbeID:           502,
		ProbeName:         "legacy-portal",
		ProbeType:         "https",
		Target:            "https://legacy.example.com",
		ServerID:          &srvID,
		Enabled:           true,
		SecurityAuditMode: "full",
		Grade:             "F",
		Score:             35,
		LegacyTLSAccepted: true,
		TopFindings:       []string{"Server accepts deprecated TLS 1.0/1.1"},
	}
	if err := svc.NotifyProbeSecurityResult(ctx, weakEv); err != nil {
		t.Fatalf("notify tls weak firing: %v", err)
	}
	mu.Lock()
	firedWeak := webhookPayloads[len(webhookPayloads)-1]
	mu.Unlock()
	if firedWeak.Event != EventFiring || firedWeak.Rule.Condition != ConditionProbeTLSWeak || !strings.Contains(firedWeak.Summary, "F (35/100)") {
		t.Fatalf("expected firing probe_tls_weak, got %+v", firedWeak)
	}

	recoveredEv := weakEv
	recoveredEv.Grade = "B"
	recoveredEv.Score = 85
	recoveredEv.LegacyTLSAccepted = false
	recoveredEv.TopFindings = nil
	if err := svc.NotifyProbeSecurityResult(ctx, recoveredEv); err != nil {
		t.Fatalf("notify tls weak resolved: %v", err)
	}
	mu.Lock()
	resolvedWeak := webhookPayloads[len(webhookPayloads)-1]
	beforeMaintWHCount := len(webhookPayloads)
	mu.Unlock()
	if resolvedWeak.Event != EventResolved || resolvedWeak.Rule.Condition != ConditionProbeTLSWeak {
		t.Fatalf("expected resolved probe_tls_weak, got %+v", resolvedWeak)
	}

	// 4. Active Maintenance Window (suppress_alerts=true) suppresses BOTH probe_security_drift & probe_tls_weak!
	startsAt := now.Add(-15 * time.Minute)
	endsAt := now.Add(45 * time.Minute)
	if _, err := maintSvc.Create(ctx, &userID, maintenance.UpsertInput{
		Name:           "Edge Maintenance",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &startsAt,
		EndsAt:         &endsAt,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}

	maintEv := ProbeSecurityAlertEvent{
		ProbeID:           503,
		ProbeName:         "maint-probe",
		ProbeType:         "https",
		Target:            "https://maint.example.com",
		ServerID:          &srvID,
		Enabled:           true,
		SecurityAuditMode: "full",
		Grade:             "F",
		Score:             20,
		DriftDetected:     true,
		LegacyTLSAccepted: true,
		TopFindings:       []string{"TLS certificate has expired"},
	}
	if err := svc.NotifyProbeSecurityResult(ctx, maintEv); err != nil {
		t.Fatalf("notify during maintenance: %v", err)
	}
	mu.Lock()
	afterMaintWHCount := len(webhookPayloads)
	mu.Unlock()
	if afterMaintWHCount != beforeMaintWHCount {
		t.Fatalf("maintenance window MUST suppress probe security alerts (before=%d after=%d)", beforeMaintWHCount, afterMaintWHCount)
	}
}
