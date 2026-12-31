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
	"suar/internal/hardening"
	"suar/internal/maintenance"
	"suar/internal/secposture"
)

func TestServerSecurityAlertsLifecycleMaintenanceAndPerChannelEscaping(t *testing.T) {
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
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('sec-admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	// Malicious characters in server name to verify per-channel escaping vs plain text!
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		 VALUES ('web <script>alert(1)</script> *bold* & ops', '10.90.0.1', 22, 'suar', 'ssh_key', 'reachable', NOW(), NOW())
		 RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	whCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "hard-webhook", Kind: KindWebhook, Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: webhookSrv.URL},
	})
	if err != nil {
		t.Fatalf("create webhook channel: %v", err)
	}
	tgCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "hard-telegram", Kind: KindTelegram, Enabled: &enabled,
		Telegram: &TelegramChannelInput{BotToken: "123456:ABCDEF", ChatID: "987654321"},
	})
	if err != nil {
		t.Fatalf("create telegram channel: %v", err)
	}
	ntfyCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "hard-ntfy", Kind: KindNtfy, Enabled: &enabled,
		Ntfy: &NtfyChannelInput{ServerURL: ntfySrv.URL, Topic: "suar-hardening"},
	})
	if err != nil {
		t.Fatalf("create ntfy channel: %v", err)
	}

	// Threshold MUST be rejected for both new binary conditions.
	badThresh := 50.0
	for _, cond := range []string{ConditionServerSecurityPostureLow, ConditionServerSecurityPatchesDue} {
		if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
			Name: "bad-" + cond, Enabled: &enabled, Severity: SeverityWarning,
			Condition: cond, Threshold: &badThresh, ScopeType: ScopeAll, ChannelIDs: []int64{whCh.ID},
		}); err == nil {
			t.Fatalf("expected error when %s includes threshold", cond)
		}
	}

	postureRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "Server Security Posture Low",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionServerSecurityPostureLow,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{whCh.ID, tgCh.ID, ntfyCh.ID},
	})
	if err != nil {
		t.Fatalf("create posture rule: %v", err)
	}
	patchRule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "Server Security Patches Overdue",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionServerSecurityPatchesDue,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeServer,
		ScopeID:         &srvID,
		ChannelIDs:      []int64{whCh.ID, tgCh.ID, ntfyCh.ID},
	})
	if err != nil {
		t.Fatalf("create patch rule: %v", err)
	}
	if postureRule.Condition != ConditionServerSecurityPostureLow || patchRule.Condition != ConditionServerSecurityPatchesDue {
		t.Fatalf("unexpected rule conditions")
	}

	// 1. Grade F / open_critical > 0 fires server_security_posture_low; check per-channel escaping!
	lowSnap := hardening.ServerSecuritySnapshot{
		ServerID:     srvID,
		Grade:        secposture.GradeF,
		Score:        39,
		OpenCritical: 1,
		Findings: []secposture.Finding{{
			Code:     hardening.CodeSSHEmptyPasswordsAllowed,
			Category: hardening.CategorySSH,
			Severity: secposture.SeverityCritical,
			Status:   secposture.FindingStatusOpen,
			Title:    "SSH <script> *empty* & unsafe",
		}},
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, lowSnap); err != nil {
		t.Fatalf("EvaluateServerSecuritySnapshot firing: %v", err)
	}

	mu.Lock()
	if len(telegramTexts) != 1 || len(ntfyBodies) != 1 || len(webhookPayloads) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 delivery per channel (tg=%d ntfy=%d wh=%d)", len(telegramTexts), len(ntfyBodies), len(webhookPayloads))
	}
	tgMsg := telegramTexts[0]
	ntfyMsg := ntfyBodies[0]
	whMsg := webhookPayloads[0]
	mu.Unlock()

	// Telegram MUST escape HTML & Markdown (<script>, *bold*, &).
	if strings.Contains(tgMsg, "<script>") || strings.Contains(tgMsg, "*bold*") {
		t.Fatalf("telegram leaked unescaped markup: %q", tgMsg)
	}
	if !strings.Contains(tgMsg, "&lt;script&gt;") || !strings.Contains(tgMsg, `\*bold\*`) || !strings.Contains(tgMsg, "&amp;") {
		t.Fatalf("telegram missing escaped entities: %q", tgMsg)
	}
	// SMTP uses the same escaped Server/Summary path.
	smtpRaw, err := buildRFC5322Message("alerts@example.com", []string{"ops@example.com"},
		sanitizeHeaderValue("[Suar] "+postureRule.Name), tgMsg, now)
	if err != nil || strings.Contains(smtpRaw, "<script>") {
		t.Fatalf("SMTP formatting failed or leaked raw script: err=%v raw=%q", err, smtpRaw)
	}
	// ntfy & Webhook JSON MUST NOT double-escape into HTML entities (&lt; / &amp;).
	if strings.Contains(ntfyMsg, "&lt;") || strings.Contains(ntfyMsg, "&amp;") {
		t.Fatalf("ntfy body should not HTML-entity double-escape: %q", ntfyMsg)
	}
	if strings.Contains(whMsg.Summary, "&lt;") || strings.Contains(whMsg.Summary, "&amp;") || strings.Contains(whMsg.Server.Name, "&amp;") {
		t.Fatalf("webhook JSON should not HTML-entity double-escape: %+v", whMsg)
	}
	if whMsg.Event != EventFiring || whMsg.Rule.Condition != ConditionServerSecurityPostureLow {
		t.Fatalf("unexpected webhook payload: %+v", whMsg)
	}

	// 2. Waiving the critical finding lifts grade to A and immediately resolves server_security_posture_low!
	waivedSnap := hardening.ServerSecuritySnapshot{
		ServerID:     srvID,
		Grade:        secposture.GradeA,
		Score:        100,
		OpenCritical: 0,
		Findings: []secposture.Finding{{
			Code:     hardening.CodeSSHEmptyPasswordsAllowed,
			Category: hardening.CategorySSH,
			Severity: secposture.SeverityCritical,
			Status:   secposture.FindingStatusWaived,
			Title:    "SSH empty passwords",
		}},
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, waivedSnap); err != nil {
		t.Fatalf("EvaluateServerSecuritySnapshot resolve after waiver: %v", err)
	}
	mu.Lock()
	lastWH := webhookPayloads[len(webhookPayloads)-1]
	mu.Unlock()
	if lastWH.Event != EventResolved || lastWH.Rule.Condition != ConditionServerSecurityPostureLow {
		t.Fatalf("expected resolved server_security_posture_low, got %+v", lastWH)
	}

	// 3. Security updates > 0 OR reboot pending >= 7d fires server_security_patches_overdue; recovery resolves it!
	overdueSnap := hardening.ServerSecuritySnapshot{
		ServerID: srvID,
		Grade:    secposture.GradeB,
		Score:    80,
		PatchExposure: hardening.PatchExposure{
			SecurityUpdates:   2,
			RebootRequired:    true,
			RebootPendingDays: 12,
		},
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, overdueSnap); err != nil {
		t.Fatalf("EvaluateServerSecuritySnapshot patches firing: %v", err)
	}
	mu.Lock()
	patchFiredWH := webhookPayloads[len(webhookPayloads)-1]
	mu.Unlock()
	if patchFiredWH.Event != EventFiring || patchFiredWH.Rule.Condition != ConditionServerSecurityPatchesDue ||
		!strings.Contains(patchFiredWH.Summary, "2 security update(s) pending") ||
		!strings.Contains(patchFiredWH.Summary, "reboot pending 12d") {
		t.Fatalf("unexpected patches overdue firing webhook: %+v", patchFiredWH)
	}

	cleanPatchSnap := hardening.ServerSecuritySnapshot{
		ServerID: srvID,
		Grade:    secposture.GradeA,
		Score:    100,
		PatchExposure: hardening.PatchExposure{
			SecurityUpdates:   0,
			RebootRequired:    false,
			RebootPendingDays: 0,
		},
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, cleanPatchSnap); err != nil {
		t.Fatalf("EvaluateServerSecuritySnapshot patches resolve: %v", err)
	}
	mu.Lock()
	patchResolvedWH := webhookPayloads[len(webhookPayloads)-1]
	beforeMaintCount := len(webhookPayloads)
	mu.Unlock()
	if patchResolvedWH.Event != EventResolved || patchResolvedWH.Rule.Condition != ConditionServerSecurityPatchesDue {
		t.Fatalf("expected resolved patches overdue webhook, got %+v", patchResolvedWH)
	}

	// 4. Active Maintenance Window (suppress_alerts = true) MUST suppress BOTH alerts!
	startsAt := now.Add(-15 * time.Minute)
	endsAt := now.Add(45 * time.Minute)
	if _, err := maintSvc.Create(ctx, &userID, maintenance.UpsertInput{
		Name:           "Monthly Patch Window",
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

	bothBadSnap := hardening.ServerSecuritySnapshot{
		ServerID:     srvID,
		Grade:        secposture.GradeF,
		Score:        20,
		OpenCritical: 1,
		Findings: []secposture.Finding{{
			Code:     hardening.CodeSSHEmptyPasswordsAllowed,
			Category: hardening.CategorySSH,
			Severity: secposture.SeverityCritical,
			Status:   secposture.FindingStatusOpen,
			Title:    "SSH permits empty passwords",
		}},
		PatchExposure: hardening.PatchExposure{
			SecurityUpdates:   5,
			RebootRequired:    true,
			RebootPendingDays: 9,
		},
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, bothBadSnap); err != nil {
		t.Fatalf("EvaluateServerSecuritySnapshot during maintenance: %v", err)
	}
	mu.Lock()
	afterMaintCount := len(webhookPayloads)
	mu.Unlock()
	if afterMaintCount != beforeMaintCount {
		t.Fatalf("expected maintenance window to suppress both alerts: before=%d after=%d", beforeMaintCount, afterMaintCount)
	}
}

func TestServerSecurityDriftAndPersistenceAlertsMaintenanceAndEscaping(t *testing.T) {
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
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('drift-admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		 VALUES ('edge <script> *bold* & host', '10.95.0.1', 22, 'suar', 'ssh_key', 'reachable', NOW(), NOW())
		 RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	whCh, _ := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "drift-wh", Kind: KindWebhook, Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: webhookSrv.URL},
	})
	tgCh, _ := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "drift-tg", Kind: KindTelegram, Enabled: &enabled,
		Telegram: &TelegramChannelInput{BotToken: "123456:ABCDEF", ChatID: "987654321"},
	})
	ntfyCh, _ := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "drift-ntfy", Kind: KindNtfy, Enabled: &enabled,
		Ntfy: &NtfyChannelInput{ServerURL: ntfySrv.URL, Topic: "suar-drift"},
	})

	// Reject numeric thresholds on both binary conditions.
	badThresh := 1.0
	for _, cond := range []string{ConditionServerSecurityDrift, ConditionServerPersistenceChanged} {
		if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
			Name: "bad-" + cond, Enabled: &enabled, Severity: SeverityWarning,
			Condition: cond, Threshold: &badThresh, ScopeType: ScopeAll, ChannelIDs: []int64{whCh.ID},
		}); err == nil {
			t.Fatalf("expected error when %s specifies threshold", cond)
		}
	}

	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name: "Security Drift", Enabled: &enabled, Severity: SeverityWarning,
		Condition: ConditionServerSecurityDrift, NotifyOnResolve: &notifyResolve,
		ScopeType: ScopeServer, ScopeID: &srvID, ChannelIDs: []int64{whCh.ID, tgCh.ID, ntfyCh.ID},
	}); err != nil {
		t.Fatalf("create drift rule: %v", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name: "Persistence Changed", Enabled: &enabled, Severity: SeverityCritical,
		Condition: ConditionServerPersistenceChanged, NotifyOnResolve: &notifyResolve,
		ScopeType: ScopeServer, ScopeID: &srvID, ChannelIDs: []int64{whCh.ID, tgCh.ID, ntfyCh.ID},
	}); err != nil {
		t.Fatalf("create persistence rule: %v", err)
	}

	// 1. Fire both alerts & verify per-channel escaping (Telegram/SMTP escaped, ntfy/Webhook clean).
	driftedSnap := hardening.ServerSecuritySnapshot{
		ServerID:      srvID,
		Grade:         secposture.GradeC,
		Score:         70,
		DriftDetected: true,
		DriftSummary: []hardening.PostureDriftEntry{{
			Field:    "ssh.root_authorized_keys",
			Current:  "added: <script>*key*&1",
			Severity: secposture.SeverityHigh,
		}},
		PersistenceDriftDetected: true,
		PersistenceDriftSummary: []hardening.PersistenceDriftEntry{{
			Kind:     hardening.PersistenceKindCron,
			Path:     "/etc/cron.d/<evil>&*job*",
			Change:   hardening.DriftChangeAdded,
			Severity: secposture.SeverityHigh,
		}},
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, driftedSnap); err != nil {
		t.Fatalf("evaluate drifted snap: %v", err)
	}

	mu.Lock()
	if len(telegramTexts) != 2 || len(ntfyBodies) != 2 || len(webhookPayloads) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 deliveries per channel (tg=%d ntfy=%d wh=%d)", len(telegramTexts), len(ntfyBodies), len(webhookPayloads))
	}
	for _, tg := range telegramTexts {
		if strings.Contains(tg, "<script>") || strings.Contains(tg, "*bold*") {
			mu.Unlock()
			t.Fatalf("telegram leaked unescaped markup: %q", tg)
		}
		if !strings.Contains(tg, "&lt;script&gt;") || !strings.Contains(tg, `\*bold\*`) || !strings.Contains(tg, "&amp;") {
			mu.Unlock()
			t.Fatalf("telegram missing escaped entities: %q", tg)
		}
	}
	for _, nb := range ntfyBodies {
		if strings.Contains(nb, "&lt;") || strings.Contains(nb, "&amp;") {
			mu.Unlock()
			t.Fatalf("ntfy should not double-escape HTML entities: %q", nb)
		}
	}
	for _, wp := range webhookPayloads {
		if strings.Contains(wp.Summary, "&lt;") || strings.Contains(wp.Summary, "&amp;") {
			mu.Unlock()
			t.Fatalf("webhook JSON should not double-escape HTML entities: %+v", wp)
		}
	}
	mu.Unlock()

	// 2. Baseline acceptance (DriftDetected=false, PersistenceDriftDetected=false) resolves BOTH alerts!
	cleanSnap := hardening.ServerSecuritySnapshot{
		ServerID:                 srvID,
		Grade:                    secposture.GradeA,
		Score:                    100,
		DriftDetected:            false,
		PersistenceDriftDetected: false,
	}
	if err := svc.EvaluateServerSecuritySnapshot(ctx, cleanSnap); err != nil {
		t.Fatalf("evaluate clean snap: %v", err)
	}
	mu.Lock()
	if len(webhookPayloads) != 4 || webhookPayloads[2].Event != EventResolved || webhookPayloads[3].Event != EventResolved {
		mu.Unlock()
		t.Fatalf("expected 2 resolved webhooks, got %+v", webhookPayloads)
	}
	beforeMaint := len(webhookPayloads)
	mu.Unlock()

	// 3. Active Maintenance Window (suppress_alerts=true) suppresses BOTH alerts!
	startsAt := now.Add(-10 * time.Minute)
	endsAt := now.Add(30 * time.Minute)
	if _, err := maintSvc.Create(ctx, &userID, maintenance.UpsertInput{
		Name:           "Drift Maint Window",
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
	if err := svc.EvaluateServerSecuritySnapshot(ctx, driftedSnap); err != nil {
		t.Fatalf("evaluate during maintenance: %v", err)
	}
	mu.Lock()
	afterMaint := len(webhookPayloads)
	mu.Unlock()
	if afterMaint != beforeMaint {
		t.Fatalf("maintenance window failed to suppress drift/persistence alerts: before=%d after=%d", beforeMaint, afterMaint)
	}
}
