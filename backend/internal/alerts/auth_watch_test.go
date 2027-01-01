package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/authwatch"
	"suar/internal/database"
	"suar/internal/maintenance"
	"suar/internal/secposture"
)

func TestAuthWatchAlertsLifecycleMaintenanceAndEscaping(t *testing.T) {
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

	var inAppMu sync.Mutex
	var inAppEvents []InAppEvent
	inAppCap := inAppFunc(func(_ context.Context, ev InAppEvent) error {
		inAppMu.Lock()
		inAppEvents = append(inAppEvents, ev)
		inAppMu.Unlock()
		return nil
	})

	svc := NewService(ServiceOptions{
		DB:                 db,
		Vault:              v,
		Audit:              auditW,
		TelegramAPIBaseURL: tgSrv.URL,
		AllowInsecureHTTP:  true,
		HTTPTimeout:        3 * time.Second,
		Clock:              clock,
		Maintenance:        maintSvc,
		InApp:              inAppCap,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('aw-admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	// Malicious characters in server name to verify Telegram/SMTP escaping vs plain ntfy/Webhook.
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		 VALUES ('auth <script>alert(1)</script> *bold* & ops', '10.96.0.1', 22, 'suar', 'ssh_key', 'reachable', NOW(), NOW())
		 RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	whCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "aw-wh",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: webhookSrv.URL},
	})
	if err != nil {
		t.Fatalf("CreateChannel webhook: %v", err)
	}
	tgCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:     "aw-tg",
		Kind:     KindTelegram,
		Enabled:  &enabled,
		Telegram: &TelegramChannelInput{BotToken: "123456:ABCDEF", ChatID: "99999"},
	})
	if err != nil {
		t.Fatalf("CreateChannel telegram: %v", err)
	}
	ntfyCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "aw-ntfy",
		Kind:    KindNtfy,
		Enabled: &enabled,
		Ntfy:    &NtfyChannelInput{ServerURL: ntfySrv.URL, Topic: "suar-aw", AuthMode: NtfyAuthNone},
	})
	if err != nil {
		t.Fatalf("CreateChannel ntfy: %v", err)
	}
	chIDs := []int64{whCh.ID, tgCh.ID, ntfyCh.ID}

	// Rule validation checks:
	// - server_auth_anomaly rejects numeric threshold
	// - server_auth_failed_spike requires threshold > 0
	badThresh := 10.0
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "Bad Anomaly With Threshold",
		Enabled:    &enabled,
		Severity:   SeverityCritical,
		Condition:  ConditionServerAuthAnomaly,
		Threshold:  &badThresh,
		ScopeType:  ScopeAll,
		ChannelIDs: chIDs,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("server_auth_anomaly with threshold err = %v, want ErrInvalidInput", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "Bad Spike Missing Threshold",
		Enabled:    &enabled,
		Severity:   SeverityWarning,
		Condition:  ConditionServerAuthFailedSpike,
		Threshold:  nil,
		ScopeType:  ScopeAll,
		ChannelIDs: chIDs,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("server_auth_failed_spike without threshold err = %v, want ErrInvalidInput", err)
	}

	// Create valid rules for both conditions.
	spikeThresh := 50.0
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "Auth Anomaly Watch",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionServerAuthAnomaly,
		Threshold:       nil,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeAll,
		ChannelIDs:      chIDs,
	}); err != nil {
		t.Fatalf("CreateRule anomaly: %v", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "Auth Failed Spike Watch",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionServerAuthFailedSpike,
		Threshold:       &spikeThresh,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeAll,
		ChannelIDs:      chIDs,
	}); err != nil {
		t.Fatalf("CreateRule spike: %v", err)
	}

	// 1. Restricted log source with FailedLogins1h >= 50 must NOT fire server_auth_failed_spike.
	if err := svc.EvaluateServerAuthWatchSnapshot(ctx, authwatch.ServerAuthSnapshot{
		ServerID:            srvID,
		LogSource:           authwatch.LogSourceWtmpOnly,
		LogSourceRestricted: true,
		FailedLogins1h:      120,
		AnomalyDetected:     false,
		AuditedAt:           now,
	}); err != nil {
		t.Fatalf("restricted eval: %v", err)
	}
	mu.Lock()
	if len(webhookPayloads) != 0 {
		t.Fatalf("restricted log source must not fire spike alert: %+v", webhookPayloads)
	}
	mu.Unlock()

	// 2. Active Maintenance Window suppresses BOTH firing alerts.
	startsAt := now.Add(-5 * time.Minute)
	endsAt := now.Add(30 * time.Minute)
	if _, err := maintSvc.Create(ctx, &userID, maintenance.UpsertInput{
		Name:           "Patch Window",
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
	firingSnap := authwatch.ServerAuthSnapshot{
		ServerID:            srvID,
		LogSource:           authwatch.LogSourceJournalctl,
		LogSourceRestricted: false,
		FailedLogins1h:      75,
		FailedLogins24h:     120,
		TopFailedIPs:        []authwatch.TopFailedIP{{IP: "198.51.100.77", Count1h: 75, Count24h: 120}},
		AnomalyDetected:     true,
		Anomalies: []authwatch.AuthAnomaly{
			{
				Code:     authwatch.AnomalyNewLoginIP,
				Severity: secposture.SeverityCritical,
				Title:    "Root login from new IP 203.0.113.9",
				Subject:  "203.0.113.9",
			},
		},
		AuditedAt: now,
	}
	if err := svc.EvaluateServerAuthWatchSnapshot(ctx, firingSnap); err != nil {
		t.Fatalf("suppressed eval: %v", err)
	}
	mu.Lock()
	if len(webhookPayloads) != 0 || len(telegramTexts) != 0 || len(ntfyBodies) != 0 {
		t.Fatalf("maintenance window must suppress deliveries: wh=%d tg=%d ntfy=%d", len(webhookPayloads), len(telegramTexts), len(ntfyBodies))
	}
	mu.Unlock()

	// Advance clock past maintenance window end -> both alerts now fire!
	now = now.Add(45 * time.Minute)
	firingSnap.AuditedAt = now
	if err := svc.EvaluateServerAuthWatchSnapshot(ctx, firingSnap); err != nil {
		t.Fatalf("firing eval: %v", err)
	}

	mu.Lock()
	if len(webhookPayloads) != 2 || len(telegramTexts) != 2 || len(ntfyBodies) != 2 {
		t.Fatalf("expected 2 firing alerts per channel, got wh=%d tg=%d ntfy=%d", len(webhookPayloads), len(telegramTexts), len(ntfyBodies))
	}
	// Verify Telegram HTML-escapes <script> & *bold*, while ntfy/Webhook keep plain text without double-escape &lt;.
	for _, tg := range telegramTexts {
		if strings.Contains(tg, "<script>") {
			t.Fatalf("telegram message contains unescaped <script>: %s", tg)
		}
		if !strings.Contains(tg, "&lt;script&gt;") {
			t.Fatalf("telegram message missing escaped markup: %s", tg)
		}
	}
	for _, nb := range ntfyBodies {
		if strings.Contains(nb, "&lt;") {
			t.Fatalf("ntfy body should not be HTML double-escaped: %s", nb)
		}
	}
	for _, wh := range webhookPayloads {
		if strings.Contains(wh.Summary, "&lt;") {
			t.Fatalf("webhook summary should not be HTML double-escaped: %s", wh.Summary)
		}
	}
	mu.Unlock()

	// Verify in-app notifications deep-link to /servers/{id}?tab=security.
	inAppMu.Lock()
	if len(inAppEvents) != 2 {
		t.Fatalf("expected 2 in-app events, got %d", len(inAppEvents))
	}
	for _, ev := range inAppEvents {
		if !strings.HasSuffix(ev.LinkPath, "?tab=security") {
			t.Fatalf("expected /servers/{id}?tab=security link, got %q", ev.LinkPath)
		}
	}
	inAppMu.Unlock()

	// 3. Recovery (Acknowledge / Trusted CIDR + failed logins drop below 50) resolves both alerts!
	now = now.Add(time.Minute)
	resolvedSnap := authwatch.ServerAuthSnapshot{
		ServerID:            srvID,
		LogSource:           authwatch.LogSourceJournalctl,
		LogSourceRestricted: false,
		FailedLogins1h:      10,
		FailedLogins24h:     120,
		AnomalyDetected:     false,
		Anomalies:           []authwatch.AuthAnomaly{},
		AuditedAt:           now,
	}
	if err := svc.EvaluateServerAuthWatchSnapshot(ctx, resolvedSnap); err != nil {
		t.Fatalf("resolved eval: %v", err)
	}
	mu.Lock()
	if len(webhookPayloads) != 4 {
		t.Fatalf("expected 2 firing + 2 resolved webhook deliveries, got %d", len(webhookPayloads))
	}
	if webhookPayloads[2].Event != EventResolved || webhookPayloads[3].Event != EventResolved {
		t.Fatalf("expected resolved events, got %+v", webhookPayloads[2:])
	}
	mu.Unlock()
}

type inAppFunc func(ctx context.Context, ev InAppEvent) error

func (f inAppFunc) NotifyInApp(ctx context.Context, ev InAppEvent) error {
	return f(ctx, ev)
}
