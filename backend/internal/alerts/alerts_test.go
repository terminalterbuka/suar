package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/vault"
)

type staticResolver struct {
	addrs []net.IPAddr
	err   error
}

func (r staticResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return r.addrs, r.err
}

type failingAuditWriter struct {
	mu     sync.Mutex
	fail   bool
	events []audit.Event
}

func (a *failingAuditWriter) Insert(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("audit insert failed")
	}
	a.events = append(a.events, e)
	return nil
}

func (a *failingAuditWriter) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	return a.Insert(context.Background(), e)
}

func newTestVault(t *testing.T) *vault.Vault {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return vault.New(key)
}

func TestSSRFValidationAndNotifierSecurity(t *testing.T) {
	t.Run("webhook url validation", func(t *testing.T) {
		badURLs := []string{
			"",
			"ftp://example.com/hook",
			"http://example.com/hook",
			"https://user:pass@example.com/hook",
			"https://localhost/hook",
			"https://sub.localhost/hook",
			"https://127.0.0.1/hook",
			"https://10.0.0.5/hook",
			"https://172.16.0.1/hook",
			"https://192.168.1.10/hook",
			"https://169.254.169.254/latest/meta-data",
			"https://100.64.0.1/hook",
			"https://[::1]/hook",
			"https://[fe80::1]/hook",
			"https://[fc00::1]/hook",
			"https://[::ffff:127.0.0.1]/hook",
			"https://example.com/hook#frag",
		}
		for _, raw := range badURLs {
			if _, err := ValidateWebhookURL(raw, false); err == nil {
				t.Fatalf("expected error for %q when allowInsecureHTTP=false", raw)
			}
		}
		got, err := ValidateWebhookURL("https://hooks.example.com:8443/alerts?source=suar", false)
		if err != nil {
			t.Fatalf("valid https url rejected: %v", err)
		}
		if got != "https://hooks.example.com:8443/alerts?source=suar" {
			t.Fatalf("normalized url = %q", got)
		}
	})

	t.Run("dns resolved private IP blocked", func(t *testing.T) {
		n := NewNotifier(NotifierOptions{
			AllowInsecureHTTP: false,
			HTTPTimeout:       2 * time.Second,
			Resolver: staticResolver{addrs: []net.IPAddr{
				{IP: net.ParseIP("93.184.216.34")},
				{IP: net.ParseIP("169.254.169.254")},
			}},
		})
		res := n.Send(context.Background(), KindWebhook, ChannelSecretConfig{
			URL: "https://dual-record.example.com/hook",
		}, NotificationPayload{
			Event: EventTest, Severity: SeverityInfo, Summary: "test", Timestamp: time.Now().UTC(),
		})
		if res.OK || res.Status != DeliveryFailed {
			t.Fatalf("expected unsafe DNS resolution failure, got %+v", res)
		}
		if strings.Contains(res.ErrorMessage, "dual-record.example.com/hook") {
			t.Fatalf("error message leaked full URL: %q", res.ErrorMessage)
		}
	})

	t.Run("redirects rejected", func(t *testing.T) {
		var redirectFollowed atomic.Bool
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirectFollowed.Store(true)
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redir.Close()

		n := NewNotifier(NotifierOptions{AllowInsecureHTTP: true, HTTPTimeout: 2 * time.Second})
		res := n.Send(context.Background(), KindWebhook, ChannelSecretConfig{
			URL: redir.URL + "/hook",
		}, NotificationPayload{
			Event: EventTest, Severity: SeverityInfo, Summary: "test", Timestamp: time.Now().UTC(),
		})
		if res.OK || res.Status != DeliveryFailed || res.HTTPStatus == nil || *res.HTTPStatus != http.StatusFound {
			t.Fatalf("expected failed 302 response, got %+v", res)
		}
		if redirectFollowed.Load() {
			t.Fatal("notifier followed HTTP redirect")
		}
	})

	t.Run("custom header validation", func(t *testing.T) {
		for _, h := range []string{"Host", "Content-Length", "Authorization", "Cookie", "X-Suar-Signature-256", "Bad Header"} {
			if _, _, err := ValidateCustomHeader(h, "value"); err == nil {
				t.Fatalf("expected header %q to be rejected", h)
			}
		}
		if _, _, err := ValidateCustomHeader("X-Alert-Team", "ops\r\nInjected: true"); err == nil {
			t.Fatal("expected CRLF injection in header value to be rejected")
		}
		hn, hv, err := ValidateCustomHeader("X-Alert-Team", "platform-ops")
		if err != nil || hn != "X-Alert-Team" || hv != "platform-ops" {
			t.Fatalf("valid header failed: %q %q %v", hn, hv, err)
		}
	})

	t.Run("webhook hmac signature and telegram token redaction", func(t *testing.T) {
		var gotSig, gotUA, gotCustom string
		var gotBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotSig = r.Header.Get("X-Suar-Signature-256")
			gotUA = r.Header.Get("User-Agent")
			gotCustom = r.Header.Get("X-Ops-Key")
			gotBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		n := NewNotifier(NotifierOptions{
			TelegramAPIBaseURL: "http://127.0.0.1:1", // closed port to force url.Error
			AllowInsecureHTTP:  true,
			HTTPTimeout:        2 * time.Second,
		})

		secret := "super-secret-hmac-key"
		res := n.Send(context.Background(), KindWebhook, ChannelSecretConfig{
			URL:               srv.URL + "/webhook?secret=abc",
			Secret:            secret,
			CustomHeaderName:  "X-Ops-Key",
			CustomHeaderValue: "team-a",
		}, NotificationPayload{
			Event: EventFiring, Severity: SeverityCritical, RuleID: 7, RuleName: "CPU High",
			Condition: ConditionCPUHigh, ServerID: 3, Server: "web-1", Summary: "CPU 95%",
			Timestamp: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
		})
		if !res.OK || res.Status != DeliverySent {
			t.Fatalf("webhook send failed: %+v", res)
		}
		if gotUA != "Suar-Alerting" || gotCustom != "team-a" {
			t.Fatalf("unexpected headers ua=%q custom=%q", gotUA, gotCustom)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(gotBody)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if gotSig != wantSig {
			t.Fatalf("signature = %q, want %q", gotSig, wantSig)
		}

		token := "123456:ABC-SECRET-BOT-TOKEN"
		tgRes := n.Send(context.Background(), KindTelegram, ChannelSecretConfig{
			BotToken: token,
			ChatID:   "-100998877",
		}, NotificationPayload{
			Event: EventTest, Severity: SeverityInfo, Summary: "hi", Timestamp: time.Now().UTC(),
		})
		if tgRes.OK || tgRes.Status != DeliveryFailed {
			t.Fatalf("expected telegram error, got %+v", tgRes)
		}
		if strings.Contains(tgRes.ErrorMessage, token) {
			t.Fatalf("telegram error leaked bot token: %q", tgRes.ErrorMessage)
		}
	})
}

func TestTargetHintsAndConditionHelpers(t *testing.T) {
	if got := TelegramTargetHint("-100123456789"); got != "chat:****6789" {
		t.Fatalf("TelegramTargetHint = %q", got)
	}
	if got := TelegramTargetHint("1234"); got != "chat:****" {
		t.Fatalf("TelegramTargetHint short = %q", got)
	}
	if got := WebhookTargetHint("https://hooks.example.com:8443/private/path?token=xyz"); got != "hooks.example.com:8443" {
		t.Fatalf("WebhookTargetHint = %q", got)
	}

	th := 80.0
	rule := Rule{Condition: ConditionDiskHigh, Threshold: &th}
	breach, val, _ := evaluateCondition(rule, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		DiskData: &server.DiskData{
			Primary: &server.DiskRoot{UsedPercent: 85.5},
			Root:    &server.DiskRoot{UsedPercent: 40.0},
		},
	})
	if !breach || val == nil || *val != 85.5 {
		t.Fatalf("disk primary check = %v, %v", breach, val)
	}

	breach, val, _ = evaluateCondition(rule, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		DiskData: &server.DiskData{
			Filesystems: []server.DiskEntry{
				{MountPoint: "/var", UsedPercent: 72.0},
				{MountPoint: "/data", UsedPercent: 91.0},
			},
		},
	})
	if !breach || val == nil || *val != 91.0 {
		t.Fatalf("disk filesystems max check = %v, %v", breach, val)
	}

	cpuRule := Rule{Condition: ConditionCPUHigh, Threshold: &th}
	cpu := 99.0
	breach, _, _ = evaluateCondition(cpuRule, "srv1", &evalSnapshot{
		OperationalStatus: "offline",
		CPUPercent:        &cpu,
	})
	if breach {
		t.Fatal("offline server must not breach cpu_high")
	}

	netRuleRX := Rule{Condition: ConditionNetRXHigh, Threshold: &th}
	rxBps := 125_000_000.0 // 125 MB/s >= 90 MB/s
	breach, val, summary := evaluateCondition(netRuleRX, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		NetRXBps:          &rxBps,
	})
	if !breach || val == nil || *val != 125.0 || !strings.Contains(summary, "125.00 MB/s >= 80.00 MB/s") {
		t.Fatalf("net_rx_high breach = (%v, %v, %q)", breach, val, summary)
	}
	breach, val, _ = evaluateCondition(netRuleRX, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		NetRXBps:          nil,
	})
	if breach || val != nil {
		t.Fatalf("nil NetRXBps must not breach: (%v, %v)", breach, val)
	}

	netRuleTX := Rule{Condition: ConditionNetTXHigh, Threshold: &th}
	txBps := 50_000_000.0 // 50 MB/s < 80 MB/s
	breach, val, summary = evaluateCondition(netRuleTX, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		NetTXBps:          &txBps,
	})
	if breach || val == nil || *val != 50.0 || !strings.Contains(summary, "50.00 MB/s < 80.00 MB/s") {
		t.Fatalf("net_tx_high below threshold = (%v, %v, %q)", breach, val, summary)
	}

	tempRule := Rule{Condition: ConditionTempHigh, Threshold: &th} // 80.0°C
	tempCPU := 72.0
	tempMax := 84.5
	breach, val, summary = evaluateCondition(tempRule, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		TempCPUC:          &tempCPU,
		TempMaxC:          &tempMax,
	})
	if !breach || val == nil || *val != 84.5 || !strings.Contains(summary, "84.5°C >= 80.0°C") {
		t.Fatalf("temp_high max breach = (%v, %v, %q)", breach, val, summary)
	}
	breach, val, _ = evaluateCondition(tempRule, "srv1", &evalSnapshot{
		OperationalStatus: "online",
		TempCPUC:          &tempCPU,
	})
	if breach || val == nil || *val != 72.0 {
		t.Fatalf("temp_high cpu fallback below threshold = (%v, %v)", breach, val)
	}
	breach, val, summary = evaluateCondition(tempRule, "srv1", &evalSnapshot{
		OperationalStatus: "online",
	})
	if breach || val != nil || summary != "" {
		t.Fatalf("temp_high nil on VPS must return (false, nil, \"\"), got (%v, %v, %q)", breach, val, summary)
	}
}

func TestRuleValidationFields(t *testing.T) {
	th50 := 50.0
	thBad := 105.0
	sid := int64(1)

	cases := []struct {
		name      string
		cond      string
		th        *float64
		samples   int
		cooldown  int
		scopeType string
		scopeID   *int64
		chIDs     []int64
		wantErr   bool
	}{
		{"valid cpu", ConditionCPUHigh, &th50, 2, 15, ScopeAll, nil, []int64{1, 2}, false},
		{"valid net rx", ConditionNetRXHigh, &thBad, 1, 15, ScopeAll, nil, []int64{1}, false},
		{"valid net tx", ConditionNetTXHigh, &th50, 1, 15, ScopeAll, nil, []int64{1}, false},
		{"net rx missing threshold", ConditionNetRXHigh, nil, 1, 15, ScopeAll, nil, nil, true},
		{"valid temp high", ConditionTempHigh, &thBad, 1, 15, ScopeAll, nil, []int64{1}, false},
		{"temp missing threshold", ConditionTempHigh, nil, 1, 15, ScopeAll, nil, nil, true},
		{"temp zero threshold", ConditionTempHigh, new(float64), 1, 15, ScopeAll, nil, nil, true},
		{"temp threshold > 150", ConditionTempHigh, func() *float64 { v := 151.0; return &v }(), 1, 15, ScopeAll, nil, nil, true},
		{"valid offline", ConditionServerOffline, nil, 1, 1, ScopeServer, &sid, nil, false},
		{"cpu missing threshold", ConditionCPUHigh, nil, 1, 15, ScopeAll, nil, nil, true},
		{"cpu threshold > 100", ConditionCPUHigh, &thBad, 1, 15, ScopeAll, nil, nil, true},
		{"offline with threshold", ConditionServerOffline, &th50, 1, 15, ScopeAll, nil, nil, true},
		{"samples out of range", ConditionServerOffline, nil, 11, 15, ScopeAll, nil, nil, true},
		{"cooldown out of range", ConditionServerOffline, nil, 1, 10081, ScopeAll, nil, nil, true},
		{"all scope with scopeId", ConditionServerOffline, nil, 1, 15, ScopeAll, &sid, nil, true},
		{"group scope missing scopeId", ConditionServerOffline, nil, 1, 15, ScopeGroup, nil, nil, true},
		{"duplicate channelIds", ConditionServerOffline, nil, 1, 15, ScopeAll, nil, []int64{3, 3}, true},
	}
	for _, tc := range cases {
		_, _, _, _, err := validateRuleFields("Rule", SeverityWarning, tc.cond, tc.th, tc.samples, tc.cooldown, tc.scopeType, tc.scopeID, tc.chIDs)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func insertTestUser(t *testing.T, db *sql.DB, username string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`
		INSERT INTO users (username, password_hash, role) VALUES ($1, 'hash', 'admin') RETURNING id`,
		username,
	).Scan(&id); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id
}

func insertTestServer(t *testing.T, db *sql.DB, name, host string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`
		INSERT INTO servers (name, hostname, port, username, auth_method)
		VALUES ($1, $2, 22, 'root', 'ssh_key') RETURNING id`,
		name, host,
	).Scan(&id); err != nil {
		t.Fatalf("insert test server: %v", err)
	}
	return id
}

func upsertTestSnapshot(t *testing.T, db *sql.DB, serverID int64, opStatus string, cpu, mem *float64, disk *server.DiskData) {
	t.Helper()
	var diskJSON any
	if disk != nil {
		raw, err := json.Marshal(disk)
		if err != nil {
			t.Fatal(err)
		}
		diskJSON = string(raw)
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`
		INSERT INTO server_monitoring_snapshots (
			server_id, operational_status, checked_at, cpu_percent, memory_used_percent, disk_data, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $3)
		ON CONFLICT (server_id) DO UPDATE SET
			operational_status = EXCLUDED.operational_status,
			checked_at = EXCLUDED.checked_at,
			cpu_percent = EXCLUDED.cpu_percent,
			memory_used_percent = EXCLUDED.memory_used_percent,
			disk_data = EXCLUDED.disk_data,
			updated_at = EXCLUDED.updated_at`,
		serverID, opStatus, now, cpu, mem, diskJSON,
	); err != nil {
		t.Fatalf("upsert snapshot: %v", err)
	}
}

func TestChannelVaultEncryptionAndPatchPreservation(t *testing.T) {
	db := database.OpenTestDB(t)
	userID := insertTestUser(t, db, "alice")
	auditMock := &failingAuditWriter{}
	v := newTestVault(t)

	var tgCalls, whCalls atomic.Int32
	var failTG atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sendMessage") {
			tgCalls.Add(1)
			if failTG.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		whCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	svc := NewService(ServiceOptions{
		DB:                 db,
		Vault:              v,
		Audit:              auditMock,
		TelegramAPIBaseURL: ts.URL,
		AllowInsecureHTTP:  true,
		HTTPTimeout:        3 * time.Second,
	})
	ctx := context.Background()

	wh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "Ops Webhook",
		Kind: KindWebhook,
		Webhook: &WebhookChannelInput{
			URL:               ts.URL + "/hooks/secret-token-path",
			Secret:            "webhook-hmac-secret",
			CustomHeaderName:  "X-Team",
			CustomHeaderValue: "sre-secret-header",
		},
	})
	if err != nil {
		t.Fatalf("create webhook channel: %v", err)
	}
	if !wh.HasSecret || wh.CustomHeaderName != "X-Team" {
		t.Fatalf("unexpected channel projection: %+v", wh)
	}
	if strings.Contains(wh.TargetHint, "secret-token-path") {
		t.Fatalf("targetHint leaked path: %q", wh.TargetHint)
	}

	var rawEncrypted []byte
	if err := db.QueryRow(`SELECT encrypted_config FROM alert_channels WHERE id = $1`, wh.ID).Scan(&rawEncrypted); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-token-path", "webhook-hmac-secret", "sre-secret-header"} {
		if strings.Contains(string(rawEncrypted), secret) {
			t.Fatalf("plaintext secret %q found in encrypted_config", secret)
		}
	}

	// Changing kind is rejected.
	badKind := KindTelegram
	if _, err := svc.UpdateChannel(ctx, userID, wh.ID, UpdateChannelInput{Kind: &badKind}); !errors.Is(err, ErrKindImmutable) {
		t.Fatalf("expected ErrKindImmutable, got %v", err)
	}

	// Partial update preserves existing URL, secret, and custom header value.
	newName := "Ops Webhook Renamed"
	updated, err := svc.UpdateChannel(ctx, userID, wh.ID, UpdateChannelInput{
		Name: &newName,
		Webhook: &WebhookChannelPatch{
			URL:    "",
			Secret: "",
		},
	})
	if err != nil {
		t.Fatalf("update channel: %v", err)
	}
	if updated.Name != newName || !updated.HasSecret || updated.CustomHeaderName != "X-Team" {
		t.Fatalf("update did not preserve secret fields: %+v", updated)
	}

	// Test webhook delivery.
	testRes, err := svc.TestChannel(ctx, userID, wh.ID)
	if err != nil || !testRes.OK || testRes.Status != DeliverySent {
		t.Fatalf("test webhook = %+v, err=%v", testRes, err)
	}
	if whCalls.Load() != 1 {
		t.Fatalf("webhook calls = %d, want 1", whCalls.Load())
	}

	// Clear secret on webhook.
	updated, err = svc.UpdateChannel(ctx, userID, wh.ID, UpdateChannelInput{ClearSecret: true})
	if err != nil || updated.HasSecret {
		t.Fatalf("clearSecret failed: %+v, err=%v", updated, err)
	}

	// Telegram channel + fail-closed audit test.
	botToken := "99999:SECRET-TG-TOKEN"
	tg, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "TG Ops",
		Kind: KindTelegram,
		Telegram: &TelegramChannelInput{
			BotToken: botToken,
			ChatID:   "-100987654321",
		},
	})
	if err != nil {
		t.Fatalf("create telegram channel: %v", err)
	}
	if tg.TargetHint != "chat:****4321" {
		t.Fatalf("tg targetHint = %q", tg.TargetHint)
	}

	failTG.Store(true)
	tgRes, err := svc.TestChannel(ctx, userID, tg.ID)
	if err != nil {
		t.Fatalf("test telegram error: %v", err)
	}
	if tgRes.OK || tgRes.Status != DeliveryFailed || strings.Contains(tgRes.Error, botToken) {
		t.Fatalf("unexpected tg test result: %+v", tgRes)
	}

	// Fail-closed audit rolls back channel creation.
	auditMock.fail = true
	if _, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "Should Rollback",
		Kind: KindTelegram,
		Telegram: &TelegramChannelInput{
			BotToken: "111:token",
			ChatID:   "12345",
		},
	}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable, got %v", err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alert_channels WHERE name = 'Should Rollback'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("channel creation was not rolled back on audit failure")
	}
}

func TestEvaluatorStatefulTransitionsCooldownResolveAndAck(t *testing.T) {
	db := database.OpenTestDB(t)
	userID := insertTestUser(t, db, "admin")
	srvID := insertTestServer(t, db, "app-1", "10.0.0.10")
	auditStore := audit.NewStore(db)
	v := newTestVault(t)

	var mu sync.Mutex
	var events []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Event string `json:"event"`
		}
		_ = json.Unmarshal(body, &payload)
		mu.Lock()
		events = append(events, payload.Event)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
		Clock:             clock,
	})
	ctx := context.Background()

	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "Hook",
		Kind: KindWebhook,
		Webhook: &WebhookChannelInput{
			URL:    ts.URL + "/alert",
			Secret: "secret-1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	th := 80.0
	rule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:               "High CPU",
		Severity:           SeverityCritical,
		Condition:          ConditionCPUHigh,
		Threshold:          &th,
		ConsecutiveSamples: 2,
		CooldownMinutes:    15,
		ScopeType:          ScopeServer,
		ScopeID:            &srvID,
		ChannelIDs:         []int64{ch.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	highCPU := 92.0
	lowCPU := 30.0

	// 1st breach: breachCount = 1, still ok.
	upsertTestSnapshot(t, db, srvID, "online", &highCPU, nil, nil)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}
	ov, err := svc.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Summary.FiringCount != 0 {
		t.Fatalf("expected 0 firing after 1st sample, got %d", ov.Summary.FiringCount)
	}

	// Recovery resets breachCount to 0.
	upsertTestSnapshot(t, db, srvID, "online", &lowCPU, nil, nil)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}

	// 1st breach again -> still ok (proving reset worked).
	upsertTestSnapshot(t, db, srvID, "online", &highCPU, nil, nil)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}
	ov, err = svc.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Summary.FiringCount != 0 {
		t.Fatalf("expected 0 firing after reset+1 sample, got %d", ov.Summary.FiringCount)
	}

	// 2nd consecutive breach -> fires!
	advance(time.Minute)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}
	ov, err = svc.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Summary.FiringCount != 1 || len(ov.Firing) != 1 || ov.Firing[0].BreachCount != 2 {
		t.Fatalf("unexpected overview after firing: %+v", ov)
	}

	// 3rd breach within cooldown -> suppressed_cooldown, no HTTP call.
	advance(2 * time.Minute)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}
	suppressedPage, err := svc.ListDeliveries(ctx, DeliveryQuery{Status: DeliverySuppressedCooldown})
	if err != nil || suppressedPage.Pagination.Total != 1 {
		t.Fatalf("expected 1 suppressed_cooldown delivery, got %+v, err=%v", suppressedPage, err)
	}

	// Advance past 15m cooldown -> repeat firing notification sent.
	advance(15 * time.Minute)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}

	// Acknowledge incident -> stops further cooldown sends while firing.
	inc, err := svc.AcknowledgeState(ctx, userID, rule.ID, srvID)
	if err != nil {
		t.Fatalf("acknowledge failed: %v", err)
	}
	if inc.AcknowledgedAt == nil || inc.AcknowledgedByUsername == nil || *inc.AcknowledgedByUsername != "admin" {
		t.Fatalf("unexpected ack incident: %+v", inc)
	}
	advance(20 * time.Minute)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}

	// Recover -> resolved notification dispatched.
	advance(time.Minute)
	upsertTestSnapshot(t, db, srvID, "online", &lowCPU, nil, nil)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatal(err)
	}
	ov, err = svc.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Summary.FiringCount != 0 || ov.Summary.AcknowledgedCount != 0 {
		t.Fatalf("expected 0 firing after recovery, got %+v", ov.Summary)
	}

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	if len(gotEvents) != 3 || gotEvents[0] != EventFiring || gotEvents[1] != EventFiring || gotEvents[2] != EventResolved {
		t.Fatalf("events = %v, want [firing firing resolved]", gotEvents)
	}
}

func TestBackgroundNotifySnapshotPersistedAndStop(t *testing.T) {
	db := database.OpenTestDB(t)
	userID := insertTestUser(t, db, "admin")
	srvID := insertTestServer(t, db, "bg-srv", "10.0.0.20")
	auditStore := audit.NewStore(db)
	v := newTestVault(t)

	delivered := make(chan struct{}, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case delivered <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
	})
	svc.Start()
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := svc.Stop(stopCtx); err != nil {
			t.Errorf("svc.Stop: %v", err)
		}
	})

	ctx := context.Background()
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "BG Hook",
		Kind:    KindWebhook,
		Webhook: &WebhookChannelInput{URL: ts.URL + "/hook"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "Offline Rule",
		Severity:   SeverityCritical,
		Condition:  ConditionServerOffline,
		ScopeType:  ScopeAll,
		ChannelIDs: []int64{ch.ID},
	}); err != nil {
		t.Fatal(err)
	}

	upsertTestSnapshot(t, db, srvID, "offline", nil, nil, nil)
	svc.NotifySnapshotPersisted(ctx, srvID)

	select {
	case <-delivered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for background alert delivery")
	}
}

func TestTempHighAlertRuleAndEvaluation(t *testing.T) {
	db := database.OpenTestDB(t)
	userID := insertTestUser(t, db, "temp-admin")
	srvID := insertTestServer(t, db, "temp-srv", "10.0.0.30")
	vpsID := insertTestServer(t, db, "vps-srv", "10.0.0.31")
	auditStore := audit.NewStore(db)
	v := newTestVault(t)

	var deliveries int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&deliveries, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
	})
	ctx := context.Background()
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "Temp Hook",
		Kind:    KindWebhook,
		Webhook: &WebhookChannelInput{URL: ts.URL + "/hook"},
	})
	if err != nil {
		t.Fatal(err)
	}
	th := 80.0
	rule, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:               "High Temp",
		Severity:           SeverityCritical,
		Condition:          ConditionTempHigh,
		Threshold:          &th,
		ConsecutiveSamples: 1,
		CooldownMinutes:    15,
		ScopeType:          ScopeAll,
		ChannelIDs:         []int64{ch.ID},
	})
	if err != nil {
		t.Fatalf("CreateRule temp_high: %v", err)
	}

	if _, err := db.Exec(`
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, checked_at, temp_cpu_c, temp_max_c)
		VALUES ($1, 'online', NOW(), 74.0, 86.5), ($2, 'online', NOW(), NULL, NULL)`,
		srvID, vpsID,
	); err != nil {
		t.Fatal(err)
	}

	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle: %v", err)
	}
	if got := atomic.LoadInt32(&deliveries); got != 1 {
		t.Fatalf("deliveries = %d, want 1 (only hot server, not nil VPS)", got)
	}
	ov, err := svc.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ov.Summary.FiringCount != 1 || len(ov.Firing) != 1 || ov.Firing[0].RuleID != rule.ID || ov.Firing[0].ServerID != srvID {
		t.Fatalf("unexpected firing overview: %+v", ov)
	}
}

func TestNotifierSendDigestAndServiceDispatch(t *testing.T) {
	t.Run("telegram truncation and webhook digest payload", func(t *testing.T) {
		var gotTGPath, gotTGBody string
		tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotTGPath = r.URL.Path
			b, _ := io.ReadAll(r.Body)
			gotTGBody = string(b)
			w.WriteHeader(http.StatusOK)
		}))
		defer tgSrv.Close()

		var gotSig, gotCustom string
		var gotWebhookBody []byte
		whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotSig = r.Header.Get("X-Suar-Signature-256")
			gotCustom = r.Header.Get("X-Digest-Source")
			gotWebhookBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}))
		defer whSrv.Close()

		n := NewNotifier(NotifierOptions{
			TelegramAPIBaseURL: tgSrv.URL,
			AllowInsecureHTTP:  true,
			HTTPTimeout:        2 * time.Second,
		})

		longText := strings.Repeat("🔥a", 2500) // 5000 runes
		ts := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
		msg := DigestMessage{
			Title:         "Nightly Fleet Triage",
			Text:          longText,
			ScheduleID:    42,
			ScheduleName:  "Nightly Fleet",
			OverallStatus: "warning",
			Timestamp:     ts,
			Metadata:      map[string]any{"totalServers": 5, "warningCount": 1},
		}

		tgRes := n.SendDigest(context.Background(), KindTelegram, ChannelSecretConfig{
			BotToken: "999:SECRET",
			ChatID:   "-100555",
		}, msg)
		if !tgRes.OK || tgRes.Status != DeliverySent {
			t.Fatalf("telegram SendDigest failed: %+v", tgRes)
		}
		if gotTGPath != "/bot999:SECRET/sendMessage" {
			t.Fatalf("unexpected telegram path %q", gotTGPath)
		}
		var decodedTG struct {
			ChatID                string `json:"chat_id"`
			Text                  string `json:"text"`
			DisableWebPagePreview bool   `json:"disable_web_page_preview"`
		}
		if err := json.Unmarshal([]byte(gotTGBody), &decodedTG); err != nil {
			t.Fatal(err)
		}
		if !decodedTG.DisableWebPagePreview || decodedTG.ChatID != "-100555" {
			t.Fatalf("unexpected telegram payload: %+v", decodedTG)
		}
		if gotRunes := len([]rune(decodedTG.Text)); gotRunes != 4096 {
			t.Fatalf("telegram rune count = %d, want 4096", gotRunes)
		}

		secret := "digest-webhook-secret"
		whRes := n.SendDigest(context.Background(), KindWebhook, ChannelSecretConfig{
			URL:               whSrv.URL + "/digest",
			Secret:            secret,
			CustomHeaderName:  "X-Digest-Source",
			CustomHeaderValue: "triage",
		}, DigestMessage{
			Title:         "Nightly Fleet Triage",
			Text:          "Summary body",
			ScheduleID:    42,
			ScheduleName:  "Nightly Fleet",
			OverallStatus: "warning",
			Timestamp:     ts,
			Metadata:      map[string]any{"totalServers": 5},
		})
		if !whRes.OK || whRes.Status != DeliverySent {
			t.Fatalf("webhook SendDigest failed: %+v", whRes)
		}
		if gotCustom != "triage" {
			t.Fatalf("custom header = %q, want triage", gotCustom)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(gotWebhookBody)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if gotSig != wantSig {
			t.Fatalf("signature = %q, want %q", gotSig, wantSig)
		}
		var decodedWH map[string]any
		if err := json.Unmarshal(gotWebhookBody, &decodedWH); err != nil {
			t.Fatal(err)
		}
		if decodedWH["event"] != "triage_digest" || decodedWH["title"] != "Nightly Fleet Triage" || decodedWH["summary"] != "Summary body" || decodedWH["status"] != "warning" || decodedWH["timestamp"] != "2026-12-17T02:00:00Z" {
			t.Fatalf("unexpected webhook body: %+v", decodedWH)
		}
		schedObj, ok := decodedWH["schedule"].(map[string]any)
		if !ok || schedObj["name"] != "Nightly Fleet" || schedObj["id"] != float64(42) {
			t.Fatalf("unexpected webhook schedule field: %+v", decodedWH["schedule"])
		}
	})

	t.Run("SendDigestToChannels deduplicates, skips disabled, and reports failures", func(t *testing.T) {
		db := database.OpenTestDB(t)
		userID := insertTestUser(t, db, "digest-admin")
		auditStore := audit.NewStore(db)
		v := newTestVault(t)

		var okHits atomic.Int32
		okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			okHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer okSrv.Close()

		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer failSrv.Close()

		svc := NewService(ServiceOptions{
			DB:                db,
			Vault:             v,
			Audit:             auditStore,
			AllowInsecureHTTP: true,
			HTTPTimeout:       2 * time.Second,
		})
		ctx := context.Background()

		chOK, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
			Name:    "Digest OK",
			Kind:    KindWebhook,
			Webhook: &WebhookChannelInput{URL: okSrv.URL + "/ok"},
		})
		if err != nil {
			t.Fatal(err)
		}
		disabled := false
		chDisabled, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
			Name:    "Digest Disabled",
			Kind:    KindWebhook,
			Enabled: &disabled,
			Webhook: &WebhookChannelInput{URL: okSrv.URL + "/disabled"},
		})
		if err != nil {
			t.Fatal(err)
		}
		chFail, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
			Name:    "Digest Fail",
			Kind:    KindWebhook,
			Webhook: &WebhookChannelInput{URL: failSrv.URL + "/fail"},
		})
		if err != nil {
			t.Fatal(err)
		}

		// No enabled channels -> error.
		if _, err := svc.SendDigestToChannels(ctx, []int64{chDisabled.ID, 999999}, DigestMessage{Title: "t", Text: "x"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for disabled/missing channels, got %v", err)
		}
		if _, err := svc.SendDigestToChannels(ctx, []int64{0, -1}, DigestMessage{Title: "t", Text: "x"}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for empty positive ids, got %v", err)
		}

		report, err := svc.SendDigestToChannels(ctx, []int64{chOK.ID, chOK.ID, chDisabled.ID, chFail.ID, 999999}, DigestMessage{
			Title:         "Digest",
			Text:          "Body",
			ScheduleID:    1,
			ScheduleName:  "Daily",
			OverallStatus: "clean",
		})
		if err != nil {
			t.Fatalf("SendDigestToChannels: %v", err)
		}
		if got := okHits.Load(); got != 1 {
			t.Fatalf("okHits = %d, want 1 (deduplicated)", got)
		}
		if report.Sent != 1 || report.Failed != 1 || len(report.Errors) != 1 {
			t.Fatalf("unexpected report: %+v", report)
		}

		// Empty scope overview must not leak global channel counts.
		emptyScopeCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{Unrestricted: false})
		ov, err := svc.Overview(emptyScopeCtx)
		if err != nil {
			t.Fatalf("Overview empty scope: %v", err)
		}
		if ov.Summary.EnabledChannels != 0 || ov.Summary.TotalChannels != 0 {
			t.Fatalf("expected zero channel counts for empty scope, got %+v", ov.Summary)
		}

		// Defense-in-depth scope checks reject out-of-scope rule mutations.
		thr := 80.0
		if _, err := svc.CreateRule(emptyScopeCtx, userID, CreateRuleInput{
			Name:       "Forbidden Scope Rule",
			Severity:   SeverityWarning,
			Condition:  ConditionCPUHigh,
			Threshold:  &thr,
			ScopeType:  ScopeAll,
			ChannelIDs: []int64{chOK.ID},
		}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("CreateRule empty scope err = %v, want ErrNotFound", err)
		}
		if !strings.Contains(report.Errors[0], "Digest Fail") || strings.Contains(report.Errors[0], failSrv.URL) {
			t.Fatalf("unexpected sanitized error: %q", report.Errors[0])
		}
	})
}
