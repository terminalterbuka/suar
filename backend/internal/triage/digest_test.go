package triage

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/vault"
)

func TestBuildDigestMessageFormattingAndTruncation(t *testing.T) {
	tempLow := 61.2
	tempHigh := 87.5
	rebootTrue := true
	rebootFalse := false

	targets := []ScheduleTargetServer{
		{ID: 1, Name: "bm-cool", TempCPUC: &tempLow, RebootRequired: &rebootFalse},
		{ID: 2, Name: "bm-hot", TempMaxC: &tempHigh, RebootRequired: &rebootTrue},
		{ID: 3, Name: "bm-reboot", RebootRequired: &rebootTrue},
	}

	sched := TriageSchedule{
		ID:           7,
		Name:         "Morning Fleet",
		Timezone:     "Asia/Jakarta",
		WindowHours:  24,
		DeliveryMode: DeliveryAlways,
	}

	execResult := ScheduleExecutionResult{
		ScheduleID:      7,
		ScheduleName:    "Morning Fleet",
		OverallStatus:   "critical",
		TotalTargets:    3,
		CleanCount:      1,
		WarningCount:    1,
		CriticalCount:   1,
		RestrictedCount: 0,
		Outcomes: []ScheduleRunOutcome{
			{
				ServerID:   1,
				ServerName: "bm-cool",
				Status:     string(StatusClean),
				Run: &TriageRun{
					ServerID:      1,
					ServerName:    "bm-cool",
					OverallStatus: StatusClean,
					Results:       []CheckResult{{CheckID: CheckDmesg, Status: StatusClean, Summary: "ok"}},
				},
			},
			{
				ServerID:   2,
				ServerName: "bm-hot",
				Status:     string(StatusCritical),
				Run: &TriageRun{
					ServerID:      2,
					ServerName:    "bm-hot",
					OverallStatus: StatusCritical,
					Results:       []CheckResult{{CheckID: CheckDmesg, Status: StatusCritical, Summary: "OOM killer invoked"}},
				},
			},
			{
				ServerID:   3,
				ServerName: "bm-reboot",
				Status:     string(StatusWarning),
				Run: &TriageRun{
					ServerID:      3,
					ServerName:    "bm-reboot",
					OverallStatus: StatusWarning,
					Results:       []CheckResult{{CheckID: CheckFailedServices, Status: StatusWarning, Summary: "nginx.service failed"}},
				},
			},
		},
	}

	// 2026-12-17 01:30 UTC == 2026-12-17 08:30 WIB
	now := time.Date(2026, 12, 17, 1, 30, 0, 0, time.UTC)
	msg := BuildDigestMessage(sched, targets, execResult, now, "https://suar.example.com/")

	if !strings.Contains(msg.Title, "Morning Fleet") || !strings.Contains(msg.Title, "CRITICAL") {
		t.Fatalf("unexpected digest title: %q", msg.Title)
	}
	for _, wantSub := range []string{
		"2026-12-17 08:30 WIB",
		"Total=3 | Clean=1 | Warning=1 | Critical=1 | Restricted=0",
		"Peak Temp: 87.5°C (bm-hot)",
		"Pending Reboots (2): bm-hot, bm-reboot",
		"[CRITICAL] bm-hot / dmesg: OOM killer invoked (https://suar.example.com/servers/2)",
		"[WARNING] bm-reboot / failed_services: nginx.service failed (https://suar.example.com/servers/3)",
	} {
		if !strings.Contains(msg.Text, wantSub) {
			t.Fatalf("digest text missing %q:\n%s", wantSub, msg.Text)
		}
	}

	critIdx := strings.Index(msg.Text, "[CRITICAL]")
	warnIdx := strings.Index(msg.Text, "[WARNING]")
	if critIdx < 0 || warnIdx < 0 || critIdx > warnIdx {
		t.Fatalf("expected critical finding before warning finding:\n%s", msg.Text)
	}

	// Truncation test: 60 servers with long summaries -> strictly < 4096 runes with footer.
	var bigTargets []ScheduleTargetServer
	var bigOutcomes []ScheduleRunOutcome
	for i := 1; i <= 60; i++ {
		srvName := fmt.Sprintf("prod-node-%03d.internal", i)
		bigTargets = append(bigTargets, ScheduleTargetServer{ID: int64(i), Name: srvName})
		bigOutcomes = append(bigOutcomes, ScheduleRunOutcome{
			ServerID:   int64(i),
			ServerName: srvName,
			Status:     string(StatusWarning),
			Run: &TriageRun{
				ServerID:      int64(i),
				ServerName:    srvName,
				OverallStatus: StatusWarning,
				Results: []CheckResult{
					{
						CheckID: CheckBruteforce,
						Status:  StatusWarning,
						Summary: fmt.Sprintf("Detected 45 failed SSH login attempts from 203.0.113.%d against root/admin", i),
					},
				},
			},
		})
	}
	bigResult := ScheduleExecutionResult{
		ScheduleID:    7,
		ScheduleName:  "Morning Fleet",
		OverallStatus: "warning",
		TotalTargets:  60,
		WarningCount:  60,
		Outcomes:      bigOutcomes,
	}
	bigMsg := BuildDigestMessage(sched, bigTargets, bigResult, now, "https://suar.example.com")
	runeLen := utf8.RuneCountInString(bigMsg.Text)
	if runeLen >= 4096 {
		t.Fatalf("truncated digest length = %d runes, must be strictly < 4096", runeLen)
	}
	if !strings.Contains(bigMsg.Text, "more findings in Suar UI)") {
		t.Fatalf("expected overflow footer in truncated digest:\n%s", bigMsg.Text)
	}
}

func TestDigestEndToEndDeliveryWithAlertsService(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	auditStore := audit.NewStore(db)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	v := vault.New(key)

	var userID int64
	if err := db.QueryRow(`INSERT INTO users (username, password_hash, role) VALUES ('e2e-admin', 'hash', 'admin') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}

	var gotSig string
	var gotBody []byte
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Suar-Signature-256")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	alertsSvc := alerts.NewService(alerts.ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		AllowInsecureHTTP: true,
		HTTPTimeout:       3 * time.Second,
	})
	secret := "e2e-digest-hmac"
	ch, err := alertsSvc.CreateChannel(ctx, userID, alerts.CreateChannelInput{
		Name: "E2E Hook",
		Kind: alerts.KindWebhook,
		Webhook: &alerts.WebhookChannelInput{
			URL:    whSrv.URL + "/digest",
			Secret: secret,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	tempMax := 81.4
	reboot := true
	srvID := insertTrustedServerWithTelemetry(t, db, "e2e-bm-01", "10.40.0.1", true, true, nil, &tempMax, &reboot)

	dialer := &poolFakeDialer{
		names: map[int64]string{srvID: "e2e-bm-01"},
		outputs: map[int64]map[string]CommandResult{
			srvID: {
				"journalctl": {Stdout: "2026-12-17T01:00:00+0000 host kernel: Out of memory: Killed process 42\n", ExitCode: 0},
			},
		},
	}

	triageSvc := NewService(ServiceOptions{
		Store:         NewStore(db),
		Dialer:        dialer,
		Audit:         auditStore,
		Alerts:        alertsSvc,
		PublicBaseURL: "https://suar.example.test",
	})

	sched, err := triageSvc.CreateSchedule(ctx, &userID, CreateScheduleInput{
		Name:         "E2E Morning",
		ScopeType:    ScopeAll,
		Checks:       []string{"dmesg"},
		RunTimes:     []string{"08:00"},
		Timezone:     "Asia/Jakarta",
		DeliveryMode: DeliveryAlways,
		ChannelIDs:   []int64{ch.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := triageSvc.RunScheduleNow(ctx, &userID, sched.ID)
	if err != nil {
		t.Fatalf("RunScheduleNow: %v", err)
	}
	if res.OverallStatus != "critical" || res.DeliveryStatus != "sent" || res.SentCount != 1 {
		t.Fatalf("unexpected RunScheduleNow result: %+v", res)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotBody)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); gotSig != want {
		t.Fatalf("HMAC = %q, want %q", gotSig, want)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatal(err)
	}
	summary, _ := payload["summary"].(string)
	if payload["event"] != "triage_digest" || !strings.Contains(summary, "Peak Temp: 81.4°C (e2e-bm-01)") || !strings.Contains(summary, "https://suar.example.test/servers/") {
		t.Fatalf("unexpected webhook digest payload: %+v", payload)
	}
}
