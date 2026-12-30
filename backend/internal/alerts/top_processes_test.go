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
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/forensics"
)

func TestParseAndSanitizeTopProcesses(t *testing.T) {
	longComm := strings.Repeat("a", 90)
	longUser := strings.Repeat("u", 50)
	raw := strings.Join([]string{
		// Normal procps-ng rows with trailing args that MUST be dropped.
		"1234 mysql 84.24 12.14 /usr/sbin/mysqld --password=supersecret postgres://admin:pw@db/prod",
		"2001 www-data 15.0 42.87 nginx --token=secret123",
		// Control chars, backticks, HTML-unsafe chars in comm and user.
		"3002 root`<b>\x00 50.5 3.1 `evil<script>&\"'name`\x07 --api-key=leakme",
		// Long comm & user exceeding max caps.
		"4003 " + longUser + " 60.0 8.5 " + longComm,
		// Two more valid rows to verify max 5 cap.
		"5004 postgres 40.0 30.2 postgres",
		"6005 redis 70.1 25.0 redis-server",
		// Invalid rows that must be skipped cleanly.
		"notapid root 99.0 99.0 bogus",
		"0 root 99.0 99.0 zero",
		"7006 root NaN 1.0 nanproc",
		"short line",
	}, "\n")

	cpuProcs := ParseTopProcesses(raw, ConditionCPUHigh)
	if len(cpuProcs) != MaxTopProcesses {
		t.Fatalf("cpuProcs len = %d, want %d", len(cpuProcs), MaxTopProcesses)
	}
	// Sorted descending by CPU: 1234 (84.2), 6005 (70.1), 4003 (60.0), 3002 (50.5), 5004 (40.0).
	wantCPUPIDs := []int{1234, 6005, 4003, 3002, 5004}
	for i, pid := range wantCPUPIDs {
		if cpuProcs[i].PID != pid {
			t.Fatalf("cpuProcs[%d].PID = %d, want %d (all=%+v)", i, cpuProcs[i].PID, pid, cpuProcs)
		}
	}
	if cpuProcs[0].Comm != "mysqld" || cpuProcs[0].CPUPct != 84.2 || cpuProcs[0].MemPct != 12.1 {
		t.Fatalf("cpuProcs[0] = %+v", cpuProcs[0])
	}
	// Verify long comm and user are capped.
	if len([]rune(cpuProcs[2].Comm)) != MaxTopProcessCommLen {
		t.Fatalf("comm len = %d, want %d", len([]rune(cpuProcs[2].Comm)), MaxTopProcessCommLen)
	}
	if len([]rune(cpuProcs[2].User)) != MaxTopProcessUserLen {
		t.Fatalf("user len = %d, want %d", len([]rune(cpuProcs[2].User)), MaxTopProcessUserLen)
	}
	// Verify dangerous chars stripped and secrets never appear anywhere.
	if cpuProcs[3].User != "rootb" || cpuProcs[3].Comm != "evilscriptname" {
		t.Fatalf("sanitized proc = %+v", cpuProcs[3])
	}
	serialized, _ := json.Marshal(cpuProcs)
	for _, secret := range []string{"supersecret", "postgres://", "secret123", "leakme", "<script>", "`", "\x00"} {
		if strings.Contains(string(serialized), secret) {
			t.Fatalf("serialized top processes leaked forbidden substring %q: %s", secret, serialized)
		}
	}

	// Memory sort order: 2001 (42.9), 5004 (30.2), 6005 (25.0), 1234 (12.1), 4003 (8.5).
	memProcs := ParseTopProcesses(raw, ConditionMemoryHigh)
	if len(memProcs) != MaxTopProcesses {
		t.Fatalf("memProcs len = %d, want %d", len(memProcs), MaxTopProcesses)
	}
	wantMemPIDs := []int{2001, 5004, 6005, 1234, 4003}
	for i, pid := range wantMemPIDs {
		if memProcs[i].PID != pid {
			t.Fatalf("memProcs[%d].PID = %d, want %d (all=%+v)", i, memProcs[i].PID, pid, memProcs)
		}
	}
	if memProcs[0].Comm != "nginx" || memProcs[0].MemPct != 42.9 {
		t.Fatalf("memProcs[0] = %+v", memProcs[0])
	}
}

func TestTopProcessesEdgeCasesAndTieBreakers(t *testing.T) {
	if got := SanitizeProcessComm("   "); got != "unknown" {
		t.Fatalf("empty comm = %q", got)
	}
	if got := SanitizeProcessComm("```<>"); got != "unknown" {
		t.Fatalf("all-stripped comm = %q", got)
	}
	if got := SanitizeProcessUser("alice extra"); got != "alice" {
		t.Fatalf("whitespace user = %q", got)
	}
	if got := SanitizeProcessUser("```<>"); got != "unknown" {
		t.Fatalf("all-stripped user = %q", got)
	}
	if got := ParseTopProcesses("invalid\n", ConditionCPUHigh); got != nil {
		t.Fatalf("expected nil on empty parse, got %+v", got)
	}
	if got := SanitizeTopProcesses([]TopProcess{{PID: 0, Comm: "zero"}}, ConditionCPUHigh); got != nil {
		t.Fatalf("expected nil for zero PIDs, got %+v", got)
	}
	// Tie-breaking for CPU and Memory + negative/NaN clamping + max 5 cap.
	tied := []TopProcess{
		{PID: 30, User: "u", Comm: "c", CPUPct: 10.0, MemPct: 10.0},
		{PID: 10, User: "u", Comm: "a", CPUPct: 10.0, MemPct: 20.0},
		{PID: 20, User: "u", Comm: "b", CPUPct: 10.0, MemPct: 10.0},
		{PID: 40, User: "u", Comm: "d", CPUPct: -5.0, MemPct: -2.0},
		{PID: 50, User: "u", Comm: "e", CPUPct: 20.0, MemPct: 10.0},
		{PID: 60, User: "u", Comm: "f", CPUPct: 1.0, MemPct: 1.0},
	}
	byCPU := SanitizeTopProcesses(tied, ConditionCPUHigh)
	if len(byCPU) != MaxTopProcesses || byCPU[0].PID != 50 || byCPU[1].PID != 10 || byCPU[2].PID != 20 || byCPU[3].PID != 30 {
		t.Fatalf("byCPU tie-break = %+v", byCPU)
	}
	byMem := SanitizeTopProcesses(tied, ConditionMemoryHigh)
	if len(byMem) != MaxTopProcesses || byMem[0].PID != 10 || byMem[1].PID != 50 || byMem[2].PID != 20 || byMem[3].PID != 30 {
		t.Fatalf("byMem tie-break = %+v", byMem)
	}
	if raw, err := encodeTopProcessesJSON(nil); err != nil || raw != nil {
		t.Fatalf("encodeTopProcessesJSON(nil) = (%v, %v)", raw, err)
	}
	if got := decodeTopProcessesJSON([]byte("not-json")); got != nil {
		t.Fatalf("decodeTopProcessesJSON(invalid) = %+v", got)
	}
	var nilCap *SSHProcessCapturer
	if res, err := nilCap.CaptureTopProcesses(context.Background(), 1, ConditionCPUHigh); err != nil || len(res.Processes) != 0 || res.Restricted {
		t.Fatalf("nil capturer = (%+v, %v)", res, err)
	}
}

func TestTopProcessesSelfFilterAndHidepidVisibility(t *testing.T) {
	// 1. Self-process filtering (SUAR_SELF_PID + ps/sh/awk) with full visibility.
	rawFull := strings.Join([]string{
		"SUAR_PROC_VIS=full",
		"SUAR_SELF_PID=9001",
		"9001 monitor 25.0 0.2 bash",
		"9002 monitor 80.0 0.5 ps",
		"9003 monitor 60.0 0.5 awk",
		"9004 monitor 55.0 0.5 sh",
		"1234 mysql 42.3 18.0 mysqld",
	}, "\n")
	resFull := ParseTopProcessesWithVisibility(rawFull, ConditionCPUHigh)
	if resFull.Restricted {
		t.Fatal("expected Restricted=false for SUAR_PROC_VIS=full")
	}
	if len(resFull.Processes) != 1 || resFull.Processes[0].Comm != "mysqld" {
		t.Fatalf("expected only mysqld after self-process filter, got %+v", resFull.Processes)
	}

	// 2. Restricted (/proc hidepid=2 / CageFS) with low own-user usage (<5%):
	// suppress misleading idle own-user processes while preserving Restricted=true.
	rawRestrictedLow := strings.Join([]string{
		"SUAR_PROC_VIS=restricted",
		"SUAR_SELF_PID=9100",
		"9100 monitor 0.5 0.1 sh",
		"9101 monitor 0.8 0.2 ps",
		"1001 monitor 0.1 0.3 sshd",
		"1002 monitor 0.2 0.4 sftp-server",
	}, "\n")
	resLow := ParseTopProcessesWithVisibility(rawRestrictedLow, ConditionCPUHigh)
	if !resLow.Restricted {
		t.Fatal("expected Restricted=true for SUAR_PROC_VIS=restricted")
	}
	if len(resLow.Processes) != 0 {
		t.Fatalf("expected <5%% own-user processes suppressed under hidepid, got %+v", resLow.Processes)
	}
	if txt := FormatTopProcessesBlock(resLow.Processes, resLow.Restricted); txt != "Top processes: unavailable (monitoring user restricted by /proc hidepid or CageFS)" {
		t.Fatalf("unexpected restricted-empty notification text: %q", txt)
	}

	// 3. Restricted with genuine high own-user usage (>=5%): keep processes + mark partial.
	rawRestrictedHigh := strings.Join([]string{
		"SUAR_PROC_VIS=restricted",
		"SUAR_SELF_PID=9200",
		"9200 monitor 1.0 0.1 sh",
		"3001 monitor 64.5 12.0 java",
		"3002 monitor 0.1 0.2 sshd",
	}, "\n")
	resHigh := ParseTopProcessesWithVisibility(rawRestrictedHigh, ConditionCPUHigh)
	if !resHigh.Restricted {
		t.Fatal("expected Restricted=true for partial own-user high usage")
	}
	if len(resHigh.Processes) != 2 || resHigh.Processes[0].Comm != "java" {
		t.Fatalf("expected java + sshd retained when sum >= 5%%, got %+v", resHigh.Processes)
	}
	txtPartial := FormatTopProcessesBlock(resHigh.Processes, resHigh.Restricted)
	if !strings.HasPrefix(txtPartial, "Top processes (partial — own user only):\n- java (PID 3001, monitor) 64.5% CPU / 12.0% MEM") {
		t.Fatalf("unexpected restricted-partial notification text:\n%s", txtPartial)
	}

	// 4. Restricted memory threshold checks %MEM sum (not %CPU).
	rawRestrictedMemLow := strings.Join([]string{
		"SUAR_PROC_VIS=restricted",
		"3001 monitor 90.0 1.2 worker",
	}, "\n")
	resMemLow := ParseTopProcessesWithVisibility(rawRestrictedMemLow, ConditionMemoryHigh)
	if !resMemLow.Restricted || len(resMemLow.Processes) != 0 {
		t.Fatalf("expected memory_high to check %%MEM sum (<5%% suppressed), got %+v", resMemLow)
	}
}

func TestTopProcessesFormattersAndEscaping(t *testing.T) {
	if got := FormatTopProcessesText(nil); got != "" {
		t.Fatalf("empty text = %q, want empty", got)
	}
	if got := FormatTopProcessesHTML(nil); got != "" {
		t.Fatalf("empty html = %q, want empty", got)
	}

	procs := []TopProcess{
		{PID: 1234, User: "mysql", Comm: "mysqld --secret=abc", CPUPct: 84.2, MemPct: 12.1},
		{PID: 5678, User: "bad<user>", Comm: "bad`proc&\"'", CPUPct: 10.0, MemPct: 5.5},
	}
	txt := FormatTopProcessesText(procs)
	if !strings.Contains(txt, "Top processes:\n- mysqld (PID 1234, mysql) 84.2% CPU / 12.1% MEM") {
		t.Fatalf("unexpected text format:\n%s", txt)
	}
	if strings.Contains(txt, "secret=abc") || strings.Contains(txt, "<user>") || strings.Contains(txt, "`") {
		t.Fatalf("text format leaked unsanitized content:\n%s", txt)
	}

	htmlOut := FormatTopProcessesHTML(procs)
	if !strings.Contains(htmlOut, "<b>Top processes:</b><ul><li>mysqld (PID 1234, mysql) 84.2% CPU / 12.1% MEM</li>") {
		t.Fatalf("unexpected html format: %s", htmlOut)
	}
	if strings.Contains(htmlOut, "<user>") || strings.Contains(htmlOut, "secret=abc") {
		t.Fatalf("html format leaked unsanitized content: %s", htmlOut)
	}
}

type stubProcessRunner struct {
	mu    sync.Mutex
	calls int
	out   string
	err   error
}

func (r *stubProcessRunner) Run(_ context.Context, _ int64, _ string, _ int) (string, error) {
	r.mu.Lock()
	r.calls++
	out, err := r.out, r.err
	r.mu.Unlock()
	return out, err
}

func TestSSHProcessCapturer(t *testing.T) {
	runner := &stubProcessRunner{
		out: "101 app 75.0 10.0 worker --token=hide\n102 db 20.0 55.0 postgres\n",
	}
	cap := NewSSHProcessCapturer(runner)

	// Non-CPU/Memory condition is skipped without invoking runner.
	res, err := cap.CaptureTopProcesses(context.Background(), 1, ConditionDiskHigh)
	if err != nil || len(res.Processes) != 0 || runner.calls != 0 {
		t.Fatalf("disk_high capture = (%+v, %v), calls=%d", res, err, runner.calls)
	}

	// CPU high captures and sorts by CPU.
	res, err = cap.CaptureTopProcesses(context.Background(), 1, ConditionCPUHigh)
	if err != nil || len(res.Processes) != 2 || res.Processes[0].Comm != "worker" || runner.calls != 1 {
		t.Fatalf("cpu_high capture = (%+v, %v), calls=%d", res, err, runner.calls)
	}

	// Runner error propagates cleanly.
	runner.err = errors.New("ssh dial timeout")
	if _, err := cap.CaptureTopProcesses(context.Background(), 1, ConditionMemoryHigh); err == nil {
		t.Fatal("expected runner error to propagate")
	}
}

func TestNotifierChannelsIncludeTopProcessesAndKeepNonCPUUnchanged(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	thresh := 90.0
	val := 95.4
	procs := []TopProcess{
		{PID: 1234, User: "mysql", Comm: "mysqld", CPUPct: 84.2, MemPct: 12.1},
	}

	// 1. Telegram
	var tgMu sync.Mutex
	var tgTexts []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body telegramSendRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		tgMu.Lock()
		tgTexts = append(tgTexts, body.Text)
		tgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	// 2. Webhook
	var whMu sync.Mutex
	var whBodies []string
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		whMu.Lock()
		whBodies = append(whBodies, string(raw))
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// 3. ntfy
	var ntfyMu sync.Mutex
	var ntfyBodies []string
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ntfyMu.Lock()
		ntfyBodies = append(ntfyBodies, string(raw))
		ntfyMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	// 4. SMTP
	smtpSrv, pool, smtpPort := startMockSMTPServer(t, false, false, false)

	notifier := NewNotifier(NotifierOptions{
		TelegramAPIBaseURL: tgSrv.URL,
		AllowInsecureHTTP:  true,
		HTTPTimeout:        5 * time.Second,
		SMTPRootCAs:        pool,
	})

	cpuPayload := NotificationPayload{
		Event:        EventFiring,
		Severity:     SeverityCritical,
		RuleID:       1,
		RuleName:     "High CPU",
		Condition:    ConditionCPUHigh,
		Threshold:    &thresh,
		ServerID:     2,
		Server:       "db-01",
		Summary:      "CPU usage 95.4% >= 90.0%",
		Value:        &val,
		TopProcesses: procs,
		Timestamp:    now,
	}
	diskPayload := NotificationPayload{
		Event:     EventFiring,
		Severity:  SeverityWarning,
		RuleID:    2,
		RuleName:  "High Disk",
		Condition: ConditionDiskHigh,
		Threshold: &thresh,
		ServerID:  2,
		Server:    "db-01",
		Summary:   "Disk usage 95.4% >= 90.0%",
		Value:     &val,
		Timestamp: now,
	}

	tgCfg := ChannelSecretConfig{BotToken: "123456:TESTTOKEN", ChatID: "987654321"}
	whCfg := ChannelSecretConfig{URL: whSrv.URL + "/hook"}
	ntfyCfg := ChannelSecretConfig{NtfyServerURL: ntfySrv.URL, NtfyTopic: "suar-alerts", NtfyAuthMode: NtfyAuthNone}
	smtpCfg := ChannelSecretConfig{
		SMTPHost:          "127.0.0.1",
		SMTPPort:          smtpPort,
		SMTPTLSMode:       SMTPTLSNone,
		SMTPFromAddress:   "alerts@example.com",
		SMTPToAddresses:   []string{"ops@example.com"},
		SMTPSubjectPrefix: "[Suar]",
	}

	for _, payload := range []NotificationPayload{cpuPayload, diskPayload} {
		if res := notifier.Send(ctx, KindTelegram, tgCfg, payload); !res.OK {
			t.Fatalf("telegram send failed: %+v", res)
		}
		if res := notifier.Send(ctx, KindWebhook, whCfg, payload); !res.OK {
			t.Fatalf("webhook send failed: %+v", res)
		}
		if res := notifier.Send(ctx, KindNtfy, ntfyCfg, payload); !res.OK {
			t.Fatalf("ntfy send failed: %+v", res)
		}
		if res := notifier.Send(ctx, KindSMTP, smtpCfg, payload); !res.OK {
			t.Fatalf("smtp send failed: %+v", res)
		}
	}

	wantProcLine := "- mysqld (PID 1234, mysql) 84.2% CPU / 12.1% MEM"
	if !strings.Contains(tgTexts[0], "Top processes:\n"+wantProcLine) {
		t.Fatalf("telegram firing CPU text missing top processes:\n%s", tgTexts[0])
	}
	if strings.Contains(tgTexts[1], "Top processes:") {
		t.Fatalf("telegram non-CPU alert unexpectedly contained top processes:\n%s", tgTexts[1])
	}
	if !strings.Contains(ntfyBodies[0], "Top processes:\n"+wantProcLine) {
		t.Fatalf("ntfy firing CPU body missing top processes:\n%s", ntfyBodies[0])
	}
	if strings.Contains(ntfyBodies[1], "Top processes:") {
		t.Fatalf("ntfy non-CPU alert unexpectedly contained top processes:\n%s", ntfyBodies[1])
	}

	smtpSrv.mu.Lock()
	smtpMsgs := append([]string(nil), smtpSrv.receivedData...)
	smtpSrv.mu.Unlock()
	if len(smtpMsgs) != 2 {
		t.Fatalf("smtp received %d messages, want 2", len(smtpMsgs))
	}
	if !strings.Contains(smtpMsgs[0], wantProcLine) {
		t.Fatalf("smtp firing CPU message missing top processes:\n%s", smtpMsgs[0])
	}
	if strings.Contains(smtpMsgs[1], "Top processes:") {
		t.Fatalf("smtp non-CPU message unexpectedly contained top processes:\n%s", smtpMsgs[1])
	}

	var whCPU map[string]any
	if err := json.Unmarshal([]byte(whBodies[0]), &whCPU); err != nil {
		t.Fatalf("decode webhook CPU body: %v", err)
	}
	arr, ok := whCPU["top_processes"].([]any)
	if !ok || len(arr) != 1 {
		t.Fatalf("webhook CPU payload missing top_processes array: %s", whBodies[0])
	}
	if strings.Contains(whBodies[1], "top_processes") {
		t.Fatalf("webhook non-CPU payload should omit top_processes: %s", whBodies[1])
	}
}

type stubProcessCapturer struct {
	mu         sync.Mutex
	calls      int
	conds      []string
	procs      []TopProcess
	restricted bool
	err        error
	blockCh    chan struct{}
}

func (s *stubProcessCapturer) CaptureTopProcesses(ctx context.Context, _ int64, condition string) (TopProcessCaptureResult, error) {
	s.mu.Lock()
	s.calls++
	s.conds = append(s.conds, condition)
	blockCh := s.blockCh
	res := TopProcessCaptureResult{
		Processes:  s.procs,
		Restricted: s.restricted,
	}
	err := s.err
	s.mu.Unlock()

	if blockCh != nil {
		select {
		case <-blockCh:
		case <-ctx.Done():
			return TopProcessCaptureResult{}, ctx.Err()
		}
	}
	return res, err
}

func TestEvaluatorTopProcessCapturePersistenceAndDedup(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditStore := audit.NewStore(db)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }

	var whMu sync.Mutex
	var whPayloads []webhookBody
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body webhookBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		whMu.Lock()
		whPayloads = append(whPayloads, body)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	forensicsStore := forensics.NewStore(db, auditStore, clock)
	forensicsTrigger := &realEventOnlyForensics{store: forensicsStore}
	capturer := &stubProcessCapturer{
		procs: []TopProcess{
			{PID: 1234, User: "mysql", Comm: "mysqld", CPUPct: 84.2, MemPct: 12.1},
			{PID: 4321, User: "www-data", Comm: "php-fpm", CPUPct: 11.4, MemPct: 51.0},
		},
	}

	svc := NewService(ServiceOptions{
		DB:                    db,
		Vault:                 v,
		Audit:                 auditStore,
		Clock:                 clock,
		AllowInsecureHTTP:     true,
		Forensics:             forensicsTrigger,
		ProcessCapturer:       capturer,
		ProcessCaptureTimeout: 2 * time.Second,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('tp-admin', 'x', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('tp-srv', '10.61.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvID); err != nil {
		t.Fatalf("seed server: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, cpu_percent, memory_used_percent, disk_data, checked_at, updated_at)
		VALUES ($1, 'online', 95.0, 92.0, '{"primary":{"usedPercent":95.0}}', $2, $2)`, srvID, now); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}

	enabled := true
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "TP Webhook",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: whSrv.URL + "/alerts"},
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}

	cpuThresh := 85.0
	memThresh := 85.0
	diskThresh := 85.0
	for _, rc := range []struct {
		name      string
		condition string
		thresh    float64
	}{
		{"CPU Warning", ConditionCPUHigh, cpuThresh},
		{"CPU Critical", ConditionCPUHigh, cpuThresh},
		{"Memory High", ConditionMemoryHigh, memThresh},
		{"Disk High", ConditionDiskHigh, diskThresh},
	} {
		th := rc.thresh
		if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
			Name:            rc.name,
			Enabled:         &enabled,
			Severity:        SeverityCritical,
			Condition:       rc.condition,
			Threshold:       &th,
			ScopeType:       ScopeAll,
			NotifyOnResolve: &enabled,
			ChannelIDs:      []int64{ch.ID},
		}); err != nil {
			t.Fatalf("create rule %s: %v", rc.name, err)
		}
	}

	// Cycle 1: fires 2 CPU rules (deduped to 1 CPU capture), 1 Memory rule (1 Memory capture), 1 Disk rule (0 captures).
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer fire: %v", err)
	}

	capturer.mu.Lock()
	gotCalls := capturer.calls
	capturer.mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("ProcessCapturer called %d times, want 2 (1 deduped cpu_high + 1 memory_high, 0 disk_high)", gotCalls)
	}

	// Verify alert_states persisted top_processes on CPU & Memory only, with proper sort order.
	ov, err := svc.Overview(ctx)
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	for _, item := range ov.Firing {
		switch item.Condition {
		case ConditionCPUHigh:
			if len(item.TopProcesses) != 2 || item.TopProcesses[0].Comm != "mysqld" {
				t.Fatalf("CPU state top_processes = %+v", item.TopProcesses)
			}
		case ConditionMemoryHigh:
			if len(item.TopProcesses) != 2 || item.TopProcesses[0].Comm != "php-fpm" {
				t.Fatalf("Memory state top_processes = %+v", item.TopProcesses)
			}
		case ConditionDiskHigh:
			if len(item.TopProcesses) != 0 {
				t.Fatalf("Disk state unexpectedly has top_processes: %+v", item.TopProcesses)
			}
		}
	}

	// Verify alert_deliveries persisted top_processes.
	delPage, err := svc.ListDeliveries(ctx, DeliveryQuery{Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("ListDeliveries: %v", err)
	}
	if len(delPage.Items) != 4 {
		t.Fatalf("got %d deliveries, want 4", len(delPage.Items))
	}
	withProcs := 0
	for _, d := range delPage.Items {
		if len(d.TopProcesses) > 0 {
			withProcs++
		}
	}
	if withProcs != 3 {
		t.Fatalf("deliveries with top_processes = %d, want 3 (2 CPU + 1 Mem)", withProcs)
	}

	// Verify forensics alert_events persisted top_processes and ListEvents/GetEvent decode them.
	events, err := forensicsStore.ListEvents(ctx, nil, 10)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(events) != 4 {
		t.Fatalf("got %d alert events, want 4", len(events))
	}
	for _, ev := range events {
		single, err := forensicsStore.GetEvent(ctx, ev.ID)
		if err != nil {
			t.Fatalf("GetEvent(%d): %v", ev.ID, err)
		}
		if ev.Condition == ConditionDiskHigh {
			if len(single.TopProcesses) != 0 {
				t.Fatalf("disk alert event should not have top_processes: %+v", single.TopProcesses)
			}
		} else {
			if len(single.TopProcesses) != 2 {
				t.Fatalf("%s alert event missing top_processes: %+v", ev.Condition, single.TopProcesses)
			}
		}
	}

	// Cycle 2: recovery -> ProcessCapturer must NOT be called, and alert_states.top_processes cleared.
	if _, err := db.ExecContext(ctx, `
		UPDATE server_monitoring_snapshots
		SET cpu_percent = 10.0, memory_used_percent = 20.0, disk_data = '{"primary":{"usedPercent":25.0}}'
		WHERE server_id = $1`, srvID); err != nil {
		t.Fatalf("update snapshot ok: %v", err)
	}
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer resolve: %v", err)
	}

	capturer.mu.Lock()
	afterResolveCalls := capturer.calls
	capturer.mu.Unlock()
	if afterResolveCalls != 2 {
		t.Fatalf("ProcessCapturer must not be called on resolve: calls=%d, want 2", afterResolveCalls)
	}

	var remainingNonNull int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_states WHERE top_processes IS NOT NULL`).Scan(&remainingNonNull); err != nil {
		t.Fatalf("query alert_states: %v", err)
	}
	if remainingNonNull != 0 {
		t.Fatalf("expected alert_states.top_processes cleared on resolve, found %d non-null rows", remainingNonNull)
	}

	// Verify resolved webhook notifications did NOT attach top_processes.
	whMu.Lock()
	resolvedWithProcs := 0
	for _, b := range whPayloads {
		if b.Event == EventResolved && len(b.TopProcesses) > 0 {
			resolvedWithProcs++
		}
	}
	whMu.Unlock()
	if resolvedWithProcs != 0 {
		t.Fatalf("resolved webhooks unexpectedly included top_processes (%d)", resolvedWithProcs)
	}
}

func TestEvaluatorTopProcessTimeoutAndErrorFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capturer *stubProcessCapturer
	}{
		{
			name: "error_fallback",
			capturer: &stubProcessCapturer{
				err: errors.New("host overloaded"),
			},
		},
		{
			name: "timeout_fallback",
			capturer: &stubProcessCapturer{
				blockCh: make(chan struct{}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.capturer.blockCh != nil {
				t.Cleanup(func() { close(tc.capturer.blockCh) })
			}
			ctx := context.Background()
			db := database.OpenTestDB(t)
			v := newTestVault(t)
			auditStore := audit.NewStore(db)
			now := time.Now().UTC().Truncate(time.Second)
			clock := func() time.Time { return now }

			var delivered atomic.Int32
			whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				delivered.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer whSrv.Close()

			svc := NewService(ServiceOptions{
				DB:                    db,
				Vault:                 v,
				Audit:                 auditStore,
				Clock:                 clock,
				AllowInsecureHTTP:     true,
				ProcessCapturer:       tc.capturer,
				ProcessCaptureTimeout: 40 * time.Millisecond,
			})

			var userID, srvID int64
			if err := db.QueryRowContext(ctx, `
				INSERT INTO users (username, password_hash, role, created_at, updated_at)
				VALUES ('fb-admin', 'x', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
				t.Fatalf("seed user: %v", err)
			}
			if err := db.QueryRowContext(ctx, `
				INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
				VALUES ('fb-srv', '10.62.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvID); err != nil {
				t.Fatalf("seed server: %v", err)
			}
			if _, err := db.ExecContext(ctx, `
				INSERT INTO server_monitoring_snapshots (server_id, operational_status, cpu_percent, checked_at, updated_at)
				VALUES ($1, 'online', 97.5, $2, $2)`, srvID, now); err != nil {
				t.Fatalf("seed snapshot: %v", err)
			}

			enabled := true
			ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
				Name:    "Fallback Hook",
				Kind:    KindWebhook,
				Enabled: &enabled,
				Webhook: &WebhookChannelInput{URL: whSrv.URL + "/hook"},
			})
			if err != nil {
				t.Fatalf("create channel: %v", err)
			}
			th := 90.0
			if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
				Name:       "High CPU Fallback",
				Enabled:    &enabled,
				Severity:   SeverityCritical,
				Condition:  ConditionCPUHigh,
				Threshold:  &th,
				ScopeType:  ScopeAll,
				ChannelIDs: []int64{ch.ID},
			}); err != nil {
				t.Fatalf("create rule: %v", err)
			}

			start := time.Now()
			if err := svc.EvaluateServer(ctx, srvID); err != nil {
				t.Fatalf("EvaluateServer: %v", err)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("EvaluateServer blocked too long on fallback: %v", elapsed)
			}
			if delivered.Load() != 1 {
				t.Fatalf("expected alert to dispatch despite capture failure, deliveries=%d", delivered.Load())
			}

			ov, err := svc.Overview(ctx)
			if err != nil {
				t.Fatalf("Overview: %v", err)
			}
			if len(ov.Firing) != 1 || len(ov.Firing[0].TopProcesses) != 0 {
				t.Fatalf("expected firing alert without top_processes, got %+v", ov.Firing)
			}
		})
	}
}

type realEventOnlyForensics struct {
	store *forensics.Store
}

func (r *realEventOnlyForensics) RecordEventAndTrigger(ctx context.Context, ruleID *int64, ruleName, condition, severity string, serverID int64, serverName, summary string, firedAt time.Time) (int64, error) {
	return r.store.CreateEvent(ctx, ruleID, ruleName, condition, severity, serverID, serverName, summary, firedAt)
}

func (r *realEventOnlyForensics) ResolveOpenEvents(ctx context.Context, ruleID, serverID int64, resolvedAt time.Time) error {
	return r.store.ResolveOpenEvents(ctx, ruleID, serverID, resolvedAt)
}

func TestEvaluatorTopProcessesRestrictedPersistenceAndNotification(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditStore := audit.NewStore(db)
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }

	var whMu sync.Mutex
	var whPayloads []webhookBody
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body webhookBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		whMu.Lock()
		whPayloads = append(whPayloads, body)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	var tgMu sync.Mutex
	var tgTexts []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body telegramSendRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		tgMu.Lock()
		tgTexts = append(tgTexts, body.Text)
		tgMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	forensicsStore := forensics.NewStore(db, auditStore, clock)
	capturer := &stubProcessCapturer{
		procs:      nil,
		restricted: true,
	}

	svc := NewService(ServiceOptions{
		DB:                    db,
		Vault:                 v,
		Audit:                 auditStore,
		Clock:                 clock,
		TelegramAPIBaseURL:    tgSrv.URL,
		AllowInsecureHTTP:     true,
		Forensics:             &realEventOnlyForensics{store: forensicsStore},
		ProcessCapturer:       capturer,
		ProcessCaptureTimeout: 2 * time.Second,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('hp-admin', 'x', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('hp-srv', '10.63.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvID); err != nil {
		t.Fatalf("seed server: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, cpu_percent, checked_at, updated_at)
		VALUES ($1, 'online', 96.0, $2, $2)`, srvID, now); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}

	enabled := true
	whCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "HP Webhook",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: whSrv.URL + "/hook"},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	tgCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:     "HP Telegram",
		Kind:     KindTelegram,
		Enabled:  &enabled,
		Telegram: &TelegramChannelInput{BotToken: "123456:TESTTOKEN", ChatID: "987654321"},
	})
	if err != nil {
		t.Fatalf("create telegram: %v", err)
	}
	th := 90.0
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "HP CPU",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionCPUHigh,
		Threshold:       &th,
		ScopeType:       ScopeAll,
		NotifyOnResolve: &enabled,
		ChannelIDs:      []int64{whCh.ID, tgCh.ID},
	}); err != nil {
		t.Fatalf("create rule: %v", err)
	}

	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer fire: %v", err)
	}

	ov, err := svc.Overview(ctx)
	if err != nil || len(ov.Firing) != 1 {
		t.Fatalf("Overview = (%+v, %v)", ov, err)
	}
	if !ov.Firing[0].TopProcessesRestricted || len(ov.Firing[0].TopProcesses) != 0 {
		t.Fatalf("state expected restricted=true procs=empty, got %+v", ov.Firing[0])
	}

	delPage, err := svc.ListDeliveries(ctx, DeliveryQuery{Page: 1, PageSize: 10})
	if err != nil || len(delPage.Items) != 2 {
		t.Fatalf("ListDeliveries = (%+v, %v)", delPage, err)
	}
	for _, d := range delPage.Items {
		if !d.TopProcessesRestricted {
			t.Fatalf("delivery %d expected TopProcessesRestricted=true", d.ID)
		}
	}

	events, err := forensicsStore.ListEvents(ctx, nil, 10)
	if err != nil || len(events) != 1 || !events[0].TopProcessesRestricted {
		t.Fatalf("alert_events expected TopProcessesRestricted=true, got %+v err=%v", events, err)
	}

	whMu.Lock()
	if len(whPayloads) != 1 || !whPayloads[0].TopProcessesRestricted || len(whPayloads[0].TopProcesses) != 0 {
		whMu.Unlock()
		t.Fatalf("webhook payload expected top_processes_restricted=true with empty procs: %+v", whPayloads)
	}
	whMu.Unlock()

	tgMu.Lock()
	if len(tgTexts) != 1 || !strings.Contains(tgTexts[0], "Top processes: unavailable (monitoring user restricted by /proc hidepid or CageFS)") {
		tgMu.Unlock()
		t.Fatalf("telegram text missing hidepid note:\n%v", tgTexts)
	}
	tgMu.Unlock()

	// Resolve clears top_processes_restricted on alert_states.
	if _, err := db.ExecContext(ctx, `UPDATE server_monitoring_snapshots SET cpu_percent = 10.0 WHERE server_id = $1`, srvID); err != nil {
		t.Fatalf("update snapshot ok: %v", err)
	}
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer resolve: %v", err)
	}
	var stillRestricted int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_states WHERE top_processes_restricted = TRUE`).Scan(&stillRestricted); err != nil || stillRestricted != 0 {
		t.Fatalf("expected top_processes_restricted cleared on resolve, count=%d err=%v", stillRestricted, err)
	}
}
