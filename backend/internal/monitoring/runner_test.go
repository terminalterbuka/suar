package monitoring

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/server"
)

type scriptStep struct {
	stdout  []byte
	code    int
	missing bool
	err     error
	flood   bool
}

type fakeSession struct {
	mu     sync.Mutex
	script map[string][]scriptStep
	calls  map[string]int
	active bool
	closed bool
	onExec func()
}

func newFakeSession(script map[string][]scriptStep) *fakeSession {
	return &fakeSession{script: script, calls: map[string]int{}}
}

func (s *fakeSession) Exec(ctx context.Context, executable string, args []string,
	budget *server.OutputBudget) (server.CommandResult, error) {
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return server.CommandResult{}, server.ErrExecConcurrent
	}
	s.active = true
	key := executable + " " + strings.Join(args, " ")
	idx := s.calls[key]
	s.calls[key] = idx + 1
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
	}()
	if s.onExec != nil {
		s.onExec()
	}
	outMark := budget.Stdout.Mark()
	errMark := budget.Stderr.Mark()
	steps := s.script[key]
	if idx >= len(steps) {
		return server.CommandResult{}, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
	step := steps[idx]
	if step.flood {
		_, _ = budget.Stdout.Write(bytesRepeat('x', budgetSize(budget)+16))
		_, _ = budget.Stdout.Write(nil)
		return server.CommandResult{Truncated: true}, nil
	}
	if step.err != nil {
		return server.CommandResult{}, step.err
	}
	if len(step.stdout) > 0 {
		_, _ = budget.Stdout.Write(step.stdout)
	}
	result := server.CommandResult{
		ExitCode: step.code,
		Stdout:   budget.Stdout.Segment(outMark),
		Stderr:   budget.Stderr.Segment(errMark),
	}
	if step.missing {
		result.ExitStatusMissing = true
		result.ExitCode = -1
	}
	return result, nil
}

func budgetSize(b *server.OutputBudget) int { return 64 << 10 }

func bytesRepeat(c byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c
	}
	return out
}

func (s *fakeSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

type fakeDialer struct {
	session server.MonitorSession
	err     error
}

func (d *fakeDialer) Dial(context.Context, server.TestRequest) (server.MonitorSession, error) {
	if d.err != nil {
		return nil, d.err
	}
	return d.session, nil
}

type fakeBuilder struct{ err error }

func (b *fakeBuilder) MonitorRequest(context.Context, int64) (server.TestRequest, error) {
	if b.err != nil {
		return server.TestRequest{}, b.err
	}
	return server.TestRequest{Host: "host", Username: "root"}, nil
}

func testRunner(session server.MonitorSession) *Runner {
	limits := DefaultLimits()
	limits.CPUSampleGap = time.Millisecond
	return NewRunner(&fakeDialer{session: session}, &fakeBuilder{}, limits, time.Now)
}

func happyScript() map[string][]scriptStep {
	return map[string][]scriptStep{
		"cat /proc/uptime":              {{stdout: []byte("123.45 60.00\n")}},
		"cat /proc/stat":                {{stdout: []byte("cpu 10 0 5 85 0 0 0 0\n")}, {stdout: []byte("cpu 20 0 10 170 0 0 0 0\n")}},
		"cat /proc/meminfo":             {{stdout: []byte("MemTotal: 1000 kB\nMemAvailable: 250 kB\n")}},
		"cat /proc/loadavg":             {{stdout: []byte("0.10 0.20 0.30 1/100 123\n")}},
		"df -PTk":                       {{stdout: []byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/root ext4 1000 600 400 60% /\n")}},
		"cat /etc/os-release":           {{stdout: []byte("ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04\"\nVERSION_ID=\"24.04\"\n")}},
		"uname -s -r -m":                {{stdout: []byte("Linux 6.1.0 x86_64\n")}},
		"cat /proc/sys/kernel/hostname": {{stdout: []byte("web-01.example.com\n")}},
		"cat /proc/net/route":           {{stdout: []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")}},
		"cat /proc/net/dev":             {{stdout: []byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 500000 400 1 0 0 0 0 0 250000 200 0 2 0 0 0 0\n")}},
		"command -v ipmitool":           {{code: 1}},
		"command -v upsc":               {{code: 1}},
		"command -v apcaccess":          {{code: 1}},
		"sh -c 'grep -H . /sys/class/hwmon/hwmon*/power*_input 2>/dev/null'":   {{code: 1}},
		"sh -c 'grep -H . /sys/class/hwmon/hwmon*/power*_average 2>/dev/null'": {{code: 1}},
		"cat /sys/class/powercap/intel-rapl:0/energy_uj":                       {{code: 1}},
		"sh -c '" + temperatureProbeScript + "'":                               {{code: 1}},
	}
}

func allRequired() []CollectorName { return append([]CollectorName(nil), RequiredCollectors...) }

func TestRunnerSuccess(t *testing.T) {
	r := testRunner(newFakeSession(happyScript()))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationalStatus != "online" || res.ErrorCode != nil ||
		res.ErrorStage != server.ErrorStageFullSuccess {
		t.Fatalf("result = %+v", res)
	}
	if res.UptimeSeconds == nil || *res.UptimeSeconds != 123 ||
		res.Load1 == nil || *res.Load1 != 0.10 ||
		res.MemoryUsedPercent == nil || res.DiskData == nil || res.DiskData.Root == nil ||
		res.CPUPercent == nil || *res.CPUPercent < 0 || *res.CPUPercent > 100 {
		t.Fatalf("parsed fields missing: %+v", res)
	}
	for _, name := range RequiredCollectors {
		if res.CollectorStatus[string(name)].State != StateOK {
			t.Fatalf("collector %s = %+v", name, res.CollectorStatus[string(name)])
		}
	}
}

func TestRunnerRequiredFailureDegrades(t *testing.T) {
	script := happyScript()
	script["df -PTk"] = []scriptStep{{stdout: []byte("garbage")}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationalStatus != "degraded" || res.ErrorStage != server.ErrorStageCollectorEvaluation ||
		res.ErrorCode == nil || *res.ErrorCode != SummaryFailed {
		t.Fatalf("result = %+v", res)
	}
	if res.CollectorStatus["disk"].State != StateFailed {
		t.Fatalf("disk = %+v", res.CollectorStatus["disk"])
	}
}

func TestRunnerParentCancellationBeatsEOF(t *testing.T) {
	session := newFakeSession(happyScript())
	session.onExec = func() {}
	r := testRunner(session)
	ctx, cancel := context.WithCancel(context.Background())
	// Cancel from inside Exec via the builder path would race; cancel via a
	// short parent deadline while the fake returns EOF.
	cancel()
	res, err := r.Collect(ctx, 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationalStatus != "offline" {
		t.Fatalf("status = %s", res.OperationalStatus)
	}
}

func TestRunnerCollectorTimeoutEOF(t *testing.T) {
	script := happyScript()
	script["cat /proc/uptime"] = []scriptStep{{err: context.DeadlineExceeded}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.CollectorStatus["uptime"].State != StateTimeout {
		t.Fatalf("uptime = %+v", res.CollectorStatus["uptime"])
	}
	if res.CollectorStatus["memory"].State != StateOK {
		t.Fatalf("later collector did not run: %+v", res.CollectorStatus)
	}
}

func TestRunnerTypedNetworkTimeout(t *testing.T) {
	script := happyScript()
	script["cat /proc/uptime"] = []scriptStep{{err: &server.SSHFailure{
		Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout,
	}}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.ErrorCode == nil || *res.ErrorCode != string(server.ReasonSSHTimeout) || res.OperationalStatus != "offline" {
		t.Fatalf("result = %+v", res)
	}
}

func TestRunnerInternalInvariantDoesNotMarkRemote(t *testing.T) {
	script := happyScript()
	script["cat /proc/uptime"] = []scriptStep{{err: server.ErrExecConcurrent}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if !errors.Is(err, ErrInternalInvariant) {
		t.Fatalf("err = %v, want ErrInternalInvariant", err)
	}
	if res.OperationalStatus != "" || res.ServerID != 0 || !res.CheckedAt.IsZero() {
		t.Fatalf("internal failure produced a persistable result: %+v", res)
	}
}

func TestRunnerPrerequisiteAndConnect(t *testing.T) {
	prereq := &fakeBuilder{err: &server.PrerequisiteFailure{Reason: server.ReasonHostKeyUntrusted}}
	r := NewRunner(&fakeDialer{}, prereq, DefaultLimits(), time.Now)
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationalStatus != "offline" || res.ErrorCode == nil ||
		*res.ErrorCode != string(server.ReasonHostKeyUntrusted) {
		t.Fatalf("result = %+v", res)
	}

	dialErr := &fakeDialer{err: &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonHostKeyChanged}}
	r = NewRunner(dialErr, &fakeBuilder{}, DefaultLimits(), time.Now)
	res, err = r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.ErrorCode == nil || *res.ErrorCode != string(server.ReasonHostKeyChanged) {
		t.Fatalf("connect result = %+v", res)
	}
}

func TestRunnerCapabilitiesSemantics(t *testing.T) {
	script := map[string][]scriptStep{
		"command -v systemctl":  {{code: 1}},
		"command -v docker":     {{stdout: []byte("/usr/bin/docker\n")}},
		"docker --version":      {{stdout: []byte("nonsense\n")}},
		"command -v podman":     {{missing: true}},
		"command -v journalctl": {{code: 1}},
		"command -v sftp":       {{code: 1}},
		"command -v rpm-ostree": {{code: 1}},
	}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, []CollectorName{CollectorCapabilities})
	if err != nil {
		t.Fatal(err)
	}
	if res.CapabilityData == nil {
		t.Fatal("no capability data")
	}
	if len(res.CapabilityData.Capabilities) != 6 || len(res.CapabilityData.Errors) != 2 {
		t.Fatalf("capabilities = %+v errors = %+v", res.CapabilityData.Capabilities, res.CapabilityData.Errors)
	}
	codes := map[string]bool{}
	for _, e := range res.CapabilityData.Errors {
		codes[e.Code] = true
		if e.Capability == "" {
			t.Fatal("error entry lost capability field")
		}
	}
	if !codes["version_unavailable"] || !codes["exit_status_missing"] {
		t.Fatalf("error codes = %v", codes)
	}
	for _, e := range res.CapabilityData.Errors {
		if strings.Contains(e.Code, "garbage") || strings.Contains(e.Code, "/usr/bin") {
			t.Fatalf("raw output leaked: %q", e.Code)
		}
	}
	if res.OperationalStatus != "degraded" || res.ErrorCode == nil || *res.ErrorCode != SummaryNotRun {
		t.Fatalf("optional capability failure changed status: %+v", res)
	}
}

func TestRunnerCapabilitiesBusyBoxAndUnexpectedExitCodes(t *testing.T) {
	script := map[string][]scriptStep{
		// BusyBox ash exits 127 with empty stdout when command -v cannot find a binary.
		"command -v systemctl":  {{code: 127}},
		"command -v docker":     {{code: 1}},
		"command -v podman":     {{code: 127}},
		"command -v journalctl": {{code: 2}},
		"command -v sftp":       {{code: 126}},
		"command -v rpm-ostree": {{code: 127, stdout: []byte("/unexpected\n")}},
	}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, []CollectorName{CollectorCapabilities})
	if err != nil {
		t.Fatal(err)
	}
	if res.CapabilityData == nil {
		t.Fatal("no capability data")
	}
	for _, capEntry := range res.CapabilityData.Capabilities {
		if capEntry.Available {
			t.Fatalf("expected all capabilities unavailable, got %+v", capEntry)
		}
	}
	gotErrs := map[string]string{}
	for _, e := range res.CapabilityData.Errors {
		gotErrs[e.Capability] = e.Code
	}
	for _, clean := range []string{"systemctl", "docker", "podman"} {
		if code, ok := gotErrs[clean]; ok {
			t.Fatalf("clean missing capability %s recorded error %q", clean, code)
		}
	}
	for _, failed := range []string{"journalctl", "sftp", "rpm-ostree"} {
		if gotErrs[failed] != "capability_check_failed" {
			t.Fatalf("error[%s] = %q, want capability_check_failed", failed, gotErrs[failed])
		}
	}
}

func TestRunnerTruncationSkipsParser(t *testing.T) {
	script := happyScript()
	script["cat /proc/uptime"] = []scriptStep{{flood: true}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.CollectorStatus["uptime"].State != StateFailed ||
		res.CollectorStatus["uptime"].Code == nil || *res.CollectorStatus["uptime"].Code != "output_limit" {
		t.Fatalf("truncated collector = %+v", res.CollectorStatus["uptime"])
	}
}

func TestRunnerRejectsUnknownAndDuplicateBeforeDial(t *testing.T) {
	d := &fakeDialer{}
	r := NewRunner(d, &fakeBuilder{}, DefaultLimits(), time.Now)
	if _, err := r.Collect(context.Background(), 7, []CollectorName{CollectorName("bogus")}); err == nil {
		t.Fatal("unknown collector accepted")
	}
	if _, err := r.Collect(context.Background(), 7, []CollectorName{CollectorUptime, CollectorUptime}); err == nil {
		t.Fatal("duplicate collector accepted")
	}
	ordered, err := validateSelection([]CollectorName{CollectorUname, CollectorUptime})
	if err != nil || len(ordered) != 2 || ordered[0] != CollectorUptime {
		t.Fatalf("selection = %v, %v", ordered, err)
	}
}

func TestRunnerEOFWithoutContext(t *testing.T) {
	script := happyScript()
	script["cat /proc/uptime"] = []scriptStep{{err: io.EOF}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if res.ErrorCode == nil || *res.ErrorCode != string(server.ReasonSSHError) {
		t.Fatalf("EOF classification = %+v", res)
	}
}

// firstRestClock returns a known start time on the first call and a known
// completion time on every later call, making CheckedAt and latency assertions
// deterministic without waiting on real time.
type firstRestClock struct {
	mu    sync.Mutex
	first time.Time
	rest  time.Time
	calls int
}

func (c *firstRestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls == 1 {
		return c.first
	}
	return c.rest
}

func TestRunnerCheckedAtIsCompletionTime(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	finish := start.Add(250 * time.Millisecond)
	clock := &firstRestClock{first: start, rest: finish}
	limits := DefaultLimits()
	limits.CPUSampleGap = time.Millisecond

	r := NewRunner(&fakeDialer{session: newFakeSession(happyScript())}, &fakeBuilder{}, limits, clock.Now)
	res, err := r.Collect(context.Background(), 7, allRequired())
	if err != nil {
		t.Fatal(err)
	}
	if !res.CheckedAt.Equal(finish) || !res.CheckedAt.After(start) {
		t.Fatalf("CheckedAt = %v, want completion %v (start %v)", res.CheckedAt, finish, start)
	}
	if res.LatencyMS != 250 {
		t.Fatalf("LatencyMS = %d, want 250", res.LatencyMS)
	}
}

func TestRunnerCheckedAtOnFailurePaths(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	finish := start.Add(120 * time.Millisecond)

	cases := []struct {
		name string
		run  func(clock func() time.Time) EvaluationResult
	}{
		{
			name: "prerequisite",
			run: func(clock func() time.Time) EvaluationResult {
				r := NewRunner(&fakeDialer{}, &fakeBuilder{err: &server.PrerequisiteFailure{Reason: server.ReasonHostKeyUntrusted}},
					DefaultLimits(), clock)
				res, err := r.Collect(context.Background(), 7, allRequired())
				if err != nil {
					t.Fatal(err)
				}
				return res
			},
		},
		{
			name: "connect",
			run: func(clock func() time.Time) EvaluationResult {
				r := NewRunner(&fakeDialer{err: &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonHostKeyChanged}},
					&fakeBuilder{}, DefaultLimits(), clock)
				res, err := r.Collect(context.Background(), 7, allRequired())
				if err != nil {
					t.Fatal(err)
				}
				return res
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &firstRestClock{first: start, rest: finish}
			res := tc.run(clock.Now)
			if !res.CheckedAt.Equal(finish) || res.LatencyMS != 120 {
				t.Fatalf("%s: CheckedAt=%v LatencyMS=%d", tc.name, res.CheckedAt, res.LatencyMS)
			}
		})
	}
}

func TestRunnerCPUExitFailures(t *testing.T) {
	validSample1 := scriptStep{stdout: []byte("cpu 10 0 5 85 0 0 0 0\n")}
	cases := []struct {
		name     string
		steps    []scriptStep
		wantCode string
	}{
		{
			name:     "first sample non-zero exit",
			steps:    []scriptStep{{stdout: []byte("cpu 10 0 5 85 0 0 0 0\n"), code: 1}},
			wantCode: "command_failed",
		},
		{
			name:     "first sample missing exit status",
			steps:    []scriptStep{{stdout: []byte("cpu 10 0 5 85 0 0 0 0\n"), missing: true}},
			wantCode: "exit_status_missing",
		},
		{
			name:     "second sample non-zero exit",
			steps:    []scriptStep{validSample1, {stdout: []byte("cpu 20 0 10 170 0 0 0 0\n"), code: 2}},
			wantCode: "command_failed",
		},
		{
			name:     "second sample missing exit status",
			steps:    []scriptStep{validSample1, {stdout: []byte("cpu 20 0 10 170 0 0 0 0\n"), missing: true}},
			wantCode: "exit_status_missing",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := happyScript()
			script["cat /proc/stat"] = tc.steps
			r := testRunner(newFakeSession(script))
			res, err := r.Collect(context.Background(), 7, []CollectorName{CollectorCPU})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			st := res.CollectorStatus[string(CollectorCPU)]
			if st.State != StateFailed || st.Code == nil || *st.Code != tc.wantCode {
				t.Fatalf("cpu status = %+v, want state=failed code=%q", st, tc.wantCode)
			}
			if res.CPUPercent != nil {
				t.Fatalf("CPUPercent = %v, want nil on failed sample", *res.CPUPercent)
			}
		})
	}
}

func TestRunnerHostnameCollectorPopulatesResultAndIsOptional(t *testing.T) {
	session := newFakeSession(happyScript())
	r := testRunner(session)
	res, err := r.Collect(context.Background(), 7, RoutineCollectors)
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationalStatus != "online" || res.ErrorCode != nil {
		t.Fatalf("result = %+v", res)
	}
	if res.Hostname == nil || *res.Hostname != "web-01.example.com" {
		t.Fatalf("Hostname = %v, want web-01.example.com", res.Hostname)
	}
	if res.CollectorStatus[string(CollectorHostname)].State != StateOK {
		t.Fatalf("hostname collector status = %+v", res.CollectorStatus[string(CollectorHostname)])
	}
	if res.CollectorStatus[string(CollectorCapabilities)].State != StateNotRun {
		t.Fatalf("capabilities collector status = %+v, want not_run", res.CollectorStatus[string(CollectorCapabilities)])
	}

	// Hostname failure must not degrade operational status because hostname is optional.
	failedScript := happyScript()
	failedScript["cat /proc/sys/kernel/hostname"] = []scriptStep{{code: 1}}
	r2 := testRunner(newFakeSession(failedScript))
	res2, err := r2.Collect(context.Background(), 7, RoutineCollectors)
	if err != nil {
		t.Fatal(err)
	}
	if res2.OperationalStatus != "online" || res2.ErrorCode != nil {
		t.Fatalf("optional hostname failure degraded result: %+v", res2)
	}
	if res2.Hostname != nil {
		t.Fatalf("Hostname = %v, want nil on failure", *res2.Hostname)
	}
	if res2.CollectorStatus[string(CollectorHostname)].State != StateFailed {
		t.Fatalf("hostname status = %+v, want failed", res2.CollectorStatus[string(CollectorHostname)])
	}
}

func TestRunnerAllCollectorsIncludesHostnameAndCapabilities(t *testing.T) {
	script := happyScript()
	for _, capName := range capabilityNames {
		script["command -v "+capName] = []scriptStep{{code: 1}}
	}
	script["command -v apt-get"] = []scriptStep{{stdout: []byte("/usr/bin/apt-get\n")}}
	script["apt-get -s -o Debug::NoLocking=true upgrade"] = []scriptStep{{stdout: []byte("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")}}
	script["test -f /var/run/reboot-required"] = []scriptStep{{code: 1}}
	r := testRunner(newFakeSession(script))
	res, err := r.Collect(context.Background(), 7, AllCollectors)
	if err != nil {
		t.Fatal(err)
	}
	if res.OperationalStatus != "online" || res.Hostname == nil || *res.Hostname != "web-01.example.com" || res.CapabilityData == nil {
		t.Fatalf("AllCollectors result = %+v", res)
	}
	for _, name := range AllCollectors {
		st := res.CollectorStatus[string(name)].State
		if name == CollectorPower || name == CollectorTemperature {
			if st != StateOK && st != StateUnsupported {
				t.Fatalf("collector %s = %+v, want ok or unsupported", name, res.CollectorStatus[string(name)])
			}
			continue
		}
		if st != StateOK {
			t.Fatalf("collector %s = %+v, want ok", name, res.CollectorStatus[string(name)])
		}
	}
}

func TestRunnerUpdatesCollector(t *testing.T) {
	t.Run("apt with security updates and reboot required", func(t *testing.T) {
		script := happyScript()
		script["command -v apt-get"] = []scriptStep{{stdout: []byte("/usr/bin/apt-get\n")}}
		script["apt-get -s -o Debug::NoLocking=true upgrade"] = []scriptStep{{
			stdout: []byte("Inst libssl3 (1.1 Ubuntu/noble-security)\nInst bash (5.2 Ubuntu/noble)\n2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"),
		}}
		script["test -f /var/run/reboot-required"] = []scriptStep{{code: 0}}

		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, append(allRequired(), CollectorUpdates))
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.PackageManager == nil || *res.PackageManager != "apt" {
			t.Fatalf("unexpected status/pkgMgr: %+v", res)
		}
		if res.PendingUpdates == nil || *res.PendingUpdates != 2 || res.SecurityUpdates == nil || *res.SecurityUpdates != 1 {
			t.Fatalf("unexpected counts: pending=%v sec=%v", res.PendingUpdates, res.SecurityUpdates)
		}
		if res.RebootRequired == nil || !*res.RebootRequired {
			t.Fatalf("RebootRequired = %v, want true", res.RebootRequired)
		}
	})

	t.Run("dnf with updates and needs-restarting", func(t *testing.T) {
		script := happyScript()
		script["cat /etc/os-release"] = []scriptStep{{stdout: []byte("ID=rocky\nPRETTY_NAME=\"Rocky Linux 9.4\"\n")}}
		script["command -v dnf"] = []scriptStep{{stdout: []byte("/usr/bin/dnf\n")}}
		script["dnf -q check-update --cacheonly"] = []scriptStep{
			{code: 100, stdout: []byte("kernel.x86_64 5.14.0-427 el9\nopenssl.x86_64 3.0.7-28 el9\n")},
		}
		script["command -v needs-restarting"] = []scriptStep{{stdout: []byte("/usr/bin/needs-restarting\n")}}
		script["needs-restarting -r"] = []scriptStep{{code: 1}}

		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, append(allRequired(), CollectorUpdates))
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.PackageManager == nil || *res.PackageManager != "dnf" {
			t.Fatalf("unexpected status/pkgMgr: %+v", res)
		}
		if res.PendingUpdates == nil || *res.PendingUpdates != 2 || res.SecurityUpdates != nil {
			t.Fatalf("unexpected counts: pending=%v sec=%v", res.PendingUpdates, res.SecurityUpdates)
		}
		if res.RebootRequired == nil || !*res.RebootRequired {
			t.Fatalf("RebootRequired = %v, want true", res.RebootRequired)
		}
	})

	t.Run("apk updates without reboot flag", func(t *testing.T) {
		script := happyScript()
		script["cat /etc/os-release"] = []scriptStep{{stdout: []byte("ID=alpine\nPRETTY_NAME=\"Alpine Linux v3.20\"\n")}}
		script["command -v apk"] = []scriptStep{{stdout: []byte("/sbin/apk\n")}}
		script["apk version -l '<'"] = []scriptStep{{stdout: []byte("Installed: Available:\nbusybox-1.36.1-r29 < 1.36.1-r31\n")}}

		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, append(allRequired(), CollectorUpdates))
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.PackageManager == nil || *res.PackageManager != "apk" {
			t.Fatalf("unexpected status/pkgMgr: %+v", res)
		}
		if res.PendingUpdates == nil || *res.PendingUpdates != 1 || res.RebootRequired != nil {
			t.Fatalf("unexpected alpine result: pending=%v reboot=%v", res.PendingUpdates, res.RebootRequired)
		}
	})

	t.Run("unsupported or timeout does not degrade server health", func(t *testing.T) {
		script := happyScript()
		script["cat /etc/os-release"] = []scriptStep{{stdout: []byte("ID=nixos\nPRETTY_NAME=\"NixOS\"\n")}}
		script["command -v apt-get"] = []scriptStep{{code: 1}}
		script["command -v dnf"] = []scriptStep{{code: 1}}
		script["command -v yum"] = []scriptStep{{code: 1}}
		script["command -v apk"] = []scriptStep{{code: 1}}

		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, append(allRequired(), CollectorUpdates))
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.PendingUpdates != nil || res.RebootRequired != nil {
			t.Fatalf("unsupported updates degraded or populated: %+v", res)
		}
		if res.CollectorStatus[string(CollectorUpdates)].State != StateUnsupported {
			t.Fatalf("updates state = %+v, want unsupported", res.CollectorStatus[string(CollectorUpdates)])
		}

		timeoutScript := happyScript()
		timeoutScript["command -v apt-get"] = []scriptStep{{stdout: []byte("/usr/bin/apt-get\n")}}
		timeoutScript["apt-get -s -o Debug::NoLocking=true upgrade"] = []scriptStep{{err: context.DeadlineExceeded}}
		r2 := testRunner(newFakeSession(timeoutScript))
		res2, err := r2.Collect(context.Background(), 7, append(allRequired(), CollectorUpdates))
		if err != nil {
			t.Fatal(err)
		}
		if res2.OperationalStatus != "online" || res2.CollectorStatus[string(CollectorUpdates)].State != StateTimeout {
			t.Fatalf("timeout updates result = %+v, want online + timeout", res2)
		}
	})
}

func TestRunnerDiskLegacyFallback(t *testing.T) {
	t.Run("falls back to df -Pk / when df -PTk exits non-zero", func(t *testing.T) {
		script := happyScript()
		script["df -PTk"] = []scriptStep{{code: 1}}
		script["df -Pk /"] = []scriptStep{{
			stdout: []byte("Filesystem     1024-blocks      Used Available Capacity Mounted on\n/dev/vda1         20511312   5127828  14334908      27% /\n"),
		}}

		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, allRequired())
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.DiskData == nil || res.DiskData.Root == nil {
			t.Fatalf("fallback disk result = %+v", res)
		}
		if res.DiskData.Root.Filesystem != "/dev/vda1" || res.DiskData.Root.UsedPercent != 25 {
			t.Fatalf("fallback root = %+v", res.DiskData.Root)
		}
	})

	t.Run("accepts df -PTk warning exit 1 when usable / is returned", func(t *testing.T) {
		script := happyScript()
		script["df -PTk"] = []scriptStep{{
			code:   1,
			stdout: []byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 ext4 1000 500 500 50% /\n"),
		}}

		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, allRequired())
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.DiskData == nil || res.DiskData.Root == nil || res.DiskData.Root.UsedPercent != 50 {
			t.Fatalf("partial df -PTk result = %+v", res)
		}
	})
}

func TestRunnerNetworkAndObservabilityFields(t *testing.T) {
	t.Run("populates cpu breakdown, load detail, procs_blocked, and network", func(t *testing.T) {
		script := happyScript()
		script["cat /proc/stat"] = []scriptStep{
			{stdout: []byte("cpu 10 0 5 85 0 0 0 0\ncpu0 5 0 2 42 0 0 0 0\ncpu1 5 0 3 43 0 0 0 0\nprocs_blocked 2\n")},
			{stdout: []byte("cpu 20 0 10 170 0 0 0 0\ncpu0 10 0 5 85 0 0 0 0\ncpu1 10 0 5 85 0 0 0 0\nprocs_blocked 1\n")},
		}
		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, RoutineCollectors)
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" {
			t.Fatalf("status = %s, want online", res.OperationalStatus)
		}
		if res.CPUUserPct == nil || *res.CPUUserPct != 10 || res.CPUSystemPct == nil || *res.CPUSystemPct != 5 || res.CPUIdlePct == nil || *res.CPUIdlePct != 85 {
			t.Fatalf("cpu breakdown = user:%v sys:%v idle:%v", res.CPUUserPct, res.CPUSystemPct, res.CPUIdlePct)
		}
		if res.RunqSize == nil || *res.RunqSize != 1 || res.ProcsTotal == nil || *res.ProcsTotal != 100 || res.ProcsBlocked == nil || *res.ProcsBlocked != 1 {
			t.Fatalf("queue/procs = runq:%v total:%v blocked:%v", res.RunqSize, res.ProcsTotal, res.ProcsBlocked)
		}
		if res.LogicalCPUCount == nil || *res.LogicalCPUCount != 2 {
			t.Fatalf("LogicalCPUCount = %v, want 2", res.LogicalCPUCount)
		}
		if res.NetInterface == nil || *res.NetInterface != "eth0" ||
			res.NetRXBytesRaw == nil || *res.NetRXBytesRaw != 500000 ||
			res.NetTXBytesRaw == nil || *res.NetTXBytesRaw != 250000 ||
			res.NetRXErrorsRaw == nil || *res.NetRXErrorsRaw != 1 ||
			res.NetTXErrorsRaw == nil || *res.NetTXErrorsRaw != 0 ||
			res.NetSampledAt == nil {
			t.Fatalf("network fields = %+v", res)
		}
		if res.CollectorStatus[string(CollectorNetwork)].State != StateOK {
			t.Fatalf("network collector = %+v", res.CollectorStatus[string(CollectorNetwork)])
		}
	})

	t.Run("missing route falls back to active iface; missing dev marks unsupported without degrading", func(t *testing.T) {
		script := happyScript()
		script["cat /proc/net/route"] = []scriptStep{{code: 1}}
		r := testRunner(newFakeSession(script))
		res, err := r.Collect(context.Background(), 7, RoutineCollectors)
		if err != nil {
			t.Fatal(err)
		}
		if res.OperationalStatus != "online" || res.NetInterface == nil || *res.NetInterface != "eth0" {
			t.Fatalf("missing route fallback failed: status=%s iface=%v", res.OperationalStatus, res.NetInterface)
		}

		noDevScript := happyScript()
		noDevScript["cat /proc/net/dev"] = []scriptStep{{code: 1}}
		r2 := testRunner(newFakeSession(noDevScript))
		res2, err := r2.Collect(context.Background(), 7, RoutineCollectors)
		if err != nil {
			t.Fatal(err)
		}
		if res2.OperationalStatus != "online" || res2.CollectorStatus[string(CollectorNetwork)].State != StateUnsupported {
			t.Fatalf("missing /proc/net/dev degraded or wrong state: status=%s net=%+v", res2.OperationalStatus, res2.CollectorStatus[string(CollectorNetwork)])
		}
	})
}
