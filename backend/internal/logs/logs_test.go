package logs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/server"
)

// --- validation & command builder tests ----------------------------------

func TestValidateAndBuildCommandsInjectionMatrix(t *testing.T) {
	badTargets := []string{
		"-flag",
		"--help",
		"..",
		"../etc/passwd",
		"foo..bar",
		"unit\nrm -rf /",
		"unit\r",
		"unit;id",
		"unit|cat",
		"unit$(id)",
		"unit`id`",
		"unit with spaces",
		"unit/sub",
		strings.Repeat("a", 129),
		".hidden",
		"_leading",
	}
	for _, target := range badTargets {
		if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceJournald, Target: target, Lines: 50}, false); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("journald target %q accepted, err=%v", target, err)
		}
		if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceDocker, Target: target, Lines: 50}, false); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("docker target %q accepted, err=%v", target, err)
		}
	}

	// Container targets reject '@' and ':' while journald allows them (e.g. user@1000.service).
	if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceJournald, Target: "user@1000.service", Lines: 10}, false); err != nil {
		t.Fatalf("journald template unit rejected: %v", err)
	}
	if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceDocker, Target: "user@1000", Lines: 10}, false); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("docker allowed '@' in target: %v", err)
	}
	if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceDocker, Target: "", Lines: 10}, false); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("docker allowed empty target: %v", err)
	}

	// Priority rejected on docker/podman.
	for _, src := range []Source{SourceDocker, SourcePodman} {
		if _, err := ParseSnapshotParams(string(src), "app-1", "100", "1h", "err"); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("%s accepted priority param: %v", src, err)
		}
	}

	// Invalid lines, since, priority, source.
	badQueries := [][5]string{
		{"", "", "", "", ""},
		{"syslog", "", "", "", ""},
		{"journald", "", "0", "", ""},
		{"journald", "", "-5", "", ""},
		{"journald", "", "1001", "", ""},
		{"journald", "", "abc", "", ""},
		{"journald", "", "100", "5m", ""},
		{"journald", "", "100", "1y", ""},
		{"journald", "", "100", "", "warn"},
		{"journald", "", "100", "", "err;id"},
	}
	for _, q := range badQueries {
		if _, err := ParseSnapshotParams(q[0], q[1], q[2], q[3], q[4]); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("query %v accepted: err=%v", q, err)
		}
	}
}

func TestBuildCommandsExactTemplatesAnd7dMapping(t *testing.T) {
	jTargets, err := BuildTargetsCommand(SourceJournald)
	if err != nil || jTargets != "systemctl list-units --type=service --all --no-legend --no-pager --plain" {
		t.Fatalf("journald targets cmd = %q, err=%v", jTargets, err)
	}
	dTargets, err := BuildTargetsCommand(SourceDocker)
	if err != nil || dTargets != `docker ps -a --format '{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'` {
		t.Fatalf("docker targets cmd = %q, err=%v", dTargets, err)
	}
	pTargets, err := BuildTargetsCommand(SourcePodman)
	if err != nil || pTargets != `podman ps -a --format '{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'` {
		t.Fatalf("podman targets cmd = %q, err=%v", pTargets, err)
	}

	jSnap, err := BuildLogsCommand(SnapshotRequest{
		Source:   SourceJournald,
		Target:   "sshd.service",
		Lines:    200,
		Since:    "7d",
		Priority: "warning",
	}, false)
	if err != nil || jSnap != "journalctl --no-pager --output=short-iso -n 200 --unit=sshd.service --priority=warning --since=-7d" {
		t.Fatalf("journald snapshot cmd = %q, err=%v", jSnap, err)
	}
	jFollow, err := BuildLogsCommand(SnapshotRequest{Source: SourceJournald, Lines: 50}, true)
	if err != nil || jFollow != "journalctl --no-pager --output=short-iso -n 50 -f" {
		t.Fatalf("journald follow cmd = %q, err=%v", jFollow, err)
	}

	dSnap, err := BuildLogsCommand(SnapshotRequest{
		Source: SourceDocker,
		Target: "web_01.prod",
		Lines:  100,
		Since:  "7d",
	}, false)
	if err != nil || dSnap != "docker logs --tail 100 --timestamps --since=168h web_01.prod" {
		t.Fatalf("docker 7d snapshot cmd = %q, err=%v", dSnap, err)
	}

	pFollow, err := BuildLogsCommand(SnapshotRequest{
		Source: SourcePodman,
		Target: "db-1",
		Lines:  200,
		Since:  "15m",
	}, true)
	if err != nil || pFollow != "podman logs --tail 200 --timestamps --since=15m -f db-1" {
		t.Fatalf("podman follow cmd = %q, err=%v", pFollow, err)
	}

	// 14d & 30d presets.
	d14, err := BuildLogsCommand(SnapshotRequest{Source: SourceDocker, Target: "web", Lines: 10, Since: "14d"}, false)
	if err != nil || d14 != "docker logs --tail 10 --timestamps --since=336h web" {
		t.Fatalf("docker 14d cmd = %q, err=%v", d14, err)
	}
	p30, err := BuildLogsCommand(SnapshotRequest{Source: SourcePodman, Target: "web", Lines: 10, Since: "30d"}, false)
	if err != nil || p30 != "podman logs --tail 10 --timestamps --since=720h web" {
		t.Fatalf("podman 30d cmd = %q, err=%v", p30, err)
	}
	j30, err := BuildLogsCommand(SnapshotRequest{Source: SourceJournald, Lines: 10, Since: "30d"}, false)
	if err != nil || j30 != "journalctl --no-pager --output=short-iso -n 10 --since=-30d" {
		t.Fatalf("journald 30d cmd = %q, err=%v", j30, err)
	}
}

func TestAbsoluteTimestampsAndExtendedParams(t *testing.T) {
	validTimestamps := []struct {
		raw  string
		want string
	}{
		{"2026-12-10T15:04:05Z", "2026-12-10 15:04:05 UTC"},
		{"2026-12-10T15:04:05.123456Z", "2026-12-10 15:04:05 UTC"},
		{"2026-12-10T15:04:05+02:00", "2026-12-10 13:04:05 UTC"},
		{"2026-12-10", "2026-12-10 00:00:00 UTC"},
		{"2026-12-10T15:04", "2026-12-10 15:04:00 UTC"},
		{"2026-12-10T15:04:05", "2026-12-10 15:04:05 UTC"},
		{"2026-12-10 15:04:05", "2026-12-10 15:04:05 UTC"},
	}
	for _, tc := range validTimestamps {
		parsed, err := parseLogTimestamp(tc.raw)
		if err != nil {
			t.Fatalf("parseLogTimestamp(%q) failed: %v", tc.raw, err)
		}
		if got := formatLogTimestamp(parsed); got != tc.want {
			t.Fatalf("formatLogTimestamp(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	badTimestamps := []string{
		"",
		"-1h",
		"2026-12-10;id",
		"2026-12-10' OR '1'='1",
		`2026-12-10"foo"`,
		"2026-12-10\nid",
		"2026-12-10$(id)",
		"2026-12-10`id`",
		"not-a-timestamp",
	}
	for _, raw := range badTimestamps {
		if _, err := parseLogTimestamp(raw); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("bad timestamp %q accepted, err=%v", raw, err)
		}
	}

	cmd, err := BuildLogsCommand(SnapshotRequest{
		Source: SourceJournald,
		Target: "sshd.service",
		Lines:  100,
		Since:  "2026-12-10T10:00:00+02:00",
		Until:  "2026-12-10T12:00:00Z",
	}, false)
	if err != nil {
		t.Fatalf("journald abs range cmd: %v", err)
	}
	want := "journalctl --no-pager --output=short-iso -n 100 --unit=sshd.service --since='2026-12-10 08:00:00 UTC' --until='2026-12-10 12:00:00 UTC'"
	if cmd != want {
		t.Fatalf("cmd = %q, want %q", cmd, want)
	}

	// since > until rejected.
	if _, err := ParseSnapshotParamsExtended("journald", "", "50", "2026-12-11T00:00:00Z", "2026-12-10T00:00:00Z", "", "", ""); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("since > until accepted: %v", err)
	}

	// Live stream rejects until and file source.
	if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceJournald, Lines: 50, Until: "2026-12-10T12:00:00Z"}, true); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("follow with until accepted: %v", err)
	}
	if _, err := BuildLogsCommand(SnapshotRequest{Source: SourceFile, Target: "/var/log/syslog", Lines: 50}, true); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("follow with file source accepted: %v", err)
	}

	// Docker/Podman reject absolute timestamps, until, archive, filter.
	for _, src := range []string{"docker", "podman"} {
		if _, err := ParseSnapshotParamsExtended(src, "app", "50", "2026-12-10T00:00:00Z", "", "", "", ""); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("%s accepted absolute since: %v", src, err)
		}
		if _, err := ParseSnapshotParamsExtended(src, "app", "50", "1h", "2026-12-10T00:00:00Z", "", "", ""); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("%s accepted until: %v", src, err)
		}
		if _, err := ParseSnapshotParamsExtended(src, "app", "50", "1h", "", "", "app.1", ""); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("%s accepted archive: %v", src, err)
		}
	}

	// File rejects priority, since, until.
	if _, err := ParseSnapshotParamsExtended("file", "/var/log/syslog", "50", "1h", "", "", "", ""); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("file accepted since: %v", err)
	}
	if _, err := ParseSnapshotParamsExtended("file", "/var/log/syslog", "50", "", "2026-12-10", "", "", ""); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("file accepted until: %v", err)
	}
	if _, err := ParseSnapshotParamsExtended("file", "/var/log/syslog", "50", "", "", "err", "", ""); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("file accepted priority: %v", err)
	}
}

// --- parser & classifier tests -------------------------------------------

func TestParseTargetsAndCap500(t *testing.T) {
	jOut := "sshd.service loaded active running OpenSSH Daemon\n" +
		"● broken.service loaded failed failed Failed Service With Extra Info\n"
	targets, trunc := ParseTargets(SourceJournald, []byte(jOut), false, 500)
	if trunc || len(targets) != 2 {
		t.Fatalf("journald targets=%+v trunc=%v", targets, trunc)
	}
	if targets[0] != (Target{ID: "sshd.service", Name: "sshd.service", State: "active", Status: "running", Detail: "OpenSSH Daemon"}) {
		t.Fatalf("target[0] = %+v", targets[0])
	}
	if targets[1].ID != "broken.service" || targets[1].State != "failed" || targets[1].Detail != "Failed Service With Extra Info" {
		t.Fatalf("target[1] = %+v", targets[1])
	}

	var many strings.Builder
	for i := 0; i < 510; i++ {
		fmt.Fprintf(&many, "id%04d\tname-%04d\trunning\tUp 1h\tnginx:alpine\n", i, i)
	}
	cTargets, trunc := ParseTargets(SourceDocker, []byte(many.String()), false, 500)
	if !trunc || len(cTargets) != 500 {
		t.Fatalf("container targets len=%d trunc=%v, want 500/true", len(cTargets), trunc)
	}
	if cTargets[0] != (Target{ID: "id0000", Name: "name-0000", State: "running", Status: "Up 1h", Detail: "nginx:alpine"}) {
		t.Fatalf("cTargets[0] = %+v", cTargets[0])
	}
}

func TestParseLogLineAndReadOversizedUTF8Lines(t *testing.T) {
	l1 := ParseLogLine("2026-12-10T02:15:01+0000 host sshd[1]: ok\x00\x1b[31m\n", "stdout")
	if l1.Timestamp != "2026-12-10T02:15:01+0000" || l1.Stream != "stdout" || strings.ContainsAny(l1.Text, "\x00\x1b") {
		t.Fatalf("l1 = %+v", l1)
	}

	l2 := ParseLogLine("2026-12-10T02:15:01.123456789Z container stderr msg", "stderr")
	if l2.Timestamp != "2026-12-10T02:15:01.123456789Z" || l2.Stream != "stderr" || l2.Text != "container stderr msg" {
		t.Fatalf("l2 = %+v", l2)
	}

	l3 := ParseLogLine("-- Reboot --", "stdout")
	if l3.Timestamp != "" || l3.Text != "-- Reboot --" {
		t.Fatalf("l3 = %+v", l3)
	}

	// Oversized 40 KiB line containing multi-byte runes near 16 KiB boundary.
	big := strings.Repeat("é", 21000) + "\nnormal\n"
	var got []LogLine
	ReadStreamLines(strings.NewReader(big), "stdout", 16<<10, func(line LogLine) bool {
		got = append(got, line)
		return true
	}, nil)
	if len(got) < 3 {
		t.Fatalf("expected split chunks + normal line, got %d", len(got))
	}
	var reassembled strings.Builder
	for i := 0; i < len(got)-1; i++ {
		if len(got[i].Text) > 16<<10 {
			t.Fatalf("chunk %d exceeded 16 KiB: %d", i, len(got[i].Text))
		}
		reassembled.WriteString(got[i].Text)
	}
	if reassembled.String() != strings.Repeat("é", 21000) {
		t.Fatal("UTF-8 multi-byte rune was corrupted across split boundary")
	}
	if got[len(got)-1].Text != "normal" {
		t.Fatalf("last line = %+v", got[len(got)-1])
	}
}

func TestClassifyCommandFailure(t *testing.T) {
	notFound, reason, _ := ClassifyCommandFailure(SourceDocker, true, 1, false, "Error response from daemon: No such container: nope")
	if !notFound || reason != "" {
		t.Fatalf("container not found = (%v, %q)", notFound, reason)
	}

	cases := []struct {
		src  Source
		code int
		err  string
		want UnavailableReason
	}{
		{SourceJournald, 127, "sh: journalctl: not found", ReasonNotInstalled},
		{SourceJournald, 1, "System has not been booted with systemd as init system", ReasonNotRunning},
		{SourceDocker, 1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", ReasonNotRunning},
		{SourceDocker, 1, "permission denied while trying to connect to the Docker daemon socket", ReasonPermissionDenied},
		{SourcePodman, 1, "Error: unable to connect to Podman socket: connection refused", ReasonNotRunning},
		{SourceJournald, 1, "some unexpected failure", ReasonUnavailable},
	}
	for _, tc := range cases {
		nf, r, msg := ClassifyCommandFailure(tc.src, false, tc.code, false, tc.err)
		if nf || r != tc.want || msg == "" {
			t.Fatalf("%s/%d/%q => (%v, %q, %q), want %q", tc.src, tc.code, tc.err, nf, r, msg, tc.want)
		}
	}
}

// --- Service tests -------------------------------------------------------

type fakeDialResolver struct {
	req         server.TestRequest
	fingerprint string
	err         error
}

func (f *fakeDialResolver) ResolveDialRequest(context.Context, int64) (server.TestRequest, string, error) {
	return f.req, f.fingerprint, f.err
}

type fakeCommandRunner struct {
	mu      sync.Mutex
	lastCmd string
	res     CommandResult
	err     error
}

func (f *fakeCommandRunner) RunLogCommand(_ context.Context, _ server.TestRequest, cmd string) (CommandResult, error) {
	f.mu.Lock()
	f.lastCmd = cmd
	f.mu.Unlock()
	return f.res, f.err
}

type memAuditStore struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (m *memAuditStore) Insert(_ context.Context, e audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, e)
	return nil
}

func (m *memAuditStore) all() []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]audit.Event, len(m.events))
	copy(out, m.events)
	return out
}

func TestServiceSnapshotAuditHasNoRawLogs(t *testing.T) {
	auditStore := &memAuditStore{}
	runner := &fakeCommandRunner{
		res: CommandResult{
			Stdout:   []byte("2026-12-10T02:15:01+0000 h sshd[1]: SECRET_LINE_CONTENT\n"),
			ExitCode: 0,
		},
	}
	svc := NewService(ServiceOptions{
		Resolver: &fakeDialResolver{},
		Runner:   runner,
		Audit:    auditStore,
	})

	snap, err := svc.GetSnapshot(context.Background(), 7, 3, SnapshotRequest{
		Source: SourceJournald,
		Target: "sshd.service",
		Lines:  100,
	})
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if !snap.Available || len(snap.Lines) != 1 || !strings.Contains(snap.Lines[0].Text, "SECRET_LINE_CONTENT") {
		t.Fatalf("snap = %+v", snap)
	}

	events := auditStore.all()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Action != audit.ActionLogsSnapshotRead {
		t.Fatalf("action = %q", ev.Action)
	}
	metaJSON, _ := json.Marshal(ev.Metadata)
	if strings.Contains(string(metaJSON), "SECRET_LINE_CONTENT") {
		t.Fatalf("audit metadata leaked log content: %s", metaJSON)
	}
	for k := range ev.Metadata {
		switch k {
		case "source", "target", "lines":
		default:
			t.Fatalf("unexpected audit metadata key %q", k)
		}
	}

	// Snapshot with since & until records them in audit metadata.
	if _, err := svc.GetSnapshot(context.Background(), 7, 3, SnapshotRequest{
		Source: SourceJournald,
		Target: "sshd.service",
		Lines:  50,
		Since:  "2026-12-10T00:00:00Z",
		Until:  "2026-12-10T12:00:00Z",
	}); err != nil {
		t.Fatalf("GetSnapshot with range: %v", err)
	}
	events = auditStore.all()
	if len(events) != 2 || events[1].Metadata["since"] != "2026-12-10T00:00:00Z" || events[1].Metadata["until"] != "2026-12-10T12:00:00Z" {
		t.Fatalf("range audit metadata = %+v", events)
	}
}

func TestServiceListTargetsUnavailableIs200Data(t *testing.T) {
	runner := &fakeCommandRunner{
		res: CommandResult{
			ExitCode:   127,
			StderrTail: "sh: docker: not found",
		},
	}
	svc := NewService(ServiceOptions{
		Resolver: &fakeDialResolver{},
		Runner:   runner,
	})
	res, err := svc.ListTargets(context.Background(), 1, TargetsRequest{Source: SourceDocker})
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	if res.Available || res.UnavailableReason != ReasonNotInstalled || len(res.Targets) != 0 {
		t.Fatalf("res = %+v", res)
	}
}

// --- Registry & StreamSession tests --------------------------------------

type fakeIdentityResolver struct {
	mu       sync.Mutex
	sessions map[string]Identity
}

func (f *fakeIdentityResolver) BySessionHash(_ context.Context, hash string) (Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.sessions[hash]
	if !ok {
		return Identity{}, auth.ErrUnauthenticated
	}
	return id, nil
}

type fakeRevalidator struct {
	mu     sync.Mutex
	reason RevocationReason
	err    error
}

func (f *fakeRevalidator) Revalidate(context.Context, string, int64, string) (RevocationReason, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reason, f.err
}

type fakeConn struct {
	mu        sync.Mutex
	frames    [][]byte
	inCh      chan []byte
	closed    bool
	closeCode int
	closeWhy  string
	closeOnce sync.Once
	closedCh  chan struct{}
}

func newFakeConn() *fakeConn {
	return &fakeConn{
		inCh:     make(chan []byte, 8),
		closedCh: make(chan struct{}),
	}
}

func (c *fakeConn) Read(ctx context.Context) ([]byte, bool, error) {
	select {
	case <-c.closedCh:
		return nil, false, io.EOF
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case b, ok := <-c.inCh:
		if !ok {
			return nil, false, io.EOF
		}
		return b, false, nil
	}
}

func (c *fakeConn) Write(_ context.Context, data []byte, _ bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return io.ErrClosedPipe
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	c.frames = append(c.frames, cp)
	return nil
}

func (c *fakeConn) Ping(context.Context) error { return nil }

func (c *fakeConn) Close(code int, reason string) error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.closeCode = code
		c.closeWhy = reason
		c.mu.Unlock()
		close(c.closedCh)
	})
	return nil
}

func (c *fakeConn) snapshotFrames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.frames))
	for i, f := range c.frames {
		out[i] = string(f)
	}
	return out
}

type fakeStream struct {
	prOut, pwOut *io.PipeWriter
	rOut         *io.PipeReader
	rErr         *io.PipeReader
	pwErr        *io.PipeWriter
	exitCode     int
	waitRelease  chan struct{}
	closeOnce    sync.Once
	waitOnce     sync.Once
}

func newFakeStream() *fakeStream {
	ro, wo := io.Pipe()
	re, we := io.Pipe()
	return &fakeStream{
		rOut: ro, pwOut: wo,
		rErr: re, pwErr: we,
		waitRelease: make(chan struct{}),
	}
}

func (s *fakeStream) Stdout() io.Reader { return s.rOut }
func (s *fakeStream) Stderr() io.Reader { return s.rErr }
func (s *fakeStream) Wait() (int, bool, error) {
	<-s.waitRelease
	return s.exitCode, false, nil
}
func (s *fakeStream) Close() error {
	s.closeOnce.Do(func() {
		_ = s.pwOut.Close()
		_ = s.pwErr.Close()
		_ = s.rOut.Close()
		_ = s.rErr.Close()
		s.waitOnce.Do(func() { close(s.waitRelease) })
	})
	return nil
}
func (s *fakeStream) finish(code int) {
	s.exitCode = code
	_ = s.pwOut.Close()
	_ = s.pwErr.Close()
	s.waitOnce.Do(func() { close(s.waitRelease) })
}

func TestRegistryLimitsAndLifecycle(t *testing.T) {
	resolver := &fakeIdentityResolver{sessions: map[string]Identity{
		"h1": {UserID: 1, Role: "admin"},
		"h2": {UserID: 2, Role: "operator"},
	}}
	auditStore := &memAuditStore{}
	limits := DefaultLimits()
	limits.MaxStreamsPerUser = 4
	limits.MaxStreamsPerServer = 4
	limits.MaxStreamsTotal = 6
	limits.BatchFlushInterval = 10 * time.Millisecond

	reg := NewRegistry(RegistryOptions{
		Limits:           limits,
		IdentityResolver: resolver,
		Audit:            auditStore,
		Revalidator:      &fakeRevalidator{},
		Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	req := SnapshotRequest{Source: SourceJournald, Lines: 50}
	var held []*StreamSession
	for i := 0; i < 4; i++ {
		s, err := reg.Reserve(context.Background(), "h1", int64(100+i), "fp", req)
		if err != nil {
			t.Fatalf("reserve user1 #%d: %v", i, err)
		}
		held = append(held, s)
	}
	if _, err := reg.Reserve(context.Background(), "h1", 200, "fp", req); !errors.Is(err, ErrUserStreamLimit) {
		t.Fatalf("5th user stream = %v, want ErrUserStreamLimit", err)
	}

	// KillUser releases all 4.
	reg.KillUser(1)
	if reg.Count() != 0 {
		t.Fatalf("count after KillUser = %d", reg.Count())
	}
	_ = held

	// Per-server limit (4) across two users.
	for i := 0; i < 2; i++ {
		if _, err := reg.Reserve(context.Background(), "h1", 1, "fp", req); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Reserve(context.Background(), "h2", 1, "fp", req); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reg.Reserve(context.Background(), "h1", 1, "fp", req); !errors.Is(err, ErrServerStreamLimit) {
		t.Fatalf("5th server stream = %v, want ErrServerStreamLimit", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := reg.KillAll(ctx); err != nil {
		t.Fatalf("KillAll: %v", err)
	}
	if reg.Count() != 0 {
		t.Fatalf("count after KillAll = %d", reg.Count())
	}
}

func TestStreamSessionReadyBatchStopAndAudit(t *testing.T) {
	resolver := &fakeIdentityResolver{sessions: map[string]Identity{
		"h1": {UserID: 1, Role: "admin"},
	}}
	auditStore := &memAuditStore{}
	limits := DefaultLimits()
	limits.BatchFlushInterval = 15 * time.Millisecond
	limits.IdleTimeout = 5 * time.Second
	limits.MaxDuration = 10 * time.Second

	reg := NewRegistry(RegistryOptions{
		Limits:           limits,
		IdentityResolver: resolver,
		Audit:            auditStore,
		Revalidator:      &fakeRevalidator{},
		Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	req := SnapshotRequest{Source: SourceDocker, Target: "api-1", Lines: 100}
	s, err := reg.Reserve(context.Background(), "h1", 10, "fp", req)
	if err != nil {
		t.Fatal(err)
	}
	s.BeginAudit()
	if !s.WaitAuditOpen(context.Background()) {
		t.Fatal("WaitAuditOpen failed")
	}
	conn := newFakeConn()
	if err := s.Upgrade(conn, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	st := newFakeStream()
	if err := s.Activate(st); err != nil {
		t.Fatal(err)
	}

	_, _ = io.WriteString(st.pwOut, "2026-12-10T02:15:01Z SECRET_STREAM_OUT\n")
	_, _ = io.WriteString(st.pwErr, "2026-12-10T02:15:02Z SECRET_STREAM_ERR\n")

	// Wait for ready + lines frames to be written.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		frames := conn.snapshotFrames()
		joined := strings.Join(frames, "\n")
		if strings.Contains(joined, `"ready"`) && strings.Contains(joined, "SECRET_STREAM_OUT") && strings.Contains(joined, "SECRET_STREAM_ERR") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn.inCh <- []byte(`{"type":"stop"}`)
	<-s.teardownDone

	frames := conn.snapshotFrames()
	if len(frames) < 2 || !strings.Contains(frames[0], `"type":"ready"`) {
		t.Fatalf("first frame must be ready, got: %v", frames)
	}
	if !strings.Contains(frames[len(frames)-1], `"type":"end"`) || !strings.Contains(frames[len(frames)-1], `"reason":"client_stop"`) {
		t.Fatalf("last frame = %s", frames[len(frames)-1])
	}

	events := auditStore.all()
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2 (open + close)", len(events))
	}
	if events[0].Action != audit.ActionLogsStreamOpen || events[1].Action != audit.ActionLogsStreamClose {
		t.Fatalf("actions = %q, %q", events[0].Action, events[1].Action)
	}
	if events[1].Metadata["close_reason"] != ReasonClientStop {
		t.Fatalf("close_reason = %v", events[1].Metadata["close_reason"])
	}
	raw, _ := json.Marshal(events)
	if bytes.Contains(raw, []byte("SECRET_STREAM_")) {
		t.Fatalf("audit leaked log content: %s", raw)
	}
}

func TestStreamSessionWatchdogsAndRevalidation(t *testing.T) {
	t.Run("idle timeout", func(t *testing.T) {
		var now atomic.Int64
		now.Store(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).UnixNano())
		limits := DefaultLimits()
		limits.IdleTimeout = 40 * time.Millisecond
		limits.MaxDuration = time.Hour
		limits.RevalidationInterval = time.Hour
		limits.WSPingInterval = time.Hour

		reg := NewRegistry(RegistryOptions{
			Limits:           limits,
			IdentityResolver: &fakeIdentityResolver{sessions: map[string]Identity{"h": {UserID: 1, Role: "admin"}}},
			Audit:            &memAuditStore{},
			Now:              func() time.Time { return time.Unix(0, now.Load()) },
			Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		s, err := reg.Reserve(context.Background(), "h", 1, "fp", SnapshotRequest{Source: SourceJournald, Lines: 10})
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()
		s.WaitAuditOpen(context.Background())
		conn := newFakeConn()
		_ = s.Upgrade(conn, func() error { return nil })
		st := newFakeStream()
		_ = s.Activate(st)

		now.Add(int64(50 * time.Millisecond))
		select {
		case <-s.teardownDone:
		case <-time.After(2 * time.Second):
			t.Fatal("idle timeout did not close stream")
		}
		frames := conn.snapshotFrames()
		if !strings.Contains(frames[len(frames)-1], `"reason":"idle_timeout"`) {
			t.Fatalf("end frame = %v", frames)
		}
	})

	t.Run("revalidation revocation", func(t *testing.T) {
		rev := &fakeRevalidator{reason: RevocationPermission}
		limits := DefaultLimits()
		limits.RevalidationInterval = 20 * time.Millisecond
		limits.IdleTimeout = time.Hour
		limits.MaxDuration = time.Hour
		limits.WSPingInterval = time.Hour

		auditStore := &memAuditStore{}
		reg := NewRegistry(RegistryOptions{
			Limits:           limits,
			IdentityResolver: &fakeIdentityResolver{sessions: map[string]Identity{"h": {UserID: 1, Role: "admin"}}},
			Audit:            auditStore,
			Revalidator:      rev,
			Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		s, err := reg.Reserve(context.Background(), "h", 1, "fp", SnapshotRequest{Source: SourceJournald, Lines: 10})
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()
		s.WaitAuditOpen(context.Background())
		conn := newFakeConn()
		_ = s.Upgrade(conn, func() error { return nil })
		st := newFakeStream()
		_ = s.Activate(st)

		select {
		case <-s.teardownDone:
		case <-time.After(2 * time.Second):
			t.Fatal("revalidation revocation did not close stream")
		}
		events := auditStore.all()
		if len(events) != 2 || events[1].Metadata["close_reason"] != string(RevocationPermission) {
			t.Fatalf("events = %+v", events)
		}
	})

	t.Run("max duration", func(t *testing.T) {
		var now atomic.Int64
		now.Store(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).UnixNano())
		limits := DefaultLimits()
		limits.IdleTimeout = time.Hour
		limits.MaxDuration = 40 * time.Millisecond
		limits.RevalidationInterval = time.Hour
		limits.WSPingInterval = time.Hour

		reg := NewRegistry(RegistryOptions{
			Limits:           limits,
			IdentityResolver: &fakeIdentityResolver{sessions: map[string]Identity{"h": {UserID: 1, Role: "admin"}}},
			Audit:            &memAuditStore{},
			Now:              func() time.Time { return time.Unix(0, now.Load()) },
			Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		s, err := reg.Reserve(context.Background(), "h", 1, "fp", SnapshotRequest{Source: SourceJournald, Lines: 10})
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()
		s.WaitAuditOpen(context.Background())
		conn := newFakeConn()
		_ = s.Upgrade(conn, func() error { return nil })
		st := newFakeStream()
		_ = s.Activate(st)

		now.Add(int64(50 * time.Millisecond))
		select {
		case <-s.teardownDone:
		case <-time.After(2 * time.Second):
			t.Fatal("max duration did not close stream")
		}
		frames := conn.snapshotFrames()
		if !strings.Contains(frames[len(frames)-1], `"reason":"max_duration"`) {
			t.Fatalf("end frame = %v", frames)
		}
	})

	t.Run("container target not found after ready", func(t *testing.T) {
		limits := DefaultLimits()
		limits.IdleTimeout = time.Hour
		limits.MaxDuration = time.Hour
		limits.RevalidationInterval = time.Hour
		limits.WSPingInterval = time.Hour
		limits.BatchFlushInterval = 5 * time.Millisecond

		reg := NewRegistry(RegistryOptions{
			Limits:           limits,
			IdentityResolver: &fakeIdentityResolver{sessions: map[string]Identity{"h": {UserID: 1, Role: "admin"}}},
			Audit:            &memAuditStore{},
			Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		s, err := reg.Reserve(context.Background(), "h", 1, "fp", SnapshotRequest{Source: SourceDocker, Target: "missing", Lines: 10})
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()
		s.WaitAuditOpen(context.Background())
		conn := newFakeConn()
		_ = s.Upgrade(conn, func() error { return nil })
		st := newFakeStream()
		_ = s.Activate(st)

		_, _ = io.WriteString(st.pwErr, "Error response from daemon: No such container: missing\n")
		st.finish(1)

		select {
		case <-s.teardownDone:
		case <-time.After(2 * time.Second):
			t.Fatal("missing container stream did not terminate")
		}
		joined := strings.Join(conn.snapshotFrames(), "\n")
		if !strings.Contains(joined, `"type":"error"`) || !strings.Contains(joined, `"code":"target_not_found"`) {
			t.Fatalf("frames = %s", joined)
		}
	})
}
