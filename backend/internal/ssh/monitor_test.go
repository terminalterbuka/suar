package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/server"
)

func monitorFixture(t *testing.T, cfg func(*fakeSSHServer)) (*Monitor, *fakeSSHServer, server.TestRequest) {
	t.Helper()
	s := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		if cfg != nil {
			cfg(s)
		}
	})
	m := NewMonitor(2*time.Second, time.Second)
	return m, s, s.authReq("pw")
}

func TestMonitorOneConnectionManyChannels(t *testing.T) {
	ctx := context.Background()
	m, s, req := monitorFixture(t, func(s *fakeSSHServer) {
		s.monitorReplies = map[string]monitorReply{
			"cat /proc/uptime":  {out: "12.50 60.00\n"},
			"cat /proc/meminfo": {out: "MemTotal: 100 kB\nMemAvailable: 20 kB\n"},
		}
	})
	session, err := m.Dial(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	first, err := session.Exec(ctx, "cat", []string{"/proc/uptime"}, server.NewOutputBudget(64<<10))
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Stdout) != "12.50 60.00\n" || first.ExitCode != 0 {
		t.Fatalf("first = %+v", first)
	}
	second, err := session.Exec(ctx, "cat", []string{"/proc/meminfo"}, server.NewOutputBudget(64<<10))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(second.Stdout), "MemTotal") {
		t.Fatalf("second = %+v", second)
	}
	s.mu.Lock()
	connections := s.connections
	s.mu.Unlock()
	if connections != 1 {
		t.Fatalf("connections = %d, want 1", connections)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("idempotent close: %v", err)
	}
}

func TestMonitorStrictHostKey(t *testing.T) {
	ctx := context.Background()
	m, _, req := monitorFixture(t, nil)

	untrusted := req
	untrusted.TrustedHostKey = ""
	if _, err := m.Dial(ctx, untrusted); !sshReasonIs(err, server.ReasonHostKeyUntrusted) {
		t.Fatalf("untrusted = %v", err)
	}

	changed := req
	changed.TrustedHostKey = publicKeyText(newHostKey(t).PublicKey())
	if _, err := m.Dial(ctx, changed); !sshReasonIs(err, server.ReasonHostKeyChanged) {
		t.Fatalf("changed = %v", err)
	}
}

func sshReasonIs(err error, reason server.SSHReason) bool {
	var failure *server.SSHFailure
	return errors.As(err, &failure) && failure.Reason == reason
}

func TestMonitorExitStatusMissing(t *testing.T) {
	ctx := context.Background()
	m, _, req := monitorFixture(t, func(s *fakeSSHServer) {
		s.monitorReplies = map[string]monitorReply{
			"cat /proc/uptime": {out: "1.0\n", noExit: true},
		}
	})
	session, err := m.Dial(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	res, err := session.Exec(ctx, "cat", []string{"/proc/uptime"}, server.NewOutputBudget(64<<10))
	if err != nil {
		t.Fatal(err)
	}
	if !res.ExitStatusMissing || res.ExitCode != -1 {
		t.Fatalf("result = %+v", res)
	}
}

func TestMonitorExitCodeIsData(t *testing.T) {
	ctx := context.Background()
	m, _, req := monitorFixture(t, func(s *fakeSSHServer) {
		s.monitorReplies = map[string]monitorReply{
			"command -v missing": {out: "", exit: 1},
		}
	})
	session, err := m.Dial(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	res, err := session.Exec(ctx, "command", []string{"-v", "missing"}, server.NewOutputBudget(64<<10))
	if err != nil {
		t.Fatalf("non-zero exit must be data: %v", err)
	}
	if res.ExitCode != 1 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
}

func TestMonitorStartRejectionFallback(t *testing.T) {
	ctx := context.Background()
	m, _, req := monitorFixture(t, func(s *fakeSSHServer) { s.rejectExec = true })
	session, err := m.Dial(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	_, err = session.Exec(ctx, "cat", []string{"/proc/uptime"}, server.NewOutputBudget(64<<10))
	if !errors.Is(err, server.ErrSSHTransport) || !sshReasonIs(err, server.ReasonSSHError) {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "/proc/uptime") {
		t.Fatalf("raw command leaked: %v", err)
	}
}

func TestMonitorConcurrentExecRejected(t *testing.T) {
	ctx := context.Background()
	execStarted := make(chan struct{}, 1)
	m, _, req := monitorFixture(t, func(s *fakeSSHServer) {
		s.hangCommands = map[string]bool{"cat /proc/uptime": true}
		s.onExecStart = func(string) {
			select {
			case execStarted <- struct{}{}:
			default:
			}
		}
	})
	session, err := m.Dial(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	ctx1, cancel1 := context.WithCancel(ctx)
	defer cancel1()

	err1Ch := make(chan error, 1)
	go func() {
		_, err := session.Exec(ctx1, "cat", []string{"/proc/uptime"}, server.NewOutputBudget(64<<10))
		err1Ch <- err
	}()

	select {
	case <-execStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for first Exec to start on server")
	}

	ctx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
	defer cancel2()
	_, secondErr := session.Exec(ctx2, "cat", []string{"/proc/uptime"}, server.NewOutputBudget(64<<10))
	cancel1()
	<-err1Ch

	if !errors.Is(secondErr, server.ErrExecConcurrent) {
		t.Fatalf("second Exec err = %v, want %v", secondErr, server.ErrExecConcurrent)
	}
}

func TestMonitorTimeoutAndTruncation(t *testing.T) {
	ctx := context.Background()
	m, _, req := monitorFixture(t, func(s *fakeSSHServer) {
		s.monitorReplies = map[string]monitorReply{
			"cat /proc/uptime": {out: strings.Repeat("x", 128<<10)},
		}
		s.hangCommands = map[string]bool{"cat /proc/meminfo": true}
	})
	session, err := m.Dial(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.Exec(ctx, "cat", []string{"/proc/uptime"}, server.NewOutputBudget(64<<10))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || res.Stdout != nil {
		t.Fatalf("truncated result = %+v", res)
	}

	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, err = session.Exec(short, "cat", []string{"/proc/meminfo"}, server.NewOutputBudget(64<<10))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hang error = %v, want deadline", err)
	}
}
