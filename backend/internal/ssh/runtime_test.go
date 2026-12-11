package ssh

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

func TestRuntimeSessionReusesConnectionAndHandlesExits(t *testing.T) {
	oversized := strings.Repeat("Z", 128)
	longErr := strings.Repeat("e", MaxLogStderrTailBytes+64) + "END_ERR"

	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.monitorReplies = map[string]monitorReply{
			"cmd-one": {out: "first\n", exit: 0},
			"cmd-two": {out: oversized, stderr: longErr, exit: 3},
			"noexit":  {out: "partial\n", noExit: true},
		}
	})
	m := newManager(t, 2*time.Second, 2*time.Second)
	sess, err := m.OpenRuntimeSession(context.Background(), srv.authReq("pw"))
	if err != nil {
		t.Fatalf("OpenRuntimeSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	res1, err := sess.Run(context.Background(), "cmd-one", RuntimeCommandOptions{})
	if err != nil {
		t.Fatalf("cmd-one: %v", err)
	}
	if string(res1.Stdout) != "first\n" || res1.ExitCode != 0 || res1.Truncated {
		t.Fatalf("res1 = %+v", res1)
	}

	res2, err := sess.Run(context.Background(), "cmd-two", RuntimeCommandOptions{MaxBytes: 64})
	if err != nil {
		t.Fatalf("cmd-two: %v", err)
	}
	if !res2.Truncated || len(res2.Stdout) != 64 || res2.ExitCode != 3 {
		t.Fatalf("res2 = %+v", res2)
	}
	if len(res2.StderrTail) != MaxLogStderrTailBytes || !strings.HasSuffix(res2.StderrTail, "END_ERR") {
		t.Fatalf("stderr tail len=%d", len(res2.StderrTail))
	}

	res3, err := sess.Run(context.Background(), "noexit", RuntimeCommandOptions{})
	if err != nil {
		t.Fatalf("noexit: %v", err)
	}
	if !res3.ExitStatusMissing || res3.ExitCode != -1 {
		t.Fatalf("res3 = %+v", res3)
	}

	srv.mu.Lock()
	conns := srv.connections
	srv.mu.Unlock()
	if conns != 1 {
		t.Fatalf("connections = %d, want 1", conns)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestRuntimeSessionCombineStderrRaceFreeAndTimeout(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.hangCommands["hang"] = true
		s.monitorReplies = map[string]monitorReply{
			"merge": {
				streamFn: func(ch cryptossh.Channel) {
					var wg sync.WaitGroup
					wg.Add(2)
					go func() {
						defer wg.Done()
						for range 50 {
							_, _ = ch.Write([]byte("OUT\n"))
						}
					}()
					go func() {
						defer wg.Done()
						for range 50 {
							_, _ = ch.Stderr().Write([]byte("ERR\n"))
						}
					}()
					wg.Wait()
					sendExitStatus(ch, 0)
					_ = ch.Close()
				},
			},
		}
	})
	m := newManager(t, 2*time.Second, 2*time.Second)
	sess, err := m.OpenRuntimeSession(context.Background(), srv.authReq("pw"))
	if err != nil {
		t.Fatalf("OpenRuntimeSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.Run(context.Background(), "merge", RuntimeCommandOptions{
		MaxBytes:      128,
		CombineStderr: true,
	})
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if !res.Truncated || len(res.Stdout) != 128 || res.StderrTail != "" {
		t.Fatalf("merge res = len(%d) truncated=%v stderrTail=%q", len(res.Stdout), res.Truncated, res.StderrTail)
	}

	_, err = sess.Run(context.Background(), "hang", RuntimeCommandOptions{
		Timeout: 100 * time.Millisecond,
	})
	if !sshReasonIs(err, server.ReasonSSHTimeout) {
		t.Fatalf("hang err = %v, want ssh_timeout", err)
	}
}
