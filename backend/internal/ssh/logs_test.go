package ssh

import (
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

func TestRunLogCommandCapsStdoutAndCapturesStderrTail(t *testing.T) {
	oversized := strings.Repeat("A", MaxLogSnapshotBytes+4096)
	longErr := strings.Repeat("x", MaxLogStderrTailBytes+512) + "TAIL_MARKER"

	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.monitorReplies = map[string]monitorReply{
			"ok": {
				out:    "line1\nline2\n",
				stderr: "warn\n",
				exit:   0,
			},
			"big": {
				out:    oversized,
				stderr: longErr,
				exit:   1,
			},
			"missing": {
				out:  "",
				exit: 127,
			},
			"noexit": {
				out:    "partial\n",
				noExit: true,
			},
		}
	})
	m := newManager(t, 2*time.Second, 2*time.Second)
	req := srv.authReq("pw")
	ctx := context.Background()

	res, err := m.RunLogCommand(ctx, req, "ok")
	if err != nil {
		t.Fatalf("ok cmd: %v", err)
	}
	if string(res.Stdout) != "line1\nline2\n" || res.StderrTail != "warn\n" || res.Truncated || res.ExitCode != 0 || res.ExitStatusMissing {
		t.Fatalf("ok res = %+v", res)
	}

	res, err = m.RunLogCommand(ctx, req, "big")
	if err != nil {
		t.Fatalf("big cmd: %v", err)
	}
	if !res.Truncated || len(res.Stdout) != MaxLogSnapshotBytes {
		t.Fatalf("big stdout len=%d truncated=%v", len(res.Stdout), res.Truncated)
	}
	if len(res.StderrTail) != MaxLogStderrTailBytes || !strings.HasSuffix(res.StderrTail, "TAIL_MARKER") {
		t.Fatalf("stderr tail len=%d suffix=%q", len(res.StderrTail), res.StderrTail[max(0, len(res.StderrTail)-20):])
	}
	if res.ExitCode != 1 {
		t.Fatalf("big exitCode = %d, want 1", res.ExitCode)
	}

	res, err = m.RunLogCommand(ctx, req, "missing")
	if err != nil {
		t.Fatalf("missing cmd: %v", err)
	}
	if res.ExitCode != 127 {
		t.Fatalf("missing exitCode = %d, want 127", res.ExitCode)
	}

	res, err = m.RunLogCommand(ctx, req, "noexit")
	if err != nil {
		t.Fatalf("noexit cmd: %v", err)
	}
	if !res.ExitStatusMissing || res.ExitCode != -1 {
		t.Fatalf("noexit res = %+v", res)
	}
}

func TestRunLogCommandStrictHostKeyAndKeyboardInteractive(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.disablePassword = true
		s.kbdInteractive = func(_ cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
			ans, err := client("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(ans) != 1 || ans[0] != "pw" {
				return nil, errors.New("rejected")
			}
			return &cryptossh.Permissions{}, nil
		}
		s.monitorReplies = map[string]monitorReply{
			"journalctl": {out: "2026-12-10T02:15:01Z host ok\n"},
		}
	})
	m := newManager(t, 2*time.Second, 2*time.Second)
	req := srv.authReq("pw")
	ctx := context.Background()

	// Keyboard-interactive password succeeds.
	res, err := m.RunLogCommand(ctx, req, "journalctl")
	if err != nil {
		t.Fatalf("kbd-interactive: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "host ok") {
		t.Fatalf("stdout = %q", string(res.Stdout))
	}

	// Untrusted host key fails closed.
	untrusted := req
	untrusted.TrustedHostKey = ""
	if _, err := m.RunLogCommand(ctx, untrusted, "journalctl"); !sshReasonIs(err, server.ReasonHostKeyUntrusted) {
		t.Fatalf("untrusted = %v", err)
	}

	// Changed host key fails closed.
	changed := req
	changed.TrustedHostKey = publicKeyText(newHostKey(t).PublicKey())
	if _, err := m.RunLogCommand(ctx, changed, "journalctl"); !sshReasonIs(err, server.ReasonHostKeyChanged) {
		t.Fatalf("changed = %v", err)
	}
}

func TestRunLogCommandTimeoutAndCancel(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.hangCommands["hang"] = true
	})
	m := newManager(t, 2*time.Second, 5*time.Second)
	req := srv.authReq("pw")

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_, err := m.RunLogCommand(ctx, req, "hang")
	if !sshReasonIs(err, server.ReasonSSHTimeout) {
		t.Fatalf("timeout err = %v, want ssh_timeout", err)
	}
}

func TestOpenLogStreamReadsBothPipesWaitAndCloseNoLeak(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.monitorReplies = map[string]monitorReply{
			"stream-ok": {
				streamFn: func(ch cryptossh.Channel) {
					_, _ = ch.Write([]byte("stdout line\n"))
					_, _ = ch.Stderr().Write([]byte("stderr line\n"))
					sendExitStatus(ch, 0)
					_ = ch.Close()
				},
			},
			"stream-hang": {
				streamFn: func(ch cryptossh.Channel) {
					_, _ = ch.Write([]byte("first\n"))
					// Wait until client closes channel/connection.
					_, _ = io.Copy(io.Discard, ch)
					_ = ch.Close()
				},
			},
		}
	})
	m := newManager(t, 2*time.Second, 2*time.Second)
	req := srv.authReq("pw")

	// Normal stream exit.
	ls, err := m.OpenLogStream(context.Background(), req, "stream-ok")
	if err != nil {
		t.Fatalf("OpenLogStream: %v", err)
	}
	outBytes, _ := io.ReadAll(ls.Stdout())
	errBytes, _ := io.ReadAll(ls.Stderr())
	code, missing, err := ls.Wait()
	if err != nil || code != 0 || missing {
		t.Fatalf("Wait = (%d, %v, %v)", code, missing, err)
	}
	if string(outBytes) != "stdout line\n" || string(errBytes) != "stderr line\n" {
		t.Fatalf("pipes = (%q, %q)", outBytes, errBytes)
	}
	if err := ls.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := ls.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Cancel-driven teardown unblocks hanging stream without leaking goroutines.
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	lsHang, err := m.OpenLogStream(ctx, req, "stream-hang")
	if err != nil {
		t.Fatalf("OpenLogStream hang: %v", err)
	}
	buf := make([]byte, 32)
	n, err := lsHang.Stdout().Read(buf)
	if err != nil || string(buf[:n]) != "first\n" {
		t.Fatalf("first read = (%q, %v)", buf[:n], err)
	}
	cancel()
	_, _ = io.ReadAll(lsHang.Stdout())
	_, _ = io.ReadAll(lsHang.Stderr())
	_, _, _ = lsHang.Wait()
	_ = lsHang.Close()

	// Give background ssh mux goroutines a moment to exit.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines leaked: before=%d after=%d", before, after)
	}
}
