package ssh

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
)

func TestBuildRunbookCommandEscapingAndSorting(t *testing.T) {
	if got := BuildRunbookCommand("sh", nil); got != "sh -s" {
		t.Fatalf("empty env command = %q, want %q", got, "sh -s")
	}
	if got := BuildRunbookCommand("", map[string]string{}); got != "sh -s" {
		t.Fatalf("default interpreter command = %q, want %q", got, "sh -s")
	}

	env := map[string]string{
		"Z_VAR":    "it's $HOME && `id`",
		"A_DANGER": "$(whoami); rm -rf /",
		"M_MULTI":  "line1\nline2",
	}
	got := BuildRunbookCommand("bash", env)
	want := "env SUAR_PARAM_A_DANGER='$(whoami); rm -rf /' SUAR_PARAM_M_MULTI='line1\nline2' SUAR_PARAM_Z_VAR='it'\\''s $HOME && `id`' bash -s"
	if got != want {
		t.Fatalf("BuildRunbookCommand:\n got: %s\nwant: %s", got, want)
	}
}

func TestRunRunbookScriptStdinEnvTruncationAndExitCode(t *testing.T) {
	script := "#!/bin/sh\necho \"$SUAR_PARAM_DANGER\"\n"
	env := map[string]string{"DANGER": "$(whoami); rm -rf /"}
	expectedCmd := BuildRunbookCommand("sh", env)

	var (
		mu         sync.Mutex
		gotStdin   string
		gotCommand string
	)

	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.monitorReplies = map[string]monitorReply{
			expectedCmd: {
				streamFn: func(ch cryptossh.Channel) {
					in, _ := io.ReadAll(ch)
					mu.Lock()
					gotCommand = expectedCmd
					gotStdin = string(in)
					mu.Unlock()
					_, _ = ch.Write([]byte("stdout:" + string(in)))
					_, _ = ch.Stderr().Write([]byte("stderr:ok\n"))
					sendExitStatus(ch, 0)
					_ = ch.Close()
				},
			},
			BuildRunbookCommand("bash", nil): {
				streamFn: func(ch cryptossh.Channel) {
					_, _ = io.ReadAll(ch)
					payload := bytes.Repeat([]byte("A"), MaxRunbookOutputBytes+1024)
					_, _ = ch.Write(payload)
					_, _ = ch.Stderr().Write([]byte("TAIL"))
					sendExitStatus(ch, 7)
					_ = ch.Close()
				},
			},
		}
	})

	m := newManager(t, 2*time.Second, 2*time.Second)

	res, err := m.RunRunbookScript(context.Background(), srv.authReq("pw"), RunbookCommandOptions{
		Script:      script,
		Interpreter: "sh",
		Env:         env,
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunRunbookScript: %v", err)
	}
	if res.ExitCode != 0 || res.Truncated || res.TimedOut || res.Canceled {
		t.Fatalf("unexpected result: %+v", res)
	}
	mu.Lock()
	if gotStdin != script || gotCommand != expectedCmd {
		t.Fatalf("stdin=%q cmd=%q", gotStdin, gotCommand)
	}
	mu.Unlock()
	if !strings.Contains(string(res.Output), script) || !strings.Contains(string(res.Output), "stderr:ok\n") {
		t.Fatalf("output missing stdout/stderr: %q", string(res.Output))
	}

	// Verify 256 KiB truncation and non-zero exit code.
	res2, err := m.RunRunbookScript(context.Background(), srv.authReq("pw"), RunbookCommandOptions{
		Script:      "echo big",
		Interpreter: "bash",
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunRunbookScript truncated: %v", err)
	}
	if !res2.Truncated || len(res2.Output) != MaxRunbookOutputBytes || res2.ExitCode != 7 {
		t.Fatalf("res2 = len(%d) truncated=%v exit=%d", len(res2.Output), res2.Truncated, res2.ExitCode)
	}
}

func TestRunRunbookScriptTimeoutAndCancellation(t *testing.T) {
	cmd := BuildRunbookCommand("sh", nil)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	started := make(chan struct{}, 2)
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "pw"
		s.monitorReplies = map[string]monitorReply{
			cmd: {
				streamFn: func(ch cryptossh.Channel) {
					_, _ = ch.Write([]byte("partial-before-stop\n"))
					select {
					case started <- struct{}{}:
					default:
					}
					<-release
					_ = ch.Close()
				},
			},
		}
	})

	m := newManager(t, 2*time.Second, 5*time.Second)

	// 1. Timeout when parent ctx is still alive.
	resTimeout, err := m.RunRunbookScript(context.Background(), srv.authReq("pw"), RunbookCommandOptions{
		Script:      "sleep 30",
		Interpreter: "sh",
		Timeout:     80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("timeout RunRunbookScript error = %v", err)
	}
	if !resTimeout.TimedOut || resTimeout.Canceled {
		t.Fatalf("resTimeout = %+v, want TimedOut=true Canceled=false", resTimeout)
	}
	if !strings.Contains(string(resTimeout.Output), "partial-before-stop") {
		t.Fatalf("expected partial output on timeout, got %q", string(resTimeout.Output))
	}

	// 2. Parent context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	resCancel, err := m.RunRunbookScript(ctx, srv.authReq("pw"), RunbookCommandOptions{
		Script:      "sleep 30",
		Interpreter: "sh",
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("cancel RunRunbookScript error = %v", err)
	}
	if !resCancel.Canceled || resCancel.TimedOut {
		t.Fatalf("resCancel = %+v, want Canceled=true TimedOut=false", resCancel)
	}
}
