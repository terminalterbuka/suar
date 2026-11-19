package ssh

import (
	"context"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"suar/internal/server"
)

// dialSession opens a TerminalClient against the fake server.
func dialSession(t *testing.T, m *Manager, srv *fakeSSHServer) *TerminalClient {
	t.Helper()
	client, err := m.DialSession(context.Background(), srv.authReq("secret"))
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	tc, ok := client.(*TerminalClient)
	if !ok {
		t.Fatalf("DialSession returned %T, want *TerminalClient", client)
	}
	return tc
}

func TestOpenPTYEchoResizeExit(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.shellEcho = true
		s.exitOnInput = "exit\n"
		s.shellExitStatus = 0
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)

	pty, err := tc.OpenPTY(context.Background(), 80, 24)
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}

	// The PTY request reached the server with the fixed TERM and the
	// requested dimensions.
	got, ok := srv.lastPTYRequest()
	if !ok || got.term != ptyTerm || got.cols != 80 || got.rows != 24 {
		t.Fatalf("pty request = %+v ok=%v", got, ok)
	}
	if n := srv.shellCount(); n != 1 {
		t.Fatalf("shells started = %d, want 1", n)
	}

	// Echo: input comes back on the output stream.
	if _, err := pty.Write([]byte("hello\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	if err := readFull(t, pty, buf, "hello\n"); err != nil {
		t.Fatal(err)
	}

	// Resize is forwarded as window-change (cols, rows). The request is
	// fire-and-forget, so poll briefly for it to land.
	if err := pty.Resize(100, 30); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	var gotWC windowChange
	var okWC bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if gotWC, okWC = srv.lastWindowChange(); okWC {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !okWC || gotWC.cols != 100 || gotWC.rows != 30 {
		t.Fatalf("window-change = %+v ok=%v", gotWC, okWC)
	}

	// Sentinel exits the shell: EOF on Read, then Wait reports status 0.
	if _, err := pty.Write([]byte("exit\n")); err != nil {
		t.Fatalf("Write exit: %v", err)
	}
	if _, err := pty.Read(buf); err != io.EOF {
		t.Fatalf("Read after exit = %v, want io.EOF", err)
	}
	status, err := pty.Wait()
	if err != nil || status != 0 {
		t.Fatalf("Wait = %d, %v; want 0, nil", status, err)
	}

	pty.Close()
	// Close is idempotent.
	pty.Close()
	// The underlying client is closed with the PTY.
	if err := tc.Close(); err == nil {
		t.Fatal("client still open after PTY Close")
	}
}

func TestPTYWaitReportsNonZeroExitStatus(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.exitOnInput = "fail\n"
		s.shellExitStatus = 3
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)
	pty, err := tc.OpenPTY(context.Background(), 80, 24)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := pty.Write([]byte("fail\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := pty.Read(buf); err != io.EOF {
		t.Fatalf("Read = %v, want io.EOF", err)
	}
	status, err := pty.Wait()
	// The exit status is data, not an error.
	if err != nil || status != 3 {
		t.Fatalf("Wait = %d, %v; want 3, nil", status, err)
	}
	pty.Close()
}

func TestPTYOutputDeliveredBeforeExit(t *testing.T) {
	// Output written by the remote side immediately before exiting must
	// arrive before EOF on the read stream (exit ordering guarantee).
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.shellBanner = "final output\n"
		s.exitOnInput = "quit\n"
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)
	pty, err := tc.OpenPTY(context.Background(), 80, 24)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := pty.Write([]byte("quit\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if err := readFull(t, pty, buf, "final output\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := pty.Read(buf); err != io.EOF {
		t.Fatalf("Read = %v, want io.EOF after banner", err)
	}
	if status, err := pty.Wait(); err != nil || status != 0 {
		t.Fatalf("Wait = %d, %v", status, err)
	}
	pty.Close()
}

func TestPTYContextCancelFreesBlockedAllocation(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.hangPTY = true
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if _, err := tc.OpenPTY(ctx, 80, 24); err == nil {
		t.Fatal("OpenPTY succeeded despite hung pty-req")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cancellation did not free the allocation: %v", elapsed)
	}
	tc.Close()
}

func TestPTYCloseFreesBlockedRead(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		// A shell that echoes nothing and never exits on its own.
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)
	pty, err := tc.OpenPTY(context.Background(), 80, 24)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 32)
		_, err := pty.Read(buf)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	pty.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Read succeeded after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not free the blocked Read")
	}
}

func TestPTYAllocationFailureOnReject(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.rejectPTY = true
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)

	if _, err := tc.OpenPTY(context.Background(), 80, 24); err == nil {
		t.Fatal("OpenPTY succeeded despite rejected pty-req")
	}
	// Nothing leaked: the failed allocation released its watcher.
	tc.Close()
}

// TestKeepaliveFailureReplyIsAlive pins the OpenSSH keepalive contract:
// the server answers keepalive@openssh.com with SSH_MSG_REQUEST_FAILURE
// (DiscardRequests replies exactly that), and any reply proves the
// connection is alive. Treating ok=false as a miss killed every real
// session at keepalive interval × misses (90 s by default).
func TestKeepaliveFailureReplyIsAlive(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "secret" })
	m := newManager(t, 5*time.Second, 2*time.Second)
	tc := dialSession(t, m, srv)
	defer tc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tc.Keepalive(ctx); err != nil {
		t.Fatalf("Keepalive with FAILURE reply: %v (a reply must count as alive)", err)
	}

	// A closed connection still misses: the probe must report an error.
	if err := tc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := tc.Keepalive(ctx); err == nil {
		t.Fatalf("Keepalive after Close: nil error (want miss)")
	}
}

func TestDialSessionFailureReasons(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "secret" })
	m := newManager(t, 5*time.Second, 2*time.Second)

	// Broken credential material.
	req := srv.authReq("")
	req.Credential = server.CredentialPayload{
		Version: server.PayloadVersion, Type: server.AuthMethodSSHKey,
		PrivateKeyPEM: "not a pem key at all",
	}
	_, err := m.DialSession(context.Background(), req)
	fr, ok := err.(server.FailureReason)
	if !ok {
		t.Fatalf("broken credential: %v (%T), want FailureReason", err, err)
	}
	if reason, _, _ := fr.FailureReason(); reason != server.OutcomeCredentialError {
		t.Fatalf("broken credential reason = %q", reason)
	}

	// Rejected password.
	_, err = m.DialSession(context.Background(), srv.authReq("wrong"))
	if fr, ok := err.(server.FailureReason); !ok {
		t.Fatalf("rejected password: %v (%T), want FailureReason", err, err)
	} else if reason, _, _ := fr.FailureReason(); reason != server.OutcomeAuthFailed {
		t.Fatalf("rejected password reason = %q", reason)
	}

	// Untrusted host key.
	req = srv.authReq("secret")
	req.TrustedHostKey = ""
	_, err = m.DialSession(context.Background(), req)
	if fr, ok := err.(server.FailureReason); !ok {
		t.Fatalf("untrusted key: %v (%T), want FailureReason", err, err)
	} else if reason, _, _ := fr.FailureReason(); reason != server.OutcomeKeyUntrusted {
		t.Fatalf("untrusted key reason = %q", reason)
	}

	// Host key change carries both fingerprints.
	other := newHostKey(t)
	req = srv.authReq("secret")
	req.TrustedHostKey = publicKeyText(other.PublicKey())
	_, err = m.DialSession(context.Background(), req)
	fr, ok = err.(server.FailureReason)
	if !ok {
		t.Fatalf("key change: %v (%T), want FailureReason", err, err)
	}
	reason, stored, candidate := fr.FailureReason()
	if reason != server.OutcomeKeyChanged ||
		stored != fingerprint(other.PublicKey()) ||
		candidate != fingerprint(srv.keys.host.PublicKey()) {
		t.Fatalf("key change = %q stored=%q candidate=%q", reason, stored, candidate)
	}
}

func TestDialSessionContextCancel(t *testing.T) {
	// A blackhole: dial succeeds at TCP, the SSH handshake hangs.
	blackhole, err := listenBlackhole()
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	host, port := splitAddr(t, blackhole.Addr().String())

	m := newManager(t, 30*time.Second, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if _, err := m.DialSession(ctx, server.TestRequest{Host: host, Port: port}); err == nil {
		t.Fatal("DialSession succeeded against a blackhole")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cancellation did not free the dial: %v", elapsed)
	}
}

func TestTerminalGoroutinesReturn(t *testing.T) {
	// Every dial + PTY + close cycle must not leave goroutines behind.
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.shellEcho = true
		s.exitOnInput = "exit\n"
	})
	m := newManager(t, 5*time.Second, 2*time.Second)

	before := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		tc := dialSession(t, m, srv)
		pty, err := tc.OpenPTY(context.Background(), 80, 24)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pty.Write([]byte("exit\n")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		for {
			if _, err := pty.Read(buf); err != nil {
				break
			}
		}
		if _, err := pty.Wait(); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		pty.Close()
	}
	// Wait briefly for the server side to reap its handlers, then allow
	// a generous margin for scheduler noise.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+5 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutines grew: before=%d after=%d", before, runtime.NumGoroutine())
}

// listenBlackhole accepts TCP connections but never speaks SSH.
func listenBlackhole() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn // hold the connection open silently
		}
	}()
	return ln, nil
}

// splitAddr splits "host:port" into the TestRequest field types.
func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	n := 0
	fmt.Sscanf(port, "%d", &n)
	return host, n
}

// readFull reads from the PTY until want has been seen in the stream.
func readFull(t *testing.T, pty PTY, buf []byte, want string) error {
	t.Helper()
	var acc strings.Builder
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			return readFullTimeout(acc.String(), want)
		default:
		}
		n, err := pty.Read(buf)
		if n > 0 {
			acc.Write(buf[:n])
			if strings.Contains(acc.String(), want) {
				return nil
			}
		}
		if err != nil {
			return readFullEOF(acc.String(), want, err)
		}
	}
}

func readFullTimeout(got, want string) error {
	return &readError{got: got, want: want, cause: "timeout"}
}

func readFullEOF(got, want string, cause error) error {
	return &readError{got: got, want: want, cause: cause.Error()}
}

type readError struct {
	got   string
	want  string
	cause string
}

func (e *readError) Error() string {
	return "waiting for " + e.want + " (" + e.cause + "): got " + e.got
}
