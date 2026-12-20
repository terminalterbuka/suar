package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// fakeSSHServer is an in-process SSH server driving every scenario.
type fakeSSHServer struct {
	addr string
	keys struct {
		host cryptossh.Signer
	}

	mu              sync.Mutex
	passwordCalls   int
	passwordOK      string
	disablePassword bool
	kbdInteractive  func(conn cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error)
	publicKeyOK     cryptossh.PublicKey

	// hangCommands freeze the session when run.
	hangCommands map[string]bool
	onExecStart  func(cmd string)
	// largeOutput makes "hostname" emit an oversized payload.
	largeOutput bool

	// Monitoring-scenario knobs.
	monitorReplies  map[string]monitorReply
	rejectExec      bool
	connections     int
	activeConns     int
	allowForwarding bool

	// PTY scenario knobs (terminal tests).
	rejectPTY bool // pty-req is refused
	hangPTY   bool // pty-req is never answered
	hangShell bool // shell starts but never outputs or exits
	shellEcho bool // shell echoes stdin back to stdout
	// shellBanner is written once when the shell starts.
	shellBanner string
	// exitOnInput closes the shell with shellExitStatus when stdin
	// contains this string (instead of echoing it).
	exitOnInput     string
	shellExitStatus int

	ptyRequests   []ptyRequest
	windowChanges []windowChange
	shellsStarted int
}

type monitorReply struct {
	out      string
	stderr   string
	exit     int
	noExit   bool
	streamFn func(cryptossh.Channel)
}

// ptyRequest captures a pty-req: term name and requested dimensions.
type ptyRequest struct {
	term string
	cols int
	rows int
}

// windowChange captures a window-change request.
type windowChange struct {
	cols int
	rows int
}

// parsePTYRequest decodes an RFC 4254 pty-req payload.
func parsePTYRequest(payload []byte) ptyRequest {
	if len(payload) < 4 {
		return ptyRequest{}
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if int(n) > len(payload)-4 || len(payload)-4-int(n) < 8 {
		return ptyRequest{}
	}
	term := string(payload[4 : 4+n])
	rest := payload[4+n:]
	return ptyRequest{
		term: term,
		cols: int(binary.BigEndian.Uint32(rest[0:4])),
		rows: int(binary.BigEndian.Uint32(rest[4:8])),
	}
}

// parseWindowChange decodes an RFC 4254 window-change payload.
func parseWindowChange(payload []byte) windowChange {
	if len(payload) < 8 {
		return windowChange{}
	}
	return windowChange{
		cols: int(binary.BigEndian.Uint32(payload[0:4])),
		rows: int(binary.BigEndian.Uint32(payload[4:8])),
	}
}

func (s *fakeSSHServer) ptyRequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ptyRequests)
}

func (s *fakeSSHServer) lastPTYRequest() (ptyRequest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ptyRequests) == 0 {
		return ptyRequest{}, false
	}
	return s.ptyRequests[len(s.ptyRequests)-1], true
}

func (s *fakeSSHServer) lastWindowChange() (windowChange, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.windowChanges) == 0 {
		return windowChange{}, false
	}
	return s.windowChanges[len(s.windowChanges)-1], true
}

func (s *fakeSSHServer) shellCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shellsStarted
}

func newHostKey(t *testing.T) cryptossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// startFakeSSHServer listens and serves in the background.
func startFakeSSHServer(t *testing.T, cfg func(*fakeSSHServer)) *fakeSSHServer {
	t.Helper()
	s := &fakeSSHServer{hangCommands: map[string]bool{}}
	s.keys.host = newHostKey(t)
	if cfg != nil {
		cfg(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.addr = ln.Addr().String()
	go s.acceptLoop(ln)
	return s
}

func (s *fakeSSHServer) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.connections++
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

func (s *fakeSSHServer) serverConfig() *cryptossh.ServerConfig {
	cfg := &cryptossh.ServerConfig{}
	cfg.AddHostKey(s.keys.host)
	if !s.disablePassword {
		cfg.PasswordCallback = func(conn cryptossh.ConnMetadata, password []byte) (*cryptossh.Permissions, error) {
			s.mu.Lock()
			s.passwordCalls++
			ok := s.passwordOK != "" && string(password) == s.passwordOK
			s.mu.Unlock()
			if !ok {
				return nil, fmt.Errorf("rejected")
			}
			return &cryptossh.Permissions{}, nil
		}
	}
	if s.kbdInteractive != nil {
		cfg.KeyboardInteractiveCallback = s.kbdInteractive
	}
	cfg.PublicKeyCallback = func(conn cryptossh.ConnMetadata, key cryptossh.PublicKey) (*cryptossh.Permissions, error) {
		s.mu.Lock()
		ok := s.publicKeyOK != nil && bytesEqual(s.publicKeyOK.Marshal(), key.Marshal())
		s.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("rejected")
		}
		return &cryptossh.Permissions{}, nil
	}
	return cfg
}

func (s *fakeSSHServer) activeConnCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeConns
}

func (s *fakeSSHServer) handleConn(conn net.Conn) {
	sconn, chans, reqs, err := cryptossh.NewServerConn(conn, s.serverConfig())
	if err != nil {
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	s.activeConns++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.activeConns--
		s.mu.Unlock()
		_ = conn.Close()
	}()
	go cryptossh.DiscardRequests(reqs)
	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			ch, incoming, err := newChan.Accept()
			if err != nil {
				continue
			}
			// Each session is handled concurrently: a stuck session must
			// never block the acceptance of new channels.
			go s.handleSession(sconn, ch, incoming)
		case "direct-tcpip":
			if !s.allowForwarding {
				_ = newChan.Reject(cryptossh.Prohibited, "forwarding disabled")
				continue
			}
			s.handleDirectTCPIP(newChan)
		default:
			_ = newChan.Reject(cryptossh.UnknownChannelType, "unsupported")
		}
	}
}

func (s *fakeSSHServer) handleDirectTCPIP(newChan cryptossh.NewChannel) {
	var msg struct {
		DestHost string
		DestPort uint32
		OrigHost string
		OrigPort uint32
	}
	if err := cryptossh.Unmarshal(newChan.ExtraData(), &msg); err != nil {
		_ = newChan.Reject(cryptossh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	remote, err := net.DialTimeout("tcp", net.JoinHostPort(msg.DestHost, fmt.Sprint(msg.DestPort)), 2*time.Second)
	if err != nil {
		_ = newChan.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := newChan.Accept()
	if err != nil {
		_ = remote.Close()
		return
	}
	go cryptossh.DiscardRequests(reqs)
	go func() {
		defer ch.Close()
		defer remote.Close()
		_, _ = io.Copy(remote, ch)
	}()
	go func() {
		defer ch.Close()
		defer remote.Close()
		_, _ = io.Copy(ch, remote)
	}()
}

// execPayload extracts the command from an exec request.
func execPayload(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if int(n) > len(payload)-4 {
		return ""
	}
	return string(payload[4 : 4+n])
}

func (s *fakeSSHServer) handleSession(_ *cryptossh.ServerConn, ch cryptossh.Channel, reqs <-chan *cryptossh.Request) {
	for req := range reqs {
		switch req.Type {
		case "exec":
			s.handleExec(ch, req)
		case "pty-req":
			if s.hangPTY {
				// Never reply: the client must free itself via
				// context cancellation.
				continue
			}
			p := parsePTYRequest(req.Payload)
			s.mu.Lock()
			s.ptyRequests = append(s.ptyRequests, p)
			s.mu.Unlock()
			_ = req.Reply(!s.rejectPTY, nil)
		case "window-change":
			w := parseWindowChange(req.Payload)
			s.mu.Lock()
			s.windowChanges = append(s.windowChanges, w)
			s.mu.Unlock()
			_ = req.Reply(false, nil)
		case "shell":
			s.mu.Lock()
			s.shellsStarted++
			s.mu.Unlock()
			_ = req.Reply(true, nil)
			go s.runShell(ch)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *fakeSSHServer) handleExec(ch cryptossh.Channel, req *cryptossh.Request) {
	cmd := execPayload(req.Payload)
	s.mu.Lock()
	reject := s.rejectExec
	reply, hasReply := s.monitorReplies[cmd]
	hang := s.hangCommands[cmd]
	onExecStart := s.onExecStart
	s.mu.Unlock()
	if reject {
		_ = req.Reply(false, nil)
		_ = ch.Close()
		return
	}
	_ = req.Reply(true, nil)
	if onExecStart != nil {
		onExecStart(cmd)
	}
	if hasReply {
		if reply.streamFn != nil {
			reply.streamFn(ch)
			return
		}
		if reply.out != "" {
			_, _ = ch.Write([]byte(reply.out))
		}
		if reply.stderr != "" {
			_, _ = ch.Stderr().Write([]byte(reply.stderr))
		}
		if !reply.noExit {
			sendExitStatus(ch, reply.exit)
		}
		_ = ch.Close()
		return
	}
	if hang {
		// Never reply: the client must free itself via timeout.
		select {}
	}

	out, exit := s.run(cmd)
	if out != "" {
		_, _ = ch.Write([]byte(out))
	}
	sendExitStatus(ch, exit)
	_ = ch.Close()
}

// runShell drives the fake interactive shell: optional banner, optional
// echo of stdin, optional sentinel-driven exit with a configured status.
func (s *fakeSSHServer) runShell(ch cryptossh.Channel) {
	if s.shellBanner != "" {
		_, _ = ch.Write([]byte(s.shellBanner))
	}
	if s.hangShell {
		// Never output again, never exit: the client must free itself
		// via cancellation.
		select {}
	}
	if !s.shellEcho && s.exitOnInput == "" {
		// A silent shell that waits for input forever.
		_, _ = io.Copy(io.Discard, ch)
		sendExitStatus(ch, s.shellExitStatus)
		_ = ch.Close()
		return
	}
	buf := make([]byte, 4096)
	for {
		n, err := ch.Read(buf)
		if n > 0 {
			data := buf[:n]
			if s.exitOnInput != "" && bytes.Contains(data, []byte(s.exitOnInput)) {
				sendExitStatus(ch, s.shellExitStatus)
				_ = ch.Close()
				return
			}
			if s.shellEcho {
				_, _ = ch.Write(data)
			}
		}
		if err != nil {
			break
		}
	}
	sendExitStatus(ch, s.shellExitStatus)
	_ = ch.Close()
}

func sendExitStatus(ch cryptossh.Channel, status int) {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], uint32(status))
	_, _ = ch.SendRequest("exit-status", false, encoded[:])
}

// run answers the detection command set; unknown commands fail.
func (s *fakeSSHServer) run(cmd string) (string, int) {
	switch {
	case cmd == "hostname" && s.largeOutput:
		return strings.Repeat("x", 128<<10), 0
	case cmd == "uname -s -r -m":
		return "Linux 6.12.0 x86_64\n", 0
	case cmd == "hostname":
		return "srv1.internal\n", 0
	case cmd == "cat /etc/os-release":
		return "NAME=\"Fedora Linux\"\nPRETTY_NAME=\"Fedora Linux 42\"\n", 0
	case cmd == "uname -s":
		return "Linux\n", 0
	case cmd == "command -v docker":
		return "/usr/bin/docker\n", 0
	case cmd == "docker --version":
		return "Docker version 27.3.1, build abcdef\n", 0
	case cmd == "command -v systemctl", cmd == "command -v podman",
		cmd == "command -v journalctl", cmd == "command -v sftp",
		cmd == "command -v rpm-ostree", cmd == "podman --version":
		return "", 1
	case len(cmd) > 6 && cmd[:7] == "command":
		return "", 1
	default:
		return "", 1
	}
}

func (s *fakeSSHServer) passwordAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.passwordCalls
}

// testRequest builds a scan request for the fake server.
func (s *fakeSSHServer) scanReq() server.TestRequest {
	host, port, _ := net.SplitHostPort(s.addr)
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	return server.TestRequest{Host: host, Port: portNum}
}

// testRequestWithAuth adds username + password credential.
func (s *fakeSSHServer) authReq(password string) server.TestRequest {
	req := s.scanReq()
	req.Username = "root"
	req.TrustedHostKey = publicKeyText(s.keys.host.PublicKey())
	req.Credential = server.CredentialPayload{Version: server.PayloadVersion, Type: server.AuthMethodPassword, Password: password}
	return req
}

func newManager(t *testing.T, connect, command time.Duration) *Manager {
	t.Helper()
	m := NewManager(connect, command)
	m.SetClock(func() time.Time { return time.Now() })
	return m
}

func mustScan(t *testing.T, m *Manager, req server.TestRequest) server.ScanResult {
	t.Helper()
	res, err := m.ScanHostKey(context.Background(), req)
	if err != nil {
		t.Fatalf("ScanHostKey: %v", err)
	}
	return res
}

func TestScanCapturesCandidate(t *testing.T) {
	srv := startFakeSSHServer(t, nil)
	m := newManager(t, 5*time.Second, 2*time.Second)

	res := mustScan(t, m, srv.scanReq())
	if res.Reason != server.ScanReasonFound {
		t.Fatalf("reason = %q", res.Reason)
	}
	if res.Fingerprint != fingerprint(srv.keys.host.PublicKey()) {
		t.Fatalf("fingerprint = %q, want server host key fingerprint", res.Fingerprint)
	}
	if res.KeyType != "ssh-ed25519" {
		t.Fatalf("key type = %q", res.KeyType)
	}
	// The scan never authenticated.
	if n := srv.passwordAttempts(); n != 0 {
		t.Fatalf("scan performed %d auth attempts", n)
	}
}

func TestScanUnreachable(t *testing.T) {
	// A closed port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	host, port, _ := net.SplitHostPort(addr)
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)
	m := newManager(t, 5*time.Second, 2*time.Second)
	res, err := m.ScanHostKey(context.Background(), server.TestRequest{Host: host, Port: portNum})
	if err != nil {
		t.Fatalf("ScanHostKey: %v", err)
	}
	if res.Reason != server.OutcomeUnreachable {
		t.Fatalf("reason = %q, want unreachable", res.Reason)
	}
}

func TestConnectTimeoutIsOverallBudget(t *testing.T) {
	// A listener that accepts TCP but never speaks: dial succeeds, the
	// handshake hangs; the single budget must end the attempt.
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	go func() {
		for {
			conn, err := blackhole.Accept()
			if err != nil {
				return
			}
			// Hold the connection open silently.
			_ = conn
		}
	}()

	host, port, _ := net.SplitHostPort(blackhole.Addr().String())
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)

	m := newManager(t, 400*time.Millisecond, time.Second)
	start := time.Now()
	res, err := m.ScanHostKey(context.Background(), server.TestRequest{Host: host, Port: portNum})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ScanHostKey: %v", err)
	}
	if res.Reason != server.OutcomeTimeout {
		t.Fatalf("reason = %q, want timeout", res.Reason)
	}
	if elapsed < 350*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("elapsed = %v, want roughly the 400ms budget", elapsed)
	}
}

func TestContextCancelFreesBlockedHandshake(t *testing.T) {
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	go func() {
		for {
			conn, err := blackhole.Accept()
			if err != nil {
				return
			}
			_ = conn
		}
	}()
	host, port, _ := net.SplitHostPort(blackhole.Addr().String())
	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)

	m := newManager(t, 30*time.Second, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	res, err := m.ScanHostKey(ctx, server.TestRequest{Host: host, Port: portNum})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ScanHostKey: %v", err)
	}
	if res.Reason != server.OutcomeTimeout {
		t.Fatalf("reason = %q, want timeout", res.Reason)
	}
	// Freed by cancellation, not by the 30s budget.
	if elapsed > 5*time.Second {
		t.Fatalf("cancellation did not free the handshake: elapsed = %v", elapsed)
	}
}

func TestAuthFailure(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "right" })
	m := newManager(t, 5*time.Second, 2*time.Second)

	res, err := m.Test(context.Background(), srv.authReq("wrong"))
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if res.Reason != server.OutcomeAuthFailed || res.Reachable {
		t.Fatalf("res = %+v, want auth_failed", res)
	}
	if n := srv.passwordAttempts(); n == 0 {
		t.Fatal("server saw no auth attempt")
	}
}

func TestPasswordAuthConnected(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "secret" })
	m := newManager(t, 5*time.Second, 2*time.Second)

	res, err := m.Test(context.Background(), srv.authReq("secret"))
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if !res.Reachable || res.Reason != server.OutcomeConnected {
		t.Fatalf("res = %+v, want connected", res)
	}
	if res.System.OS != "Fedora Linux 42" || res.System.Kernel != "6.12.0" ||
		res.System.Arch != "x86_64" || res.System.Hostname != "srv1.internal" {
		t.Fatalf("system = %+v", res.System)
	}
	if res.Latency <= 0 {
		t.Fatal("latency not recorded")
	}
	byName := map[string]server.Capability{}
	for _, c := range res.Capabilities {
		byName[c.Capability] = c
	}
	if !byName[CapDocker].Available || byName[CapDocker].Version != "Docker version 27.3.1, build abcdef" {
		t.Fatalf("docker capability = %+v", byName[CapDocker])
	}
	if byName[CapSystemctl].Available || byName[CapSystemctl].Version != "" {
		t.Fatalf("systemctl capability = %+v", byName[CapSystemctl])
	}
	if len(res.Capabilities) != 6 {
		t.Fatalf("capability count = %d", len(res.Capabilities))
	}
}

func TestHostKeyChanged(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "secret" })
	m := newManager(t, 5*time.Second, 2*time.Second)

	// Trust a DIFFERENT key than the server presents.
	other := newHostKey(t)
	req := srv.authReq("secret")
	req.TrustedHostKey = publicKeyText(other.PublicKey())

	before := srv.passwordAttempts()
	res, err := m.Test(context.Background(), req)
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if res.Reason != server.OutcomeKeyChanged || !res.Reachable {
		t.Fatalf("res = %+v, want host_key_changed", res)
	}
	if res.StoredFingerprint != fingerprint(other.PublicKey()) {
		t.Fatalf("stored = %q", res.StoredFingerprint)
	}
	if res.CandidateFingerprint != fingerprint(srv.keys.host.PublicKey()) {
		t.Fatalf("candidate = %q", res.CandidateFingerprint)
	}
	// Rejected before authentication.
	if n := srv.passwordAttempts(); n != before {
		t.Fatal("authentication attempted despite host key mismatch")
	}
}

func TestHostKeyUntrustedOutcome(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "secret" })
	m := newManager(t, 5*time.Second, 2*time.Second)

	req := srv.authReq("secret")
	req.TrustedHostKey = "" // untrusted
	res, err := m.Test(context.Background(), req)
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if res.Reason != server.OutcomeKeyUntrusted {
		t.Fatalf("res = %+v", res)
	}
	if n := srv.passwordAttempts(); n != 0 {
		t.Fatal("authentication attempted without trusted host key")
	}
}

func TestKeyAuthWithPassphrase(t *testing.T) {
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := cryptossh.MarshalPrivateKeyWithPassphrase(clientPriv, "", []byte("keypass"))
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(block))

	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.publicKeyOK = signer.PublicKey() })
	m := newManager(t, 5*time.Second, 2*time.Second)

	req := srv.authReq("")
	req.Credential = server.CredentialPayload{
		Version: server.PayloadVersion, Type: server.AuthMethodSSHKey,
		PrivateKeyPEM: pemText, Passphrase: "keypass",
	}
	res, err := m.Test(context.Background(), req)
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if !res.Reachable || res.Reason != server.OutcomeConnected {
		t.Fatalf("res = %+v, want connected via key", res)
	}
}

func TestKeyAuthWithoutPassphrase(t *testing.T) {
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := cryptossh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(block))

	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.publicKeyOK = signer.PublicKey() })
	m := newManager(t, 5*time.Second, 2*time.Second)

	req := srv.authReq("")
	req.Credential = server.CredentialPayload{
		Version: server.PayloadVersion, Type: server.AuthMethodSSHKey,
		PrivateKeyPEM: pemText,
	}
	res, err := m.Test(context.Background(), req)
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if !res.Reachable || res.Reason != server.OutcomeConnected {
		t.Fatalf("res = %+v", res)
	}
}

func TestBrokenCredentialIsOutcomeNotError(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) { s.passwordOK = "secret" })
	m := newManager(t, 5*time.Second, 2*time.Second)

	req := srv.authReq("")
	req.Credential = server.CredentialPayload{
		Version: server.PayloadVersion, Type: server.AuthMethodSSHKey,
		PrivateKeyPEM: "not a pem key at all",
	}
	res, err := m.Test(context.Background(), req)
	if err != nil {
		t.Fatalf("broken credential returned error: %v", err)
	}
	if res.Reason != server.OutcomeCredentialError {
		t.Fatalf("res = %+v", res)
	}
}

func TestCommandTimeoutFreesLocalWait(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.hangCommands["uname -s -r -m"] = true
	})
	m := newManager(t, 5*time.Second, 300*time.Millisecond)

	req := srv.authReq("secret")
	start := time.Now()
	res, err := m.Test(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	// The hung detection command failed but the outcome stays connected
	// (partial detection): system fields that did not complete are empty.
	if !res.Reachable || res.Reason != server.OutcomeConnected {
		t.Fatalf("res = %+v err = %v", res, err)
	}
	if res.System.Kernel != "" {
		t.Fatalf("hung command produced data: %+v", res.System)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("command timeout did not free the wait: %v", elapsed)
	}
}

func TestRunCommandRecoverableAfterTimeout(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.hangCommands["hostname"] = true
	})
	m := newManager(t, 10*time.Second, 300*time.Millisecond)

	client, _, _, err := m.connect(context.Background(), srv.authReq("secret"), false,
		[]cryptossh.AuthMethod{cryptossh.Password("secret")})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	// Hanging command times out locally.
	if _, err := m.runCommand(context.Background(), client, "hostname"); err == nil {
		t.Fatal("hung command did not time out")
	}
	// The same client still serves new sessions.
	out, err := m.runCommand(context.Background(), client, "uname -s -r -m")
	if err != nil {
		t.Fatalf("subsequent command: %v", err)
	}
	if out != "Linux 6.12.0 x86_64\n" {
		t.Fatalf("out = %q", out)
	}
}

func TestRunCommandOutputCap(t *testing.T) {
	srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "secret"
		s.largeOutput = true
	})
	m := newManager(t, 5*time.Second, 2*time.Second)
	client, _, _, err := m.connect(context.Background(), srv.authReq("secret"), false,
		[]cryptossh.AuthMethod{cryptossh.Password("secret")})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if _, err := m.runCommand(context.Background(), client, "hostname"); !errors.Is(err, errOutputCap) {
		t.Fatalf("err = %v, want errOutputCap", err)
	}
}

func TestKeyboardInteractivePasswordFallback(t *testing.T) {
	t.Run("single non-echo password prompt succeeds and wrong password fails", func(t *testing.T) {
		srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
			s.disablePassword = true
			s.passwordOK = "secret"
			s.kbdInteractive = func(conn cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
				answers, err := client("", "", []string{"Password: "}, []bool{false})
				if err != nil {
					return nil, err
				}
				if len(answers) != 1 || answers[0] != s.passwordOK {
					return nil, fmt.Errorf("rejected")
				}
				return &cryptossh.Permissions{}, nil
			}
		})
		m := newManager(t, 5*time.Second, 2*time.Second)

		res, err := m.Test(context.Background(), srv.authReq("secret"))
		if err != nil {
			t.Fatalf("Test valid: %v", err)
		}
		if !res.Reachable || res.Reason != server.OutcomeConnected {
			t.Fatalf("valid res = %+v, want connected", res)
		}

		res, err = m.Test(context.Background(), srv.authReq("wrong"))
		if err != nil {
			t.Fatalf("Test wrong: %v", err)
		}
		if res.Reason != server.OutcomeAuthFailed || res.Reachable {
			t.Fatalf("wrong res = %+v, want auth_failed", res)
		}
	})

	t.Run("multi-question prompt rejected", func(t *testing.T) {
		srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
			s.disablePassword = true
			s.kbdInteractive = func(conn cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
				_, err := client("", "", []string{"Password: ", "OTP: "}, []bool{false, false})
				return nil, err
			}
		})
		m := newManager(t, 5*time.Second, 2*time.Second)
		res, err := m.Test(context.Background(), srv.authReq("secret"))
		if err != nil {
			t.Fatalf("Test: %v", err)
		}
		if res.Reason != server.OutcomeAuthFailed || res.Reachable {
			t.Fatalf("res = %+v, want auth_failed", res)
		}
	})

	t.Run("echo-enabled prompt rejected", func(t *testing.T) {
		srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
			s.disablePassword = true
			s.kbdInteractive = func(conn cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
				_, err := client("", "", []string{"Password: "}, []bool{true})
				return nil, err
			}
		})
		m := newManager(t, 5*time.Second, 2*time.Second)
		res, err := m.Test(context.Background(), srv.authReq("secret"))
		if err != nil {
			t.Fatalf("Test: %v", err)
		}
		if res.Reason != server.OutcomeAuthFailed || res.Reachable {
			t.Fatalf("res = %+v, want auth_failed", res)
		}
	})

	for _, prompt := range []string{"Verification code: ", "Enter OTP password: "} {
		t.Run("mfa prompt rejected "+prompt, func(t *testing.T) {
			p := prompt
			srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
				s.disablePassword = true
				s.kbdInteractive = func(conn cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
					_, err := client("", "", []string{p}, []bool{false})
					return nil, err
				}
			})
			m := newManager(t, 5*time.Second, 2*time.Second)
			res, err := m.Test(context.Background(), srv.authReq("secret"))
			if err != nil {
				t.Fatalf("Test: %v", err)
			}
			if res.Reason != server.OutcomeAuthFailed || res.Reachable {
				t.Fatalf("prompt %q res = %+v, want auth_failed", p, res)
			}
		})
	}

	for _, round2 := range []string{"One-time code: ", "Password: "} {
		t.Run("two-step PAM challenge round 2 rejected "+round2, func(t *testing.T) {
			r2 := round2
			var round1Answered, round2Rejected bool
			done := make(chan struct{})
			srv := startFakeSSHServer(t, func(s *fakeSSHServer) {
				s.disablePassword = true
				s.kbdInteractive = func(conn cryptossh.ConnMetadata, client cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
					defer close(done)
					ans1, err := client("", "", []string{"Password: "}, []bool{false})
					if err != nil || len(ans1) != 1 || ans1[0] != "secret" {
						return nil, fmt.Errorf("round 1 failed: %v", err)
					}
					round1Answered = true
					_, err = client("", "", []string{r2}, []bool{false})
					if err != nil {
						round2Rejected = true
						return nil, err
					}
					return &cryptossh.Permissions{}, nil
				}
			})
			m := newManager(t, 5*time.Second, 2*time.Second)
			res, err := m.Test(context.Background(), srv.authReq("secret"))
			if err != nil {
				t.Fatalf("Test: %v", err)
			}
			<-done
			if !round1Answered {
				t.Fatal("round 1 password prompt was not answered")
			}
			if !round2Rejected {
				t.Fatalf("round 2 prompt %q was not rejected", r2)
			}
			if res.Reason != server.OutcomeAuthFailed || res.Reachable {
				t.Fatalf("res = %+v, want auth_failed", res)
			}
		})
	}
}

func waitForActiveConns(t *testing.T, timeout time.Duration, jump *fakeSSHServer, wantJump int, target *fakeSSHServer, wantTarget int, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if jump.activeConnCount() == wantJump && target.activeConnCount() == wantTarget {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s: jump=%d target=%d, want %d/%d", msg, jump.activeConnCount(), target.activeConnCount(), wantJump, wantTarget)
}

func TestJumpHostConnectionsAndCleanup(t *testing.T) {
	jump := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "jump-secret"
		s.allowForwarding = true
	})
	target := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "target-secret"
		s.monitorReplies = map[string]monitorReply{
			"echo ok": {out: "ok\n"},
		}
	})

	jumpHost, jumpPortStr, err := net.SplitHostPort(jump.addr)
	if err != nil {
		t.Fatal(err)
	}
	jumpPort, err := strconv.Atoi(jumpPortStr)
	if err != nil {
		t.Fatal(err)
	}
	jumpReq := &server.JumpHostRequest{
		Host:           jumpHost,
		Port:           jumpPort,
		Username:       "bastion",
		TrustedHostKey: publicKeyText(jump.keys.host.PublicKey()),
		Credential:     server.CredentialPayload{Version: 1, Type: server.AuthMethodPassword, Password: "jump-secret"},
	}

	m := newManager(t, 5*time.Second, 2*time.Second)

	t.Run("ScanHostKey and Test succeed via jump host and close both connections", func(t *testing.T) {
		scanReq := target.scanReq()
		scanReq.JumpHost = jumpReq
		scanRes, err := m.ScanHostKey(context.Background(), scanReq)
		if err != nil {
			t.Fatalf("ScanHostKey via jump: %v", err)
		}
		if scanRes.Reason != server.ScanReasonFound || scanRes.Key == "" {
			t.Fatalf("scanRes = %+v, want found", scanRes)
		}

		testReq := target.authReq("target-secret")
		testReq.JumpHost = jumpReq
		res, err := m.Test(context.Background(), testReq)
		if err != nil {
			t.Fatalf("Test via jump: %v", err)
		}
		if !res.Reachable || res.Reason != server.OutcomeConnected {
			t.Fatalf("res = %+v, want connected", res)
		}

		waitForActiveConns(t, 2*time.Second, jump, 0, target, 0, "leaked active connections")
	})

	t.Run("DialSession and Monitor.Dial work via jump host and Close releases jump connection", func(t *testing.T) {
		req := target.authReq("target-secret")
		req.JumpHost = jumpReq

		client, err := m.DialSession(context.Background(), req)
		if err != nil {
			t.Fatalf("DialSession via jump: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		waitForActiveConns(t, 2*time.Second, jump, 1, target, 1, "active during session")
		if err := client.Close(); err != nil {
			t.Fatalf("client.Close: %v", err)
		}

		waitForActiveConns(t, 2*time.Second, jump, 0, target, 0, "leaked active connections after Close")

		mon := NewMonitor(5*time.Second, 2*time.Second)
		sess, err := mon.Dial(context.Background(), req)
		if err != nil {
			t.Fatalf("Monitor.Dial via jump: %v", err)
		}
		t.Cleanup(func() { _ = sess.Close() })
		res, err := sess.Exec(context.Background(), "echo", []string{"ok"}, server.NewOutputBudget(64<<10))
		if err != nil || string(res.Stdout) != "ok\n" {
			t.Fatalf("Monitor.Exec = %+v err=%v", res, err)
		}
		_ = sess.Close()
		waitForActiveConns(t, 2*time.Second, jump, 0, target, 0, "leaked active connections after Monitor.Close")
	})

	t.Run("distinguishes jump host vs target errors and cleans up on mid-flight target failure", func(t *testing.T) {
		badJump := *jumpReq
		badJump.Credential = server.CredentialPayload{Version: 1, Type: server.AuthMethodPassword, Password: "wrong"}
		req := target.authReq("target-secret")
		req.JumpHost = &badJump
		if _, _, _, err := m.connect(context.Background(), req, false, []cryptossh.AuthMethod{cryptossh.Password("target-secret")}); err == nil || !strings.Contains(err.Error(), "jump host:") {
			t.Fatalf("err = %v, want jump host prefix", err)
		}

		badTargetReq := target.authReq("wrong-target-secret")
		badTargetReq.JumpHost = jumpReq
		if _, _, _, err := m.connect(context.Background(), badTargetReq, false, []cryptossh.AuthMethod{cryptossh.Password("wrong-target-secret")}); err == nil || !strings.Contains(err.Error(), "target via jump host:") {
			t.Fatalf("err = %v, want target via jump host prefix", err)
		}

		waitForActiveConns(t, 2*time.Second, jump, 0, target, 0, "leaked active connections after target failure")
	})
}

// TestMultiHopJumpChain pins the v1.7.0 flat multi-hop dialer: hop 1 -> hop 2
// -> target succeeds, failures name the failing hop, and a failure at a later
// hop closes the earlier hop connections.
func TestMultiHopJumpChain(t *testing.T) {
	hop1 := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "hop1-secret"
		s.allowForwarding = true
	})
	hop2 := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "hop2-secret"
		s.allowForwarding = true
	})
	target := startFakeSSHServer(t, func(s *fakeSSHServer) {
		s.passwordOK = "target-secret"
	})

	mkHop := func(srv *fakeSSHServer, name, user, secret string) server.JumpHostRequest {
		host, portStr, err := net.SplitHostPort(srv.addr)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		return server.JumpHostRequest{
			Name: name, Host: host, Port: port, Username: user,
			TrustedHostKey: publicKeyText(srv.keys.host.PublicKey()),
			Credential:     server.CredentialPayload{Version: 1, Type: server.AuthMethodPassword, Password: secret},
		}
	}
	h1 := mkHop(hop1, "edge", "bastion", "hop1-secret")
	h2 := mkHop(hop2, "internal", "bastion2", "hop2-secret")
	m := newManager(t, 5*time.Second, 2*time.Second)

	req := target.authReq("target-secret")
	req.JumpHosts = []server.JumpHostRequest{h1, h2}

	t.Run("2-hop chain succeeds and releases every hop on Close", func(t *testing.T) {
		client, err := m.DialSession(context.Background(), req)
		if err != nil {
			t.Fatalf("DialSession 2-hop: %v", err)
		}
		if got := hop1.activeConnCount(); got != 1 {
			t.Fatalf("hop1 active = %d, want 1", got)
		}
		if err := client.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if hop1.activeConnCount() == 0 && hop2.activeConnCount() == 0 && target.activeConnCount() == 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("leaked connections: hop1=%d hop2=%d target=%d", hop1.activeConnCount(), hop2.activeConnCount(), target.activeConnCount())
	})

	t.Run("failure at hop 2 names hop 2/3 and closes hop 1", func(t *testing.T) {
		bad := req
		bad.JumpHosts = []server.JumpHostRequest{h1, h2}
		bad.JumpHosts[1].Credential.Password = "wrong"
		_, _, _, err := m.connect(context.Background(), bad, false, []cryptossh.AuthMethod{cryptossh.Password("target-secret")})
		if err == nil {
			t.Fatal("expected hop 2 failure")
		}
		var he *hopError
		if !errors.As(err, &he) || he.Hop != 2 || he.Total != 2 || he.Name != "internal" || he.Phase != "authentication" {
			t.Fatalf("err = %v, want hop 2/2 internal authentication", err)
		}
		if !strings.Contains(err.Error(), "hop 2/2 (internal): authentication") {
			t.Fatalf("err text = %q", err.Error())
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if hop1.activeConnCount() == 0 && hop2.activeConnCount() == 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("leaked connections after hop 2 failure: hop1=%d hop2=%d", hop1.activeConnCount(), hop2.activeConnCount())
	})

	t.Run("failure at target names target and closes all hops", func(t *testing.T) {
		bad := req
		bad.JumpHosts = []server.JumpHostRequest{h1, h2}
		_, _, _, err := m.connect(context.Background(), bad, false, []cryptossh.AuthMethod{cryptossh.Password("wrong")})
		var he *hopError
		if !errors.As(err, &he) || he.Hop != 3 || he.Total != 3 || he.Name != "target" {
			t.Fatalf("err = %v, want hop 3/3 target", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if hop1.activeConnCount() == 0 && hop2.activeConnCount() == 0 && target.activeConnCount() == 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("leaked connections after target failure: hop1=%d hop2=%d target=%d", hop1.activeConnCount(), hop2.activeConnCount(), target.activeConnCount())
	})
}
