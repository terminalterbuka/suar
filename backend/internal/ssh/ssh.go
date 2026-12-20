// Package ssh implements the connectivity layer: host-key scans,
// authenticated connection tests and capability detection. It implements
// the server.Scanner and server.Connector interfaces.
//
// Lifecycle rules (see ADR-010 and docs/SECURITY.md):
//
//   - SUAR_SSH_CONNECT_TIMEOUT is one overall budget for TCP dial,
//     protocol handshake and authentication, which run as a single
//     process in ssh.NewClientConn. The same absolute deadline governs
//     the whole attempt; it is cleared after the connection is up so it
//     cannot disturb later command sessions.
//   - Context cancellation frees local waits: a watcher closes the
//     underlying connection while the handshake or authentication blocks,
//     and closes the session while a command runs.
//   - Every error path closes its resources through layered defers.
//   - Terminating a remote process is best-effort: closing a session
//     stops the local wait but does not guarantee the remote process
//     stops immediately.
package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// Manager is the SSH connectivity implementation.
type Manager struct {
	connectTimeout time.Duration
	commandTimeout time.Duration
	// now is injectable for latency tests.
	now func() time.Time
}

// NewManager builds the manager around the configured budgets.
func NewManager(connectTimeout, commandTimeout time.Duration) *Manager {
	return &Manager{connectTimeout: connectTimeout, commandTimeout: commandTimeout, now: time.Now}
}

// SetClock replaces the time source (tests only).
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

// Compile-time interface conformance.
var (
	_ server.Scanner   = (*Manager)(nil)
	_ server.Connector = (*Manager)(nil)
)

// sentinel errors carrying structured handshake outcomes; the Manager
// converts them into TestResult reasons.
var (
	// errCaptureDone ends a scan handshake after the key was recorded.
	errCaptureDone = errors.New("host key captured")
	// errHostKeyUntrusted reports a connection without a trusted key.
	errHostKeyUntrusted = errors.New("host key is not trusted")
	// errHostKeyChanged reports a host key different from the stored one;
	// details are attached via wrapErr.
	errHostKeyChanged = errors.New("host key changed")
)

// wrapErr attaches detail strings to a sentinel without changing its
// identity for errors.Is.
type wrapErr struct {
	sentinel error
	detail   []string
}

func (w *wrapErr) Error() string {
	out := w.sentinel.Error()
	for _, d := range w.detail {
		out += ": " + d
	}
	return out
}

func (w *wrapErr) Unwrap() error { return w.sentinel }

// fingerprint returns the OpenSSH-style SHA256 fingerprint of a key.
func fingerprint(key cryptossh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// publicKeyText renders a key in authorized_keys format (no comment).
func publicKeyText(key cryptossh.PublicKey) string {
	return key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
}

// keyContext bundles per-attempt state for the host-key callbacks.
type keyContext struct {
	trusted cryptossh.PublicKey // nil when nothing is trusted
	// captured records the wire key for scans.
	captured cryptossh.PublicKey
}

// callback returns the HostKeyCallback for the attempt mode. It never
// trusts an unknown key: scans reject everything after recording; tests
// verify strictly against the stored key.
func (kc *keyContext) callback(scanOnly bool) cryptossh.HostKeyCallback {
	return func(_ string, _ net.Addr, key cryptossh.PublicKey) error {
		if scanOnly {
			kc.captured = key
			// Always reject: the scan must not authenticate.
			return errCaptureDone
		}
		if kc.trusted == nil {
			return errHostKeyUntrusted
		}
		if !bytesEqual(kc.trusted.Marshal(), key.Marshal()) {
			return &wrapErr{
				sentinel: errHostKeyChanged,
				detail:   []string{"stored " + fingerprint(kc.trusted), "candidate " + fingerprint(key)},
			}
		}
		return nil
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Internal phase markers let the monitoring classifier distinguish a dial
// failure from a handshake failure without inspecting driver text.
var (
	errDialPhase      = errors.New("dial phase")
	errHandshakePhase = errors.New("handshake phase")
)

// connect performs the whole connection attempt under one deadline:
// context with absolute deadline → TCP dial → SetDeadline (same absolute
// value) → NewClientConn (handshake + authentication in one process).
// On success the deadline is cleared and the caller owns the client. The
// The connect function classifies budget timeouts itself: the SSH
// library flattens i/o-timeout errors with %v, so the attempt deadline
// is attached to every error before the deferred cancel() can hide it.
// The returned caller context is the one passed in.
func (m *Manager) connect(ctx context.Context, req server.TestRequest, scanOnly bool,
	authMethods []cryptossh.AuthMethod) (*cryptossh.Client, *keyContext, context.Context, error) {
	return connectWith(ctx, req, scanOnly, authMethods, m.connectTimeout, m.now)
}

// connectWith owns one connection attempt with explicit budgets so a second,
// monitoring-specific manager can reuse the exact same strict host-key and
// cancellation discipline without sharing terminal timeouts.
// hopError carries structured per-hop failure metadata. Hop numbers are
// 1-based; the target of a chained attempt is hop N+1 of N+1 and named
// "target".
type hopError struct {
	Hop   int
	Total int
	Name  string
	Phase string
	Err   error
}

func (e *hopError) Error() string {
	name := e.Name
	if name == "" {
		name = "jump"
	}
	return fmt.Sprintf("hop %d/%d (%s): %s: %v", e.Hop, e.Total, name, e.Phase, e.Err)
}

func (e *hopError) Unwrap() error { return e.Err }

// hopPhase classifies a failed hop attempt into a human-readable phase.
func hopPhase(err error) string {
	switch {
	case errors.Is(err, errDialPhase):
		return "connection"
	case isAuthFailure(err):
		return "authentication"
	case errors.Is(err, errHandshakePhase):
		return "handshake"
	default:
		return "connection"
	}
}

// chainAddrs are the ordered addresses and names of a jump-host chain.
func connectWith(ctx context.Context, req server.TestRequest, scanOnly bool,
	authMethods []cryptossh.AuthMethod, connectTimeout time.Duration,
	now func() time.Time) (*cryptossh.Client, *keyContext, context.Context, error) {

	callerCtx := ctx
	deadline := now().Add(connectTimeout)
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	attemptCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	targetAddr := net.JoinHostPort(req.Host, fmt.Sprint(req.Port))
	hops := req.JumpHosts
	if len(hops) == 0 && req.JumpHost != nil {
		hops = []server.JumpHostRequest{*req.JumpHost}
	}
	if len(hops) == 0 {
		var d net.Dialer
		dialFn := func(c context.Context, addr string) (net.Conn, error) {
			return d.DialContext(c, "tcp", addr)
		}
		client, kc, err := dialSSHClient(attemptCtx, deadline, dialFn, targetAddr, req.Username, req.TrustedHostKey, scanOnly, authMethods, nil)
		return client, kc, callerCtx, err
	}

	var d net.Dialer
	dialFn := func(c context.Context, addr string) (net.Conn, error) {
		return d.DialContext(c, "tcp", addr)
	}
	var prev *cryptossh.Client
	// closeChain tears the chain down in reverse order (innermost last hop
	// first, back to hop 1). Each chained client also cascades on Close, so
	// closing the last hop is sufficient; the loop makes the order explicit.
	closeChain := func() {
		if prev != nil {
			_ = prev.Close()
		}
	}
	defer func() {
		if prev != nil {
			closeChain()
		}
	}()

	for i := range hops {
		hop := hops[i]
		phaseName := hop.Name
		if phaseName == "" {
			phaseName = hop.Host
		}
		jumpMethods, err := authMethodsFromPayload(hop.Credential)
		if err != nil {
			closeChain()
			prev = nil
			return nil, &keyContext{}, callerCtx, fmt.Errorf("jump host: %w", &hopError{
				Hop: i + 1, Total: len(hops), Name: phaseName, Phase: "credential", Err: err,
			})
		}
		hopDialFn := dialFn
		if prev != nil {
			hopDialFn = tunnelDialer(prev)
		}
		hopClient, _, err := dialSSHClient(attemptCtx, deadline, hopDialFn,
			net.JoinHostPort(hop.Host, fmt.Sprint(hop.Port)), hop.Username, hop.TrustedHostKey,
			false, jumpMethods, prev)
		if err != nil {
			closeChain()
			prev = nil
			return nil, &keyContext{}, callerCtx, fmt.Errorf("jump host: %w", &hopError{
				Hop: i + 1, Total: len(hops), Name: phaseName, Phase: hopPhase(err), Err: err,
			})
		}
		prev = hopClient
	}

	tunnelDialFn := tunnelDialer(prev)
	client, kc, err := dialSSHClient(attemptCtx, deadline, tunnelDialFn, targetAddr, req.Username, req.TrustedHostKey, scanOnly, authMethods, prev)
	if err != nil {
		closeChain()
		prev = nil
		return nil, kc, callerCtx, fmt.Errorf("target via jump host: %w", &hopError{
			Hop: len(hops) + 1, Total: len(hops) + 1, Name: "target", Phase: hopPhase(err), Err: err,
		})
	}
	prev = nil // ownership handed to the target client (jumpSSHConn)
	return client, kc, callerCtx, nil
}

// tunnelDialer dials target addresses through an upstream ssh.Client and
// closes that upstream client if the attempt context is cancelled mid-dial.
func tunnelDialer(upstream *cryptossh.Client) func(context.Context, string) (net.Conn, error) {
	return func(c context.Context, addr string) (net.Conn, error) {
		done := make(chan struct{})
		go func() {
			select {
			case <-c.Done():
				_ = upstream.Close()
			case <-done:
			}
		}()
		stop := sync.OnceFunc(func() { close(done) })
		defer stop()
		return upstream.DialContext(c, "tcp", addr)
	}
}

// jumpSSHConn wraps the target ssh.Conn so closing the target client also
// closes the tunneled net.Conn and the underlying jump-host ssh.Client.
type jumpSSHConn struct {
	cryptossh.Conn
	tunnelConn net.Conn
	jumpClient *cryptossh.Client
	closeOnce  sync.Once
	closeErr   error
}

func (c *jumpSSHConn) Close() error {
	c.closeOnce.Do(func() {
		var errs []error
		if c.Conn != nil {
			if err := c.Conn.Close(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if c.tunnelConn != nil {
			if err := c.tunnelConn.Close(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if c.jumpClient != nil {
			if err := c.jumpClient.Close(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

func authMethodsFromPayload(cred server.CredentialPayload) ([]cryptossh.AuthMethod, error) {
	return authMethods(cred)
}

func dialSSHClient(ctx context.Context, deadline time.Time,
	dialFn func(context.Context, string) (net.Conn, error),
	addr, username, trustedHostKey string, scanOnly bool,
	authMethods []cryptossh.AuthMethod, jumpClient *cryptossh.Client) (*cryptossh.Client, *keyContext, error) {

	// annotate folds the attempt-context state into err while both
	// remain linkable for errors.Is (Go supports multiple %w).
	annotate := func(err error) error {
		if derr := ctx.Err(); derr != nil {
			return fmt.Errorf("%w: %w", err, derr)
		}
		return err
	}

	kc := &keyContext{}
	if trustedHostKey != "" && !scanOnly {
		trusted, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(trustedHostKey))
		if err != nil {
			return nil, kc, fmt.Errorf("stored host key is not parseable: %w", err)
		}
		kc.trusted = trusted
	}

	rawConn, err := dialFn(ctx, addr)
	if err != nil {
		return nil, kc, fmt.Errorf("%w: %w", errDialPhase, annotate(err))
	}
	// Layered release: once the TCP/tunnel connection exists, every failure path
	// below must close it (and the client once it exists).
	var client *cryptossh.Client
	defer func() {
		if client == nil {
			_ = rawConn.Close()
		}
	}()

	// The same absolute deadline governs handshake + authentication; they
	// are network I/O under NewClientConn. Tunneled SSH channels do not
	// support SetDeadline, so their deadline is enforced by the attemptCtx
	// watcher below.
	if jumpClient == nil {
		if err := rawConn.SetDeadline(deadline); err != nil {
			return nil, kc, annotate(err)
		}
	}

	// Cancellation watcher: parent-context cancellation (or a deadline
	// pulled earlier by the caller) closes the connection so blocked
	// handshake/auth I/O is freed immediately.
	watcherDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rawConn.Close()
			if jumpClient != nil {
				_ = jumpClient.Close()
			}
		case <-watcherDone:
		}
	}()
	// stopWatcher is idempotent: it must run exactly once, on the success
	// path before the connection is handed over, and on every error path
	// via the defer.
	stopWatcher := sync.OnceFunc(func() { close(watcherDone) })
	defer stopWatcher()

	config := &cryptossh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: kc.callback(scanOnly),
		// Timeout is only used by ssh.Dial; the conn deadline governs here.
	}
	conn, chans, reqs, err := cryptossh.NewClientConn(rawConn, addr, config)
	if err != nil {
		return nil, kc, fmt.Errorf("%w: %w", errHandshakePhase, annotate(err))
	}
	// Setup completed within the budget. The deadline must not outlive
	// it: later command sessions get their own per-command budgets and
	// must not inherit a stale one.
	if jumpClient == nil {
		if err := rawConn.SetDeadline(time.Time{}); err != nil {
			return nil, kc, annotate(err)
		}
	}
	var sshConn cryptossh.Conn = conn
	if jumpClient != nil {
		sshConn = &jumpSSHConn{
			Conn:       conn,
			tunnelConn: rawConn,
			jumpClient: jumpClient,
		}
	}
	client = cryptossh.NewClient(sshConn, chans, reqs)
	stopWatcher()
	return client, kc, nil
}

// mapConnectError converts a failed connect into either a structured
// TestResult (SSH outcomes) or a raw error (internal failures).
func (m *Manager) mapConnectError(ctx context.Context, err error) (server.TestResult, bool) {
	switch {
	case errors.Is(err, errHostKeyChanged):
		res := server.TestResult{
			Reachable:            true,
			Reason:               server.OutcomeKeyChanged,
			StoredFingerprint:    storedFingerprintOf(err),
			CandidateFingerprint: fingerprintOf(err),
		}
		return res, true
	case errors.Is(err, errHostKeyUntrusted):
		return server.TestResult{Reachable: false, Reason: server.OutcomeKeyUntrusted}, true
	case errors.Is(err, errCaptureDone):
		return server.TestResult{}, false
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled),
		ctx.Err() == context.DeadlineExceeded, ctx.Err() == context.Canceled:
		// A caller cancellation/deadline ended the attempt; ctx here is
		// the caller's own context. Budget deadlines surface as i/o
		// timeouts from the connection deadline (checked below).
		return server.TestResult{Reachable: false, Reason: server.OutcomeTimeout}, true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		// The connect budget deadline fired mid-handshake or mid-dial.
		return server.TestResult{Reachable: false, Reason: server.OutcomeTimeout}, true
	}
	if isAuthFailure(err) {
		return server.TestResult{Reachable: false, Reason: server.OutcomeAuthFailed}, true
	}
	// Everything else from dial and handshake (connection refused, DNS
	// failure, protocol garbage) is a connectivity failure.
	return server.TestResult{Reachable: false, Reason: server.OutcomeUnreachable}, true
}

// storedFingerprintOf extracts the stored fingerprint recorded in a
// wrapErr detail line ("stored SHA256:...").
func storedFingerprintOf(err error) string {
	var w *wrapErr
	if errors.As(err, &w) {
		for _, d := range w.detail {
			if s, ok := stringsCutPrefix(d, "stored "); ok {
				return s
			}
		}
	}
	return ""
}

// fingerprintOf extracts the candidate fingerprint recorded in a
// wrapErr detail line ("candidate SHA256:...").
func fingerprintOf(err error) string {
	var w *wrapErr
	if errors.As(err, &w) {
		for _, d := range w.detail {
			if s, ok := stringsCutPrefix(d, "candidate "); ok {
				return s
			}
		}
	}
	return ""
}

func stringsCutPrefix(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):], true
	}
	return s, false
}

// isAuthFailure reports whether the handshake failed because every
// authentication method was rejected. The library surfaces this as a
// message ("ssh: unable to authenticate, ...") rather than a typed error.
func isAuthFailure(err error) bool {
	return strings.Contains(err.Error(), "ssh: unable to authenticate")
}

// ScanHostKey runs a capture-only handshake and reports the candidate
// key. It never authenticates and never writes the database.
func (m *Manager) ScanHostKey(ctx context.Context, req server.TestRequest) (server.ScanResult, error) {
	// Empty auth: the capture callback rejects before authentication.
	client, kc, callerCtx, err := m.connect(ctx, req, true, nil)
	if err == nil && client != nil {
		// Cannot happen (the capture callback always rejects), closed
		// defensively.
		_ = client.Close()
	}
	if err != nil && !errors.Is(err, errCaptureDone) {
		// Connectivity outcome or an internal error, as for tests.
		if res, ok := m.mapConnectError(callerCtx, err); ok {
			return server.ScanResult{Reason: res.Reason}, nil
		}
		return server.ScanResult{}, err
	}
	if kc == nil || kc.captured == nil {
		return server.ScanResult{}, errors.New("host key scan captured no key")
	}
	return server.ScanResult{
		Reason:      server.ScanReasonFound,
		Key:         publicKeyText(kc.captured),
		KeyType:     kc.captured.Type(),
		Fingerprint: fingerprint(kc.captured),
	}, nil
}

// Test performs a full connectivity attempt: strict host-key
// verification, authentication, then sequential capability detection on
// the same connection. Connectivity outcomes are returned as data; only
// internal failures surface as errors.
func (m *Manager) Test(ctx context.Context, req server.TestRequest) (server.TestResult, error) {
	start := m.now()
	res := server.TestResult{}

	if req.Credential.Type == "" {
		// Scan-only requests belong to ScanHostKey; a Test without
		// credential cannot authenticate.
		res.Reason = server.OutcomeCredentialMiss
		return res, nil
	}

	authMethods, err := authMethods(req.Credential)
	if err != nil {
		// Broken credential material is data, not connectivity: report
		// it as a structured outcome.
		res.Reason = server.OutcomeCredentialError
		return res, nil
	}

	client, _, callerCtx, err := m.connect(ctx, req, false, authMethods)
	if err != nil {
		if mapped, ok := m.mapConnectError(callerCtx, err); ok {
			var he *hopError
			if errors.As(err, &he) {
				mapped.Detail = he.Error()
			}
			mapped.Latency = m.now().Sub(start)
			return mapped, nil
		}
		return server.TestResult{}, err
	}
	defer client.Close()

	// The connect deadline was already cleared inside connect; command
	// sessions are governed only by their own per-command budgets.
	sys, caps, err := m.detect(ctx, client)
	if err != nil {
		// Detection failures after a successful authentication are
		// internal errors, not connectivity outcomes.
		return server.TestResult{}, err
	}

	res.Reachable = true
	res.Reason = server.OutcomeConnected
	res.System = sys
	res.Capabilities = caps
	res.Latency = m.now().Sub(start)
	return res, nil
}

// storedFingerprint returns the fingerprint of the stored (old) host key,
// or "" when nothing was stored.
func storedFingerprint(trusted string) string {
	if trusted == "" {
		return ""
	}
	key, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(trusted))
	if err != nil {
		return ""
	}
	return fingerprint(key)
}
