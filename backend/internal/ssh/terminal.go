package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// Terminal-side SSH surface. DialSession reuses the v0.3.0 connect()
// unchanged (one overall budget, strict host-key verification,
// cancellation watcher); the terminal client adds an interactive shell
// with the same lifecycle discipline as runCommand.
//
// Compile-time conformance with the interfaces the transport consumes.
var (
	_ server.Dialer = (*Manager)(nil)
	_ server.Client = (*TerminalClient)(nil)
	_ PTY           = (*ptySession)(nil)
)

// connectFailure is a structured connectivity outcome returned by
// DialSession. It implements server.FailureReason so the transport layer
// can surface it as a WebSocket close code instead of a raw error.
type connectFailure struct {
	reason    string
	stored    string
	candidate string
}

func (e *connectFailure) Error() string {
	out := "connectivity failure: " + e.reason
	if e.stored != "" || e.candidate != "" {
		out += fmt.Sprintf(" (stored %s, candidate %s)", e.stored, e.candidate)
	}
	return out
}

func (e *connectFailure) FailureReason() (string, string, string) {
	return e.reason, e.stored, e.candidate
}

// DialSession opens an authenticated SSH connection with the single
// connect budget and strict host-key verification. The caller owns the
// returned client and must Close it. A failed attempt returns either a
// *connectFailure (structured outcome, never an internal error) or the
// raw error for genuine internal failures.
func (m *Manager) DialSession(ctx context.Context, req server.TestRequest) (server.Client, error) {
	authMethods, err := authMethods(req.Credential)
	if err != nil {
		// Broken credential material is data, not connectivity.
		return nil, &connectFailure{reason: server.OutcomeCredentialError}
	}
	client, _, callerCtx, err := m.connect(ctx, req, false, authMethods)
	if err != nil {
		if res, ok := m.mapConnectError(callerCtx, err); ok {
			return nil, &connectFailure{
				reason:    res.Reason,
				stored:    res.StoredFingerprint,
				candidate: res.CandidateFingerprint,
			}
		}
		return nil, err
	}
	return &TerminalClient{client: client}, nil
}

// TerminalClient is one authenticated SSH connection backing terminal
// sessions. It satisfies server.Client (Close) and carries the PTY
// allocation the terminal registry drives.
type TerminalClient struct {
	client *cryptossh.Client
}

// Keepalive probes the connection with a keepalive request under the
// caller's context (bounded by the terminal watchdog). A transport
// error or timeout counts as a missed keepalive; any reply (OpenSSH
// answers keepalive@openssh.com with a FAILURE status) proves the
// connection is alive.
func (t *TerminalClient) Keepalive(ctx context.Context) error {
	if t == nil || t.client == nil {
		return errors.New("terminal: ssh client closed")
	}
	type keepaliveResult struct {
		err error
	}
	ch := make(chan keepaliveResult, 1)
	go func() {
		// The boolean result (SSH_MSG_REQUEST_SUCCESS or FAILURE) is
		// deliberately discarded: with want-reply, either reply proves
		// the connection is alive.
		_, _, err := t.client.SendRequest("keepalive@openssh.com", true, nil)
		ch <- keepaliveResult{err: err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return r.err
		}
		// A reply was received: the connection is alive. OpenSSH
		// answers keepalive@openssh.com with SSH_MSG_REQUEST_FAILURE
		// — that is the expected, healthy response. Only a transport
		// error or a timeout (ctx.Done) counts as a miss.
		return nil
	case <-ctx.Done():
		// The pending request is freed when the session ends; the
		// session watchdog treats this as a miss.
		return ctx.Err()
	}
}

// Close tears down the connection. Safe to call more than once.
func (t *TerminalClient) Close() error {
	if t == nil || t.client == nil {
		return nil
	}
	return t.client.Close()
}

// OpenPTY allocates one pseudo-terminal with an interactive default
// shell on this connection. One PTY per client, per ADR-011. Blocked
// requests are freed by context cancellation.
func (t *TerminalClient) OpenPTY(ctx context.Context, cols, rows int) (PTY, error) {
	return openPTY(ctx, t.client, cols, rows)
}

// PTY is one interactive shell channel over one SSH client. Read merges
// stdout and stderr (inherent to PTY allocation). Wait must be called
// only after Read returned EOF; it does not close any resource — Close
// does, exactly once, from any path.
type PTY interface {
	// Resize forwards a terminal-size change to the remote PTY.
	// Best-effort: a rejected request is logged upstream, not fatal.
	Resize(cols, rows int) error
	// Write feeds operator input to the remote shell.
	Write(p []byte) (int, error)
	// Read returns remote terminal output until EOF.
	Read(p []byte) (int, error)
	// Wait reports the shell's exit status. It returns after the output
	// stream has ended.
	Wait() (exitStatus int, err error)
	// Close releases the session and the underlying client. Idempotent.
	Close()
}

// ptySession implements PTY over one ssh.Session. A watcher goroutine
// closes the session on context cancellation so blocked Resize, Write,
// Read and Wait calls are freed without remote cooperation — the same
// discipline as runCommand (ADR-010).
type ptySession struct {
	client  *cryptossh.Client
	session *cryptossh.Session
	stdin   io.WriteCloser
	stdout  io.Reader

	// ctx carries the terminal session lifecycle: cancellation closes
	// the session (freeing every blocked local wait) and makes Wait
	// return.
	ctx  context.Context
	stop chan struct{} // closes the watcher
	done chan struct{} // watcher exit signal
	once sync.Once
}

// openPTY allocates a PTY on an established, authenticated client and
// starts the default shell. The client is owned by the returned PTY:
// Close releases session and client together.
func openPTY(ctx context.Context, client *cryptossh.Client, cols, rows int) (PTY, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}
	p := &ptySession{
		client:  client,
		session: session,
		ctx:     ctx,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	// Watcher: cancellation closes the session so blocked PTY requests
	// and I/O are freed immediately.
	go func() {
		defer close(p.done)
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-p.stop:
		}
	}()
	release := func(cause error) (PTY, error) {
		_ = session.Close()
		close(p.stop) // watcher exits; p.done closes
		<-p.done
		return nil, cause
	}
	// The terminal type is fixed server-side; nothing from request input
	// reaches the remote environment (ADR-011).
	if err := session.RequestPty(ptyTerm, rows, cols, nil); err != nil {
		return release(fmt.Errorf("request pty: %w", err))
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return release(fmt.Errorf("stdin pipe: %w", err))
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return release(fmt.Errorf("stdout pipe: %w", err))
	}
	// The default shell, not a client-supplied command: no arbitrary
	// command execution surface exists outside the audited terminal.
	if err := session.Shell(); err != nil {
		return release(fmt.Errorf("start shell: %w", err))
	}
	p.stdin, p.stdout = stdin, stdout
	return p, nil
}

// ptyTerm is the fixed TERM value for the remote PTY. Server-side
// constant: clients configure their own emulator locally.
const ptyTerm = "xterm-256color"

func (p *ptySession) Resize(cols, rows int) error {
	// WindowChange(h, w): rows first.
	return p.session.WindowChange(rows, cols)
}

func (p *ptySession) Write(data []byte) (int, error) {
	return p.stdin.Write(data)
}

func (p *ptySession) Read(buf []byte) (int, error) {
	return p.stdout.Read(buf)
}

// Wait returns the shell's exit status. A clean exit with status 0
// yields (0, nil); a non-zero status yields (status, nil) — the exit
// status is data, not an error; anything else (connection loss,
// cancellation) yields the error with status 0.
func (p *ptySession) Wait() (int, error) {
	err := p.session.Wait()
	var exitErr *cryptossh.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exitErr):
		return exitErr.ExitStatus(), nil
	default:
		return 0, err
	}
}

// Close releases stdin, stops the watcher and closes session and client
// exactly once, from any call path.
func (p *ptySession) Close() {
	p.once.Do(func() {
		if p.stdin != nil {
			_ = p.stdin.Close()
		}
		close(p.stop)
		<-p.done
		_ = p.session.Close()
		_ = p.client.Close()
	})
}
