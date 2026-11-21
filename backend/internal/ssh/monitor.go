// Monitoring-dedicated SSH execution. It reuses the strict host-key and
// connection lifecycle of the inventory manager but owns independent timeouts.
// One Dial yields one connection shared by all sequential command sessions of
// a single collection.
package ssh

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// Monitor implements server.MonitorDialer.
type Monitor struct {
	connectTimeout time.Duration
	commandTimeout time.Duration
	now            func() time.Time
}

var _ server.MonitorDialer = (*Monitor)(nil)

func NewMonitor(connectTimeout, commandTimeout time.Duration) *Monitor {
	return &Monitor{connectTimeout: connectTimeout, commandTimeout: commandTimeout, now: time.Now}
}

// SetClock replaces the time source (tests only).
func (m *Monitor) SetClock(now func() time.Time) { m.now = now }

// Dial performs exactly one authenticated connection with strict host-key
// verification. The caller owns the session and must Close it once.
func (m *Monitor) Dial(ctx context.Context, req server.TestRequest) (server.MonitorSession, error) {
	methods, err := authMethods(req.Credential)
	if err != nil {
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonCredentialInvalid}
	}
	client, _, _, err := connectWith(ctx, req, false, methods, m.connectTimeout, m.now)
	if err != nil {
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: monitorConnectReason(ctx, err)}
	}
	return &monitorSession{client: client, commandTimeout: m.commandTimeout, now: m.now}, nil
}

func monitorConnectReason(ctx context.Context, err error) server.SSHReason {
	switch {
	case errors.Is(err, errHostKeyChanged):
		return server.ReasonHostKeyChanged
	case errors.Is(err, errHostKeyUntrusted):
		return server.ReasonHostKeyUntrusted
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return server.ReasonDNSFailed
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return server.ReasonConnectionRefused
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return server.ReasonConnectionTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return server.ReasonConnectionTimeout
	}
	if isAuthFailure(err) {
		return server.ReasonAuthFailed
	}
	if errors.Is(err, errHandshakePhase) {
		return server.ReasonHandshakeFailed
	}
	if errors.Is(err, errDialPhase) {
		return server.ReasonUnreachable
	}
	return server.ReasonSSHError
}

type monitorSession struct {
	client         *cryptossh.Client
	commandTimeout time.Duration
	now            func() time.Time

	inUse     sync.Mutex // one Exec at a time
	closeOnce sync.Once
}

var _ server.MonitorSession = (*monitorSession)(nil)

// Close is idempotent and releases the shared connection.
func (s *monitorSession) Close() error {
	var err error
	s.closeOnce.Do(func() { err = s.client.Close() })
	return err
}

// Exec runs one fixed command on a new channel of the shared connection.
// Non-zero exits are returned as data; only session/transport failures and
// context errors surface as errors.
func (s *monitorSession) Exec(ctx context.Context, executable string, args []string,
	budget *server.OutputBudget) (server.CommandResult, error) {
	if !s.inUse.TryLock() {
		return server.CommandResult{}, server.ErrExecConcurrent
	}
	defer s.inUse.Unlock()

	start := s.now()
	outStart := budget.Stdout.Mark()
	errStart := budget.Stderr.Mark()

	session, err := s.client.NewSession()
	if err != nil {
		var openErr *cryptossh.OpenChannelError
		if errors.As(err, &openErr) {
			return server.CommandResult{}, &server.SSHFailure{
				Category: server.ErrSSHSession, Reason: server.ReasonSSHError,
			}
		}
		return server.CommandResult{}, &server.SSHFailure{
			Category: server.ErrSSHTransport, Reason: server.ReasonSSHError,
		}
	}
	defer func() { _ = session.Close() }()

	session.Stdout = budget.Stdout
	session.Stderr = budget.Stderr

	perCtx, cancel := context.WithTimeout(ctx, s.commandTimeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		select {
		case <-perCtx.Done():
			_ = session.Close()
		case <-done:
		}
	}()

	startErr := session.Start(fixedCommandLine(executable, args))
	var waitErr error
	if startErr == nil {
		waitErr = session.Wait()
	}
	close(done)

	result := server.CommandResult{Duration: s.now().Sub(start)}
	if budget.Truncated() {
		result.Truncated = true
		result.Stdout = nil
		result.Stderr = nil
	} else {
		result.Stdout = budget.Stdout.Segment(outStart)
		result.Stderr = budget.Stderr.Segment(errStart)
	}

	// Context state is authoritative: a watcher closing the channel often
	// surfaces as EOF, which must not be misread as a transport failure.
	if err := perCtx.Err(); err != nil {
		return result, err
	}
	if startErr != nil || waitErr != nil {
		err := startErr
		if err == nil {
			err = waitErr
		}
		var exitErr *cryptossh.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitStatus()
			return result, nil
		}
		var missing *cryptossh.ExitMissingError
		if errors.As(err, &missing) {
			result.ExitCode = -1
			result.ExitStatusMissing = true
			return result, nil
		}
		return result, classifyCommandError(err)
	}
	return result, nil
}

func fixedCommandLine(executable string, args []string) string {
	if len(args) == 0 {
		return executable
	}
	return executable + " " + strings.Join(args, " ")
}

func classifyCommandError(err error) error {
	if err == nil {
		return nil
	}
	var netErr net.Error
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	case errors.As(err, &netErr) && netErr.Timeout():
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
	case errors.As(err, &netErr):
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	default:
		// Untyped Start/Wait errors cannot be proven to be a rejection;
		// fail closed as transport and never forward driver text.
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
}
