package ssh

import (
	"context"
	"errors"
	"io"
	"sync"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

const (
	// MaxLogSnapshotBytes caps captured stdout per snapshot or target command
	// at 1 MiB. Excess bytes are drained and discarded while Truncated is set.
	MaxLogSnapshotBytes = 1 << 20

	// MaxLogStderrTailBytes caps captured stderr tail per command at 8 KiB
	// for exit classification without unbounded memory growth.
	MaxLogStderrTailBytes = 8 << 10
)

// LogCommandResult holds the bounded output and exit metadata of one remote
// log command executed over SSH.
type LogCommandResult struct {
	Stdout            []byte
	StderrTail        string
	ExitCode          int
	ExitStatusMissing bool
	Truncated         bool
}

// tailBuffer retains up to cap most-recent bytes written to it.
type tailBuffer struct {
	cap int
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	if b.cap <= 0 || len(p) == 0 {
		return len(p), nil
	}
	if len(p) >= b.cap {
		b.buf = append(b.buf[:0], p[len(p)-b.cap:]...)
		return len(p), nil
	}
	if len(b.buf)+len(p) <= b.cap {
		b.buf = append(b.buf, p...)
		return len(p), nil
	}
	drop := len(b.buf) + len(p) - b.cap
	copy(b.buf, b.buf[drop:])
	b.buf = append(b.buf[:len(b.buf)-drop], p...)
	return len(p), nil
}

func (m *Manager) connectLogClient(ctx context.Context, req server.TestRequest) (*cryptossh.Client, error) {
	if req.Credential.Type == "" {
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonCredentialMissing}
	}
	methods, err := authMethods(req.Credential)
	if err != nil {
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonCredentialInvalid}
	}
	client, _, callerCtx, err := m.connect(ctx, req, false, methods)
	if err != nil {
		if errors.Is(callerCtx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return nil, &server.SSHFailure{
			Category: server.ErrSSHSession,
			Reason:   monitorConnectReason(callerCtx, err),
		}
	}
	return client, nil
}

// RunLogCommand connects using strict host-key verification and in-memory
// decrypted credentials, runs a compile-time fixed command, caps stdout at
// 1 MiB (marking Truncated), and retains up to 8 KiB of stderr tail.
// Non-zero exits and missing exit statuses are returned as data.
func (m *Manager) RunLogCommand(ctx context.Context, req server.TestRequest, cmd string) (LogCommandResult, error) {
	cmdCtx := ctx
	var cancel context.CancelFunc
	if _, ok := ctx.Deadline(); !ok && m.commandTimeout > 0 {
		cmdCtx, cancel = context.WithTimeout(ctx, m.commandTimeout)
		defer cancel()
	}

	client, err := m.connectLogClient(cmdCtx, req)
	if err != nil {
		return LogCommandResult{}, err
	}
	defer func() { _ = client.Close() }()

	session, err := client.NewSession()
	if err != nil {
		var openErr *cryptossh.OpenChannelError
		if errors.As(err, &openErr) {
			return LogCommandResult{}, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
		}
		return LogCommandResult{}, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
	defer func() { _ = session.Close() }()

	out := &limitedBuffer{capacity: MaxLogSnapshotBytes}
	errTail := &tailBuffer{cap: MaxLogStderrTailBytes}
	session.Stdout = out
	session.Stderr = errTail

	done := make(chan struct{})
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = session.Close()
		case <-done:
		}
	}()

	startErr := session.Start(cmd)
	var waitErr error
	if startErr == nil {
		waitErr = session.Wait()
	}
	close(done)

	if err := cmdCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return LogCommandResult{}, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
		}
		return LogCommandResult{}, err
	}

	result := LogCommandResult{
		Stdout:     out.buf.Bytes(),
		StderrTail: string(errTail.buf),
		Truncated:  out.truncated,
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
		return LogCommandResult{}, classifyCommandError(err)
	}
	return result, nil
}

// LogStream owns one live streaming SSH command session and its underlying
// client connection. Callers must drain Stdout and Stderr before calling Wait,
// and always call Close to release all resources and stop the context watcher.
type LogStream struct {
	client  *cryptossh.Client
	session *cryptossh.Session
	stdout  io.Reader
	stderr  io.Reader

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// OpenLogStream opens a live streaming log command over SSH bound to ctx.
// Cancelling ctx closes both the remote SSH session and underlying client.
func (m *Manager) OpenLogStream(ctx context.Context, req server.TestRequest, cmd string) (*LogStream, error) {
	client, err := m.connectLogClient(ctx, req)
	if err != nil {
		return nil, err
	}

	session, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		var openErr *cryptossh.OpenChannelError
		if errors.As(err, &openErr) {
			return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
		}
		return nil, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}

	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		_ = client.Close()
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		_ = session.Close()
		_ = client.Close()
		return nil, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
	}

	ls := &LogStream{
		client:  client,
		session: session,
		stdout:  stdout,
		stderr:  stderr,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go func() {
		defer close(ls.done)
		select {
		case <-ctx.Done():
			_ = session.Close()
			_ = client.Close()
		case <-ls.stop:
		}
	}()

	if err := session.Start(cmd); err != nil {
		_ = ls.Close()
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
		}
		return nil, classifyCommandError(err)
	}
	return ls, nil
}

// Stdout returns the live stdout pipe of the streaming command.
func (s *LogStream) Stdout() io.Reader { return s.stdout }

// Stderr returns the live stderr pipe of the streaming command.
func (s *LogStream) Stderr() io.Reader { return s.stderr }

// Wait waits for the remote command to exit after Stdout and Stderr hit EOF.
func (s *LogStream) Wait() (exitCode int, exitMissing bool, err error) {
	waitErr := s.session.Wait()
	if waitErr == nil {
		return 0, false, nil
	}
	var exitErr *cryptossh.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitStatus(), false, nil
	}
	var missing *cryptossh.ExitMissingError
	if errors.As(waitErr, &missing) {
		return -1, true, nil
	}
	return 0, false, classifyCommandError(waitErr)
}

// Close stops the context watcher and closes the SSH session and client
// idempotently.
func (s *LogStream) Close() error {
	var err error
	s.once.Do(func() {
		close(s.stop)
		<-s.done
		_ = s.session.Close()
		err = s.client.Close()
	})
	return err
}
