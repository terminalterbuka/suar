package ssh

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

const (
	defaultRuntimeCommandTimeout = 10 * time.Second
	defaultRuntimeCombinedBytes  = 512 << 10
	defaultRuntimeListBytes      = 1 << 20
)

// RuntimeCommandOptions configures one bounded command run on a RuntimeSession.
type RuntimeCommandOptions struct {
	MaxBytes      int
	Timeout       time.Duration
	CombineStderr bool
}

// RuntimeCommandResult holds bounded output and exit metadata from one
// remote runtime command.
type RuntimeCommandResult struct {
	Stdout            []byte
	StderrTail        string
	ExitCode          int
	ExitStatusMissing bool
	Truncated         bool
}

// syncLimitedBuffer is a mutex-protected bounded buffer safe for concurrent
// writes from both session stdout and stderr pipes.
type syncLimitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	capacity  int
	truncated bool
}

func (b *syncLimitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	room := b.capacity - b.buf.Len()
	if room <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		b.buf.Write(p[:room])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *syncLimitedBuffer) snapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out, b.truncated
}

// RuntimeSession owns a single authenticated SSH client connection used to run
// one or more bounded runtime inspection or control commands sequentially.
type RuntimeSession struct {
	client    *cryptossh.Client
	closeOnce sync.Once
	closeErr  error
}

// OpenRuntimeSession dials and authenticates one SSH connection using strict
// host-key verification and in-memory decrypted credentials. Callers must call
// Close when finished.
func (m *Manager) OpenRuntimeSession(ctx context.Context, req server.TestRequest) (*RuntimeSession, error) {
	client, err := m.connectLogClient(ctx, req)
	if err != nil {
		return nil, err
	}
	return &RuntimeSession{client: client}, nil
}

// Close closes the underlying SSH client connection. It is safe to call
// multiple times.
func (s *RuntimeSession) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.client != nil {
			s.closeErr = s.client.Close()
		}
	})
	return s.closeErr
}

// Run executes cmd on a fresh SSH session over the open client with bounded
// output and timeout enforcement. Non-zero exit codes and missing exit statuses
// are returned as data; transport and timeout failures return errors.
func (s *RuntimeSession) Run(ctx context.Context, cmd string, opts RuntimeCommandOptions) (RuntimeCommandResult, error) {
	if s == nil || s.client == nil {
		return RuntimeCommandResult{}, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultRuntimeCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	session, err := s.client.NewSession()
	if err != nil {
		var openErr *cryptossh.OpenChannelError
		if errors.As(err, &openErr) {
			return RuntimeCommandResult{}, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
		}
		return RuntimeCommandResult{}, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
	defer func() { _ = session.Close() }()

	maxBytes := opts.MaxBytes
	var (
		combined *syncLimitedBuffer
		out      *limitedBuffer
		errTail  *tailBuffer
	)
	if opts.CombineStderr {
		if maxBytes <= 0 {
			maxBytes = defaultRuntimeCombinedBytes
		}
		combined = &syncLimitedBuffer{capacity: maxBytes}
		session.Stdout = combined
		session.Stderr = combined
	} else {
		if maxBytes <= 0 {
			maxBytes = defaultRuntimeListBytes
		}
		out = &limitedBuffer{capacity: maxBytes}
		errTail = &tailBuffer{cap: MaxLogStderrTailBytes}
		session.Stdout = out
		session.Stderr = errTail
	}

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
			return RuntimeCommandResult{}, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
		}
		return RuntimeCommandResult{}, err
	}

	var result RuntimeCommandResult
	if opts.CombineStderr {
		stdout, truncated := combined.snapshot()
		result.Stdout = stdout
		result.Truncated = truncated
	} else {
		result.Stdout = out.buf.Bytes()
		result.StderrTail = string(errTail.buf)
		result.Truncated = out.truncated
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
		return RuntimeCommandResult{}, classifyCommandError(err)
	}
	return result, nil
}
