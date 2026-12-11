package ssh

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// MaxRunbookOutputBytes caps combined stdout+stderr output captured per
// runbook target execution at 256 KiB.
const MaxRunbookOutputBytes = 256 << 10

// RunbookCommandOptions configures a single remote runbook execution via stdin
// and POSIX-escaped SUAR_PARAM_* environment variables.
type RunbookCommandOptions struct {
	Script         string
	Interpreter    string
	Env            map[string]string
	MaxOutputBytes int
	Timeout        time.Duration
}

// RunbookCommandResult captures the bounded combined output, truncation state,
// exit code, and timeout/cancellation flags of one remote runbook run.
type RunbookCommandResult struct {
	Output            []byte
	Truncated         bool
	ExitCode          int
	ExitStatusMissing bool
	TimedOut          bool
	Canceled          bool
}

func posixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// BuildRunbookCommand builds the remote exec command line for running a script
// supplied on stdin, passing any validated parameters as POSIX-escaped
// SUAR_PARAM_<KEY> environment variables without interpolating into the script.
func BuildRunbookCommand(interpreter string, env map[string]string) string {
	interp := strings.TrimSpace(interpreter)
	if interp == "" {
		interp = "sh"
	}
	if len(env) == 0 {
		return interp + " -s"
	}

	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString("env")
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString("SUAR_PARAM_")
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(posixQuote(env[k]))
	}
	b.WriteByte(' ')
	b.WriteString(interp)
	b.WriteString(" -s")
	return b.String()
}

// RunRunbookScript connects using strict host-key verification and in-memory
// decrypted credentials, streams opts.Script to remote stdin, combines stdout
// and stderr into a bounded 256 KiB buffer, and enforces timeout/cancellation.
func (m *Manager) RunRunbookScript(ctx context.Context, req server.TestRequest, opts RunbookCommandOptions) (RunbookCommandResult, error) {
	cmdCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		cmdCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	client, err := m.connectLogClient(cmdCtx, req)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return RunbookCommandResult{Canceled: true, ExitCode: -1, ExitStatusMissing: true}, nil
		}
		if opts.Timeout > 0 && errors.Is(cmdCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return RunbookCommandResult{TimedOut: true, ExitCode: -1, ExitStatusMissing: true}, nil
		}
		return RunbookCommandResult{}, err
	}
	defer func() { _ = client.Close() }()

	session, err := client.NewSession()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return RunbookCommandResult{Canceled: true, ExitCode: -1, ExitStatusMissing: true}, nil
		}
		if opts.Timeout > 0 && errors.Is(cmdCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return RunbookCommandResult{TimedOut: true, ExitCode: -1, ExitStatusMissing: true}, nil
		}
		var openErr *cryptossh.OpenChannelError
		if errors.As(err, &openErr) {
			return RunbookCommandResult{}, &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
		}
		return RunbookCommandResult{}, &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
	defer func() { _ = session.Close() }()

	maxBytes := opts.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = MaxRunbookOutputBytes
	}
	combined := &syncLimitedBuffer{capacity: maxBytes}
	session.Stdin = strings.NewReader(opts.Script)
	session.Stdout = combined
	session.Stderr = combined

	done := make(chan struct{})
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = session.Signal(cryptossh.SIGKILL)
			_ = session.Close()
		case <-done:
		}
	}()

	cmd := BuildRunbookCommand(opts.Interpreter, opts.Env)
	startErr := session.Start(cmd)
	var waitErr error
	if startErr == nil {
		waitErr = session.Wait()
	}
	close(done)

	output, truncated := combined.snapshot()
	result := RunbookCommandResult{
		Output:    output,
		Truncated: truncated,
	}

	if cmdCtx.Err() != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			result.Canceled = true
			result.ExitCode = -1
			result.ExitStatusMissing = true
			return result, nil
		}
		if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
			result.TimedOut = true
			result.ExitCode = -1
			result.ExitStatusMissing = true
			return result, nil
		}
		return result, fmt.Errorf("runbook command context: %w", cmdCtx.Err())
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
		return RunbookCommandResult{}, classifyCommandError(err)
	}

	return result, nil
}
