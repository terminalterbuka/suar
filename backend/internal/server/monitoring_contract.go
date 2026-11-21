// Contracts shared by the monitoring SSH implementation and the collector
// runner. This package is the neutral owner: ssh implements these contracts
// and monitoring consumes them, so neither package imports the other.
package server

import (
	"context"
	"errors"
	"time"
)

// CommandResult is the outcome of one fixed remote command. A non-zero exit
// status is data, not an error: the caller decides whether it is expected.
type CommandResult struct {
	Stdout            []byte
	Stderr            []byte
	ExitCode          int
	ExitStatusMissing bool
	Truncated         bool
	Duration          time.Duration
}

// MonitorSession is one authenticated SSH connection used by a single
// collection. Exactly one Exec may be active at a time; Exec calls are
// sequential by contract and guarded internally.
type MonitorSession interface {
	Exec(ctx context.Context, executable string, args []string, budget *OutputBudget) (CommandResult, error)
	Close() error
}

// MonitorDialer opens one monitoring SSH connection.
type MonitorDialer interface {
	Dial(ctx context.Context, req TestRequest) (MonitorSession, error)
}

// SSHReason is a stable, sanitized cause drawn from the agreed SSH error code
// vocabulary. It is never derived from remote text.
type SSHReason string

const (
	ReasonCredentialMissing SSHReason = "credential_missing"
	ReasonCredentialInvalid SSHReason = "credential_invalid"
	ReasonAuthFailed        SSHReason = "auth_failed"
	ReasonHostKeyUntrusted  SSHReason = "host_key_untrusted"
	ReasonHostKeyChanged    SSHReason = "host_key_changed"
	ReasonHostKeyInvalid    SSHReason = "host_key_invalid"
	ReasonDNSFailed         SSHReason = "dns_failed"
	ReasonConnectionRefused SSHReason = "connection_refused"
	ReasonUnreachable       SSHReason = "unreachable"
	ReasonConnectionTimeout SSHReason = "connection_timeout"
	ReasonHandshakeFailed   SSHReason = "handshake_failed"
	ReasonSSHTimeout        SSHReason = "ssh_timeout"
	ReasonSSHError          SSHReason = "ssh_error"
)

// IsSSHErrorCode reports whether code belongs to the agreed vocabulary.
func IsSSHErrorCode(code string) bool {
	_, ok := sshErrorCodes[code]
	return ok
}

var (
	// ErrSSHSession categories a connection/session/exec launch failure.
	ErrSSHSession = errors.New("ssh session failure")
	// ErrSSHTransport categories a transport I/O failure.
	ErrSSHTransport = errors.New("ssh transport failure")
	// ErrExecConcurrent is an internal invariant failure, not an SSH failure.
	ErrExecConcurrent = errors.New("exec already in progress")
)

// SSHFailure keeps the category recognizable via errors.Is while exposing a
// typed reason via errors.As. The raw driver error is never included.
type SSHFailure struct {
	Category error
	Reason   SSHReason
}

func (e *SSHFailure) Error() string { return e.Category.Error() + ": " + string(e.Reason) }
func (e *SSHFailure) Unwrap() error { return e.Category }

// PrerequisiteFailure is a pre-Dial configuration/trust failure. It is not an
// SSH session failure: no connection was attempted.
type PrerequisiteFailure struct {
	Reason SSHReason
}

func (e *PrerequisiteFailure) Error() string { return "monitoring prerequisite: " + string(e.Reason) }
