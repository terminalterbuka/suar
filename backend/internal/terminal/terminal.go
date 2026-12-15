// Package terminal owns the lifecycle of interactive SSH terminal
// sessions (v0.4.0, ADR-011): atomic reservation against per-user,
// per-server and global limits, the WebSocket transport contract, the
// bounded single-writer output queue, watchdogs (idle, lifetime,
// revalidation, SSH keepalive, WS ping), audit open/close coordination
// and logout-driven teardown.
//
// Concurrency model (FINAL-4): three lock layers that never form a
// cycle — the global Registry mutex (momentary snapshot/deregister,
// never held across database work or upgrades), the per-session
// lifecycle lock s.mu (upgrade checkpoint + WebSocket Accept + kill),
// and the per-session auditMu (audit result + close CAS). All waits use
// channels (auditDone, teardownDone) and every wait is bounded.
package terminal

import (
	"context"
	"errors"
	"time"

	"suar/internal/audit"
)

// Limits bounds every terminal session. Defaults come from the FINAL-2
// plan; deployment configuration may tighten or loosen them (the HTTP
// layer maps SUAR_TERMINAL_* onto these).
type Limits struct {
	// MaxSessionsPerUser, MaxSessionsPerServer, MaxSessionsTotal are
	// enforced atomically at reservation.
	MaxSessionsPerUser   int
	MaxSessionsPerServer int
	MaxSessionsTotal     int
	// IdleTimeout resets only on meaningful operator input — never on
	// remote output, ping/pong or resize.
	IdleTimeout time.Duration
	// SessionLifetime is the hard wall-clock age of one session.
	SessionLifetime time.Duration
	// OutputQueueLimit bounds the bytes queued for the WebSocket
	// writer; producers block when full (SSH window backpressure).
	OutputQueueLimit int
	// ReadLimit caps one client WebSocket frame.
	ReadLimit int
	// WriteTimeout bounds one WebSocket write.
	WriteTimeout time.Duration
	// SSHKeepaliveInterval and KeepaliveMaxMisses detect a dead SSH
	// connection.
	SSHKeepaliveInterval time.Duration
	KeepaliveMaxMisses   int
	// WSPingInterval and PingMaxMisses detect a dead WebSocket client.
	WSPingInterval time.Duration
	PingMaxMisses  int
	// RevalidationInterval is the periodic re-authorization cadence.
	RevalidationInterval time.Duration
}

// DefaultLimits are the v0.4.0 defaults.
func DefaultLimits() Limits {
	return Limits{
		MaxSessionsPerUser:   4,
		MaxSessionsPerServer: 8,
		MaxSessionsTotal:     32,
		IdleTimeout:          10 * time.Minute,
		SessionLifetime:      4 * time.Hour,
		OutputQueueLimit:     256 << 10,
		ReadLimit:            8 << 10,
		WriteTimeout:         10 * time.Second,
		SSHKeepaliveInterval: 30 * time.Second,
		KeepaliveMaxMisses:   3,
		WSPingInterval:       30 * time.Second,
		PingMaxMisses:        2,
		RevalidationInterval: 60 * time.Second,
	}
}

// WebSocket close codes carried after the upgrade. Pre-upgrade failures
// use HTTP statuses instead; these codes exist for post-upgrade
// re-checks and session end states.
const (
	CloseNormalExit       = 4000
	CloseSessionLimit     = 4001
	CloseKeyUnavailable   = 4002
	CloseHostKeyUntrusted = 4003
	CloseHostKeyChanged   = 4004
	CloseRevoked          = 4005
	CloseIdleTimeout      = 4006
	CloseLifetimeExceeded = 4007
	CloseSSHError         = 4008
	CloseServerShutdown   = 4009
)

// Close reasons are short, constant strings in the WebSocket close
// payload and double as audit close_reason values.
const (
	ReasonNormalExit         = "exit"
	ReasonRevoked            = "revoked"
	ReasonLogout             = "logout"
	ReasonIdleTimeout        = "idle_timeout"
	ReasonLifetimeExceeded   = "lifetime_exceeded"
	ReasonSSHError           = "ssh_error"
	ReasonConnectFailed      = "connect_failed"
	ReasonServerShutdown     = "server_shutdown"
	ReasonClientGone         = "client_disconnect"
	ReasonClientUnresponsive = "client_unresponsive"
	ReasonProtocolViolation  = "protocol_violation"
	ReasonWriteFailed        = "write_failed"
)

// auditWriteTimeout bounds every audit insert so auditDone always
// closes, keeping teardown waits bounded.
const auditWriteTimeout = 5 * time.Second

// auditCloseWait bounds the teardown wait for the audit open result; it
// must exceed auditWriteTimeout.
const auditCloseWait = 10 * time.Second

// Errors returned to the HTTP layer for mapping onto statuses.
var (
	// ErrKilled: the session was killed (logout/shutdown) before or
	// during the requested step.
	ErrKilled = errors.New("terminal session killed")
	// ErrNotUpgraded: a lifecycle step ran out of order.
	ErrNotUpgraded = errors.New("terminal session not upgraded")
	// Reservation limit denials map to distinct HTTP statuses.
	ErrUserSessionLimit   = errors.New("terminal session limit reached for user")
	ErrServerSessionLimit = errors.New("terminal session limit reached for server")
	ErrGlobalSessionLimit = errors.New("terminal session limit reached globally")
)

// Identity is the authenticated actor behind a live session token.
type Identity struct {
	UserID int64
	Role   string
}

// IdentityResolver resolves a session-token hash to a live identity.
// Implemented over auth.Service.IdentityBySessionHash; the raw token
// never reaches this package. The resolver is called inside the
// Registry mutex at reservation so a session invalidated by a
// concurrent logout can never reserve again.
type IdentityResolver interface {
	BySessionHash(ctx context.Context, tokenHash string) (Identity, error)
}

// SessionActivityRecorder updates server-side auth session activity when a
// live terminal receives real operator input or resize events.
type SessionActivityRecorder interface {
	TouchSessionActivityByHash(ctx context.Context, tokenHash string)
}

// AuditStore persists audit events. *audit.Store implements it; the
// interface keeps concurrency tests injectable.
type AuditStore interface {
	Insert(ctx context.Context, e audit.Event) error
}

// RevocationReason explains a revalidation denial; it doubles as the
// audit close_reason. Empty means still authorized.
type RevocationReason string

const (
	RevocationNone       RevocationReason = ""
	RevocationSession    RevocationReason = "revoked"
	RevocationPermission RevocationReason = "permission_revoked"
	RevocationServerGone RevocationReason = "server_gone"
	RevocationKeyChanged RevocationReason = "host_key_changed"
)

// Revalidator periodically re-checks that a live session is still
// authorized: the auth session is valid, the role still holds
// servers.connect, the server still exists and the trusted host key is
// byte-identical to the one the session dialed with. Any error is a
// denial (fail-closed).
type Revalidator interface {
	Revalidate(ctx context.Context, tokenHash string, serverID int64, dialFingerprint string) (RevocationReason, error)
}

// Dialer connects one terminal session to its server. Implemented by
// the wiring layer over the server service (inventory, trust,
// credential decryption) and the SSH manager (single connect budget,
// strict host-key verification). Errors should implement
// server.FailureReason so the transport maps them onto close codes.
type Dialer interface {
	DialSession(ctx context.Context, serverID int64) (SSHClient, error)
}

// CloseCodeForReason maps a structured connectivity failure reason onto
// its WebSocket close code.
func CloseCodeForReason(reason string) int {
	switch reason {
	case "credential_missing":
		return CloseKeyUnavailable
	case "host_key_untrusted":
		return CloseHostKeyUntrusted
	case "host_key_changed":
		return CloseHostKeyChanged
	case "credential_rejected":
		// The stored credential no longer authenticates: the terminal
		// cannot open. It is an SSH-side failure from the session's
		// point of view.
		return CloseSSHError
	default:
		return CloseSSHError
	}
}

// SSHClient is one authenticated SSH connection backing a session
// (implemented by *ssh.TerminalClient).
type SSHClient interface {
	// OpenPTY allocates one pseudo-terminal with an interactive
	// default shell. One PTY per client (ADR-011).
	OpenPTY(ctx context.Context, cols, rows int) (PTY, error)
	// Keepalive probes the connection; a returned error counts as a
	// missed keepalive.
	Keepalive(ctx context.Context) error
	Close() error
}

// PTY is one interactive shell channel (implemented by the ssh
// package). Read merges stdout and stderr; Wait must follow Read EOF.
type PTY interface {
	Resize(cols, rows int) error
	Write(p []byte) (int, error)
	Read(p []byte) (int, error)
	Wait() (exitStatus int, err error)
	Close()
}

// Conn is the WebSocket transport from the session's point of view.
// The HTTP adapter maps coder/websocket onto it. Binary frames carry
// raw terminal output toward the client; text frames carry the JSON
// control protocol in both directions. Close must be idempotent.
type Conn interface {
	// Read blocks for the next client frame; ctx cancellation (logout,
	// shutdown, teardown) must free it.
	Read(ctx context.Context) (data []byte, binary bool, err error)
	// Write sends one frame; binary=true is raw terminal output,
	// false is a JSON control frame.
	Write(ctx context.Context, data []byte, binary bool) error
	// Ping probes the client; a returned error counts as a miss.
	Ping(ctx context.Context) error
	// Close(code, reason) ends the WebSocket.
	Close(code int, reason string) error
}
