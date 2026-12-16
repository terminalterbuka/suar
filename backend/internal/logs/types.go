// Package logs implements agentless target discovery, bounded snapshot
// retrieval, and live WebSocket log streaming over SSH for journald,
// Docker, and Podman.
package logs

import (
	"context"
	"errors"
	"io"
	"time"

	"suar/internal/audit"
	"suar/internal/server"
)

// Source identifies a supported log backend on target hosts.
type Source string

const (
	SourceJournald Source = "journald"
	SourceDocker   Source = "docker"
	SourcePodman   Source = "podman"
	SourceFile     Source = "file"
)

const actionLogsArchivesList = audit.ActionLogsArchivesList

// UnavailableReason classifies why a host log tool could not be used.
type UnavailableReason string

const (
	ReasonNotInstalled     UnavailableReason = "not_installed"
	ReasonNotRunning       UnavailableReason = "not_running"
	ReasonPermissionDenied UnavailableReason = "permission_denied"
	ReasonUnavailable      UnavailableReason = "unavailable"
)

// Limits bounds snapshot commands and live log streaming sessions.
type Limits struct {
	MaxStreamsPerUser    int
	MaxStreamsPerServer  int
	MaxStreamsTotal      int
	SnapshotTimeout      time.Duration
	IdleTimeout          time.Duration
	MaxDuration          time.Duration
	RevalidationInterval time.Duration
	WriteTimeout         time.Duration
	WSPingInterval       time.Duration
	PingMaxMisses        int
	ReadLimit            int
	MaxLineBytes         int
	MaxSnapshotBytes     int
	MaxStderrTailBytes   int
	MaxTargets           int
	BatchMaxLines        int
	BatchFlushInterval   time.Duration
	QueueLimit           int
}

// DefaultLimits returns the production defaults for log snapshots and streams.
func DefaultLimits() Limits {
	return Limits{
		MaxStreamsPerUser:    4,
		MaxStreamsPerServer:  4,
		MaxStreamsTotal:      32,
		SnapshotTimeout:      15 * time.Second,
		IdleTimeout:          10 * time.Minute,
		MaxDuration:          30 * time.Minute,
		RevalidationInterval: 30 * time.Second,
		WriteTimeout:         10 * time.Second,
		WSPingInterval:       30 * time.Second,
		PingMaxMisses:        2,
		ReadLimit:            4 << 10,
		MaxLineBytes:         16 << 10,
		MaxSnapshotBytes:     1 << 20,
		MaxStderrTailBytes:   8 << 10,
		MaxTargets:           500,
		BatchMaxLines:        64,
		BatchFlushInterval:   50 * time.Millisecond,
		QueueLimit:           256,
	}
}

// WebSocket close codes for live log streams.
const (
	CloseNormalExit       = 4000
	CloseStreamLimit      = 4001
	CloseKeyUnavailable   = 4002
	CloseHostKeyUntrusted = 4003
	CloseHostKeyChanged   = 4004
	CloseRevoked          = 4005
	CloseIdleTimeout      = 4006
	CloseMaxDuration      = 4007
	CloseSSHError         = 4008
	CloseServerShutdown   = 4009
)

// Stream close reasons sent in "end" frames and audit close_reason metadata.
const (
	ReasonEOF                = "eof"
	ReasonClientStop         = "client_stop"
	ReasonClientGone         = "client_disconnect"
	ReasonClientUnresponsive = "client_unresponsive"
	ReasonProtocolViolation  = "protocol_violation"
	ReasonLogout             = "logout"
	ReasonServerShutdown     = "server_shutdown"
	ReasonIdleTimeout        = "idle_timeout"
	ReasonMaxDuration        = "max_duration"
	ReasonSSHError           = "ssh_error"
	ReasonSSHTimeout         = "ssh_timeout"
	ReasonTargetNotFound     = "target_not_found"
)

// Domain errors surfaced to the HTTP layer.
var (
	ErrInvalidParams     = errors.New("invalid log query parameters")
	ErrTargetNotFound    = errors.New("requested log target was not found")
	ErrKilled            = errors.New("log stream killed")
	ErrNotUpgraded       = errors.New("log stream not upgraded")
	ErrUserStreamLimit   = errors.New("log stream limit reached for user")
	ErrServerStreamLimit = errors.New("log stream limit reached for server")
	ErrGlobalStreamLimit = errors.New("log stream limit reached globally")
)

// Target represents one discoverable unit or container on a target server.
type Target struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// TargetsResult is the response payload for log target discovery.
type TargetsResult struct {
	Source            Source            `json:"source"`
	Available         bool              `json:"available"`
	UnavailableReason UnavailableReason `json:"unavailableReason"`
	Message           string            `json:"message"`
	Targets           []Target          `json:"targets"`
	Truncated         bool              `json:"truncated"`
}

// LogLine is one parsed, sanitized log line.
type LogLine struct {
	Timestamp string `json:"timestamp"`
	Stream    string `json:"stream"`
	Text      string `json:"text"`
}

// LogArchive describes the active file or one rotated archive for an allowlisted log file.
type LogArchive struct {
	Name       string `json:"name"`
	SizeBytes  int64  `json:"sizeBytes"`
	ModifiedAt string `json:"modifiedAt"`
	IsGzip     bool   `json:"isGzip"`
	IsActive   bool   `json:"isActive"`
}

// ArchivesRequest identifies a rotated archive discovery query for an allowlisted log file.
type ArchivesRequest struct {
	Target string
}

// ArchivesResult is the response payload for rotated log archive discovery.
type ArchivesResult struct {
	Target            string            `json:"target"`
	Available         bool              `json:"available"`
	UnavailableReason UnavailableReason `json:"unavailableReason"`
	Message           string            `json:"message"`
	Archives          []LogArchive      `json:"archives"`
	Truncated         bool              `json:"truncated"`
}

// SnapshotResult is the response payload for bounded log snapshot reads.
type SnapshotResult struct {
	Source            Source            `json:"source"`
	Target            string            `json:"target"`
	Archive           string            `json:"archive,omitempty"`
	Available         bool              `json:"available"`
	UnavailableReason UnavailableReason `json:"unavailableReason"`
	Message           string            `json:"message"`
	Lines             []LogLine         `json:"lines"`
	Truncated         bool              `json:"truncated"`
	FetchedAt         string            `json:"fetchedAt"`
}

// TargetsRequest identifies a target discovery query.
type TargetsRequest struct {
	Source Source
}

// SnapshotRequest identifies a bounded log snapshot or live stream query.
type SnapshotRequest struct {
	Source   Source
	Target   string
	Lines    int
	Since    string
	Until    string
	Priority string
	Archive  string
	Filter   string
}

// CommandResult is the bounded execution result from SSH.
type CommandResult struct {
	Stdout            []byte
	StderrTail        string
	ExitCode          int
	ExitStatusMissing bool
	Truncated         bool
}

// DialRequestResolver resolves a server ID into an in-memory SSH dial request.
type DialRequestResolver interface {
	ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, string, error)
}

// CommandRunner executes a single fixed read-only command over SSH.
type CommandRunner interface {
	RunLogCommand(ctx context.Context, req server.TestRequest, cmd string) (CommandResult, error)
}

// Stream is one live remote command stream over SSH.
type Stream interface {
	Stdout() io.Reader
	Stderr() io.Reader
	Wait() (exitCode int, exitMissing bool, err error)
	Close() error
}

// Dialer opens a live log stream for a validated server and request.
type Dialer interface {
	OpenLogStream(ctx context.Context, serverID int64, req SnapshotRequest) (Stream, error)
}

// Identity is the authenticated actor behind a session token hash.
type Identity struct {
	UserID int64
	Role   string
}

// IdentityResolver resolves a session-token hash to a live identity.
type IdentityResolver interface {
	BySessionHash(ctx context.Context, tokenHash string) (Identity, error)
}

// AuditStore persists audit events.
type AuditStore interface {
	Insert(ctx context.Context, e audit.Event) error
}

// RevocationReason explains why a live stream was revoked during revalidation.
type RevocationReason string

const (
	RevocationNone       RevocationReason = ""
	RevocationSession    RevocationReason = "revoked"
	RevocationPermission RevocationReason = "permission_revoked"
	RevocationServerGone RevocationReason = "server_gone"
	RevocationKeyChanged RevocationReason = "host_key_changed"
)

// Revalidator periodically verifies that a live log stream remains authorized.
type Revalidator interface {
	Revalidate(ctx context.Context, tokenHash string, serverID int64, dialFingerprint string) (RevocationReason, error)
}

// Conn is the WebSocket transport interface consumed by StreamSession.
type Conn interface {
	Read(ctx context.Context) (data []byte, binary bool, err error)
	Write(ctx context.Context, data []byte, binary bool) error
	Ping(ctx context.Context) error
	Close(code int, reason string) error
}
