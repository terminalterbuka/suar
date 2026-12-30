// Package forensics implements automated read-only SSH forensic snapshot capture
// on alert OK->Firing transitions, incident postmortem persistence, and Markdown export.
package forensics

import (
	"context"
	"errors"
	"time"
)

const (
	// MaxSnapshotBytes is the strict 32 KiB UTF-8 payload cap for forensic snapshots.
	MaxSnapshotBytes = 32 * 1024

	DefaultMaxConcurrent  = 3
	DefaultQueueSize      = 32
	DefaultCaptureTimeout = 10 * time.Second
	DefaultServerCooldown = 60 * time.Second

	StatusPending  = "pending"
	StatusCaptured = "captured"
	StatusPartial  = "partial"
	StatusFailed   = "failed"
	StatusSkipped  = "skipped"

	PostmortemStatusDraft = "draft"
	PostmortemStatusFinal = "final"

	MaxSummaryRunes = 2000
	MaxSectionRunes = 8000
)

var (
	ErrNotFound         = errors.New("incident resource not found")
	ErrInvalidInput     = errors.New("invalid incident postmortem input")
	ErrAuditUnavailable = errors.New("audit logging unavailable")
)

// CommandRunner executes a read-only command on a server over SSH and returns stdout.
type CommandRunner interface {
	Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error)
}

// TopProcess is a sanitized, comm-only process entry persisted on firing
// CPU/Memory alert events.
type TopProcess struct {
	PID    int     `json:"pid"`
	User   string  `json:"user"`
	Comm   string  `json:"comm"`
	CPUPct float64 `json:"cpu_pct"`
	MemPct float64 `json:"mem_pct"`
}

// AlertEvent represents a persisted firing incident lifecycle record.
type AlertEvent struct {
	ID                     int64        `json:"id"`
	RuleID                 *int64       `json:"rule_id,omitempty"`
	RuleName               string       `json:"rule_name"`
	Condition              string       `json:"condition"`
	Severity               string       `json:"severity"`
	ServerID               int64        `json:"server_id"`
	ServerName             string       `json:"server_name"`
	ServerHostname         string       `json:"server_hostname,omitempty"`
	Summary                string       `json:"summary"`
	FiredAt                time.Time    `json:"fired_at"`
	ResolvedAt             *time.Time   `json:"resolved_at,omitempty"`
	CreatedAt              time.Time    `json:"created_at"`
	TopProcesses           []TopProcess `json:"top_processes,omitempty"`
	TopProcessesRestricted bool         `json:"top_processes_restricted,omitempty"`
	HasForensics           bool         `json:"has_forensics"`
	ForensicsStatus        string       `json:"forensics_status,omitempty"`
	HasPostmortem          bool         `json:"has_postmortem"`
	PostmortemStatus       string       `json:"postmortem_status,omitempty"`
}

// Section is one parsed diagnostic output section inside a forensic snapshot.
type Section struct {
	Key       string `json:"key"`
	Title     string `json:"title"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
}

// Snapshot is a persisted auto-forensics diagnostic capture linked to an alert event.
type Snapshot struct {
	ID         int64     `json:"id"`
	EventID    int64     `json:"event_id"`
	ServerID   int64     `json:"server_id"`
	RuleName   string    `json:"rule_name"`
	Severity   string    `json:"severity"`
	Status     string    `json:"status"`
	CapturedAt time.Time `json:"captured_at"`
	DurationMS int       `json:"duration_ms"`
	Truncated  bool      `json:"truncated"`
	ByteSize   int       `json:"byte_size"`
	Summary    string    `json:"summary"`
	Sections   []Section `json:"sections"`
	CreatedAt  time.Time `json:"created_at"`
}

// Postmortem is an operator-authored incident review linked 1:1 to an alert event.
type Postmortem struct {
	ID          int64     `json:"id"`
	EventID     int64     `json:"event_id"`
	ServerID    int64     `json:"server_id"`
	Status      string    `json:"status"`
	Summary     string    `json:"summary"`
	RootCause   string    `json:"root_cause"`
	Impact      string    `json:"impact"`
	Remediation string    `json:"remediation"`
	Notes       string    `json:"notes"`
	UpdatedBy   *int64    `json:"updated_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// UpsertPostmortemInput is the validated payload for creating or updating an incident postmortem.
type UpsertPostmortemInput struct {
	Status      string
	Summary     string
	RootCause   string
	Impact      string
	Remediation string
	Notes       string
}

// CaptureRequest describes a single asynchronous forensic snapshot job.
type CaptureRequest struct {
	EventID   int64
	ServerID  int64
	RuleName  string
	Condition string
	Severity  string
}
