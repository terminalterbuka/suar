// Package triage implements Suar's pluggable, non-root SSH diagnostics engine
// and PostgreSQL persistence for server triage runs.
package triage

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// CheckStatus classifies the outcome severity of a triage check or overall run.
type CheckStatus string

const (
	StatusClean      CheckStatus = "clean"
	StatusWarning    CheckStatus = "warning"
	StatusCritical   CheckStatus = "critical"
	StatusRestricted CheckStatus = "restricted"
)

// CheckID uniquely identifies a pluggable triage check module.
type CheckID string

const (
	CheckDmesg          CheckID = "dmesg"
	CheckBruteforce     CheckID = "bruteforce"
	CheckFailedServices CheckID = "failed_services"
)

const (
	TriggerManual    = "manual"
	TriggerScheduled = "scheduled"

	DefaultWindowHours = 24
	MinWindowHours     = 1
	MaxWindowHours     = 168

	defaultCommandTimeout = 12 * time.Second
	defaultCommandMaxByte = 512 << 10
)

var (
	ErrInvalidInput     = errors.New("invalid triage input")
	ErrNotFound         = errors.New("triage resource not found")
	ErrDuplicateCheck   = errors.New("duplicate triage check")
	ErrAuditUnavailable = errors.New("audit logging unavailable")
)

// CheckDescriptor describes a registered triage check for discovery and UI display.
type CheckDescriptor struct {
	ID          CheckID `json:"id"`
	Label       string  `json:"label"`
	Description string  `json:"description"`
}

// CheckInput configures a single check execution against one server.
type CheckInput struct {
	ServerID    int64
	WindowHours int
	Now         time.Time
}

// CheckResult holds the structured diagnostic outcome for one check module.
type CheckResult struct {
	CheckID       CheckID        `json:"checkId"`
	Label         string         `json:"label"`
	Status        CheckStatus    `json:"status"`
	Summary       string         `json:"summary"`
	Details       map[string]any `json:"details,omitempty"`
	Hint          string         `json:"hint,omitempty"`
	FindingsCount int            `json:"findingsCount"`
	WindowHours   int            `json:"windowHours"`
	DurationMS    int64          `json:"durationMs"`
}

// CommandResult captures bounded stdout/stderr and exit metadata from one command.
type CommandResult struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
}

// CommandRunner executes a single bounded diagnostic command on a target host.
type CommandRunner interface {
	Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error)
}

// TriageSession is a reusable remote command execution session for one server.
type TriageSession interface {
	CommandRunner
	Close() error
}

// SessionDialer opens an authenticated remote triage session for a server.
type SessionDialer interface {
	DialTriageSession(ctx context.Context, serverID int64) (TriageSession, string, error)
}

// Check is a pluggable diagnostic check module.
type Check interface {
	Descriptor() CheckDescriptor
	Run(ctx context.Context, runner CommandRunner, input CheckInput) (CheckResult, error)
}

// RunServerRequest configures an on-demand or scheduled server triage run.
type RunServerRequest struct {
	Checks      []string `json:"checks,omitempty"`
	WindowHours *int     `json:"windowHours,omitempty"`
}

// TriageRun is a persisted execution record for one server.
type TriageRun struct {
	ID                int64         `json:"id"`
	ServerID          int64         `json:"serverId"`
	ServerName        string        `json:"serverName,omitempty"`
	ScheduleID        *int64        `json:"scheduleId,omitempty"`
	TriggerSource     string        `json:"triggerSource"`
	TriggeredByUserID *int64        `json:"triggeredByUserId,omitempty"`
	OverallStatus     CheckStatus   `json:"overallStatus"`
	WindowHours       int           `json:"windowHours"`
	ChecksRequested   []string      `json:"checksRequested"`
	Results           []CheckResult `json:"results"`
	SummaryText       string        `json:"summaryText"`
	StartedAt         time.Time     `json:"startedAt"`
	CompletedAt       time.Time     `json:"completedAt"`
	DurationMS        int64         `json:"durationMs"`
}

// RunListPage holds paginated server triage run history.
type RunListPage struct {
	Items  []TriageRun `json:"items"`
	Total  int64       `json:"total"`
	Limit  int         `json:"limit"`
	Offset int         `json:"offset"`
}

// TriageSchedule represents a stored scheduled triage policy.
type TriageSchedule struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	Enabled      bool       `json:"enabled"`
	ScopeType    string     `json:"scopeType"`
	ScopeID      *int64     `json:"scopeId,omitempty"`
	Checks       []string   `json:"checks"`
	RunTimes     []string   `json:"runTimes"`
	Timezone     string     `json:"timezone"`
	WindowHours  int        `json:"windowHours"`
	DeliveryMode string     `json:"deliveryMode"`
	ChannelIDs   []int64    `json:"channelIds"`
	LastRunAt    *time.Time `json:"lastRunAt,omitempty"`
	NextRunAt    *time.Time `json:"nextRunAt,omitempty"`
	LastStatus   *string    `json:"lastStatus,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
}

// NormalizeWindowHours validates and defaults the triage lookback window (1..168 hours).
func NormalizeWindowHours(window *int) (int, error) {
	if window == nil {
		return DefaultWindowHours, nil
	}
	if *window < MinWindowHours || *window > MaxWindowHours {
		return 0, fmt.Errorf("%w: windowHours must be between %d and %d", ErrInvalidInput, MinWindowHours, MaxWindowHours)
	}
	return *window, nil
}

func statusRank(s CheckStatus) int {
	switch s {
	case StatusCritical:
		return 3
	case StatusWarning:
		return 2
	case StatusRestricted:
		return 1
	case StatusClean:
		return 0
	default:
		return 0
	}
}

// ComputeOverallStatus reduces check results by severity:
// critical > warning > restricted > clean.
func ComputeOverallStatus(results []CheckResult) CheckStatus {
	overall := StatusClean
	bestRank := statusRank(overall)
	for _, r := range results {
		rank := statusRank(r.Status)
		if rank > bestRank {
			bestRank = rank
			overall = r.Status
		}
	}
	return overall
}
