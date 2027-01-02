// Package runbooks implements fleet-wide parameterized script runbooks,
// bounded concurrent SSH execution, live progress persistence, and cancellation.
package runbooks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"suar/internal/auth"
)

const (
	InterpreterSH   = "sh"
	InterpreterBash = "bash"

	DefaultTimeoutSeconds = 60
	MinTimeoutSeconds     = 5
	MaxTimeoutSeconds     = 3600

	DefaultMaxConcurrency = 5
	MinMaxConcurrency     = 1
	MaxMaxConcurrency     = 20

	MaxScriptBytes       = 65536
	MaxNameRunes         = 120
	MaxLabelRunes        = 80
	MaxDefaultValueBytes = 1024
	MaxParamValueBytes   = 4096
	MaxCustomServerIDs   = 200

	ScopeAll    = "all"
	ScopeGroup  = "group"
	ScopeTag    = "tag"
	ScopeServer = "server"
	ScopeCustom = "custom"

	RunStatusRunning       = "running"
	RunStatusCompleted     = "completed"
	RunStatusPartialFailed = "partial_failed"
	RunStatusFailed        = "failed"
	RunStatusCanceled      = "canceled"

	TargetStatusPending   = "pending"
	TargetStatusRunning   = "running"
	TargetStatusSucceeded = "succeeded"
	TargetStatusFailed    = "failed"
	TargetStatusTimedOut  = "timed_out"
	TargetStatusCanceled  = "canceled"
	TargetStatusSkipped   = "skipped"

	DefaultRunPage     = 1
	DefaultRunPageSize = 20
	MaxRunPage         = 100000
	MaxRunPageSize     = 100

	RedactedParamValue = "[REDACTED]"
)

var (
	// ErrNotFound is returned when a runbook or run does not exist.
	ErrNotFound = errors.New("runbook resource not found")
	// ErrAlreadyExists is returned when a runbook name conflicts with an existing one.
	ErrAlreadyExists = errors.New("runbook name already exists")
	// ErrInvalidInput is returned when a runbook or execution payload fails validation.
	ErrInvalidInput = errors.New("invalid runbook input")
	// ErrInvalidReference is returned when a referenced scope target does not exist.
	ErrInvalidReference = errors.New("invalid runbook scope reference")
	// ErrConflict is returned when an operation conflicts with the current run state.
	ErrConflict = errors.New("runbook state conflict")
	// ErrForbidden is returned when a scoped caller lacks access to the target servers.
	ErrForbidden = errors.New("insufficient server scope")
	// ErrApprovalRequired is returned when execution requires HITL or JIT approval.
	ErrApprovalRequired = errors.New("runbook execution requires human or JIT approval")
	// ErrPayloadModified is returned when a runbook script or interpreter changed after approval.
	ErrPayloadModified = errors.New("runbook payload changed after approval")
	// ErrAuditUnavailable is returned when a fail-closed audit write fails.
	ErrAuditUnavailable = errors.New("audit logging unavailable")
	// ErrShuttingDown is returned when new executions are rejected during shutdown.
	ErrShuttingDown = errors.New("runbooks service is shutting down")
	// ErrDatabaseFailure is returned for classified database errors.
	ErrDatabaseFailure = errors.New("database failure")
)

func classifyDBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch {
	case pgErr.Code == "23505":
		return ErrAlreadyExists
	case pgErr.Code == "23503":
		return ErrInvalidReference
	case strings.HasPrefix(pgErr.Code, "23"):
		return fmt.Errorf("%w: constraint %s", ErrDatabaseFailure, pgErr.Code)
	default:
		return fmt.Errorf("%w: code %s", ErrDatabaseFailure, pgErr.Code)
	}
}

// Actor identifies the authenticated user triggering a runbook mutation or run.
type Actor struct {
	ID       int64
	Username string
	Role     auth.Role
}

// ParameterDef defines one typed parameter accepted by a runbook.
type ParameterDef struct {
	Name         string `json:"name"`
	Label        string `json:"label"`
	DefaultValue string `json:"defaultValue"`
	Required     bool   `json:"required"`
	Secret       bool   `json:"secret"`
}

// LastRunSummary summarizes the most recent execution of a runbook.
type LastRunSummary struct {
	ID             int64      `json:"id"`
	Status         string     `json:"status"`
	StartedAt      time.Time  `json:"startedAt"`
	FinishedAt     *time.Time `json:"finishedAt"`
	TargetCount    int        `json:"targetCount"`
	SucceededCount int        `json:"succeededCount"`
	FailedCount    int        `json:"failedCount"`
	CanceledCount  int        `json:"canceledCount"`
}

// Runbook is a reusable fleet automation script definition.
type Runbook struct {
	ID               int64           `json:"id"`
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Script           string          `json:"script"`
	Interpreter      string          `json:"interpreter"`
	TimeoutSeconds   int             `json:"timeoutSeconds"`
	MaxConcurrency   int             `json:"maxConcurrency"`
	DefaultScopeType string          `json:"defaultScopeType"`
	DefaultScopeID   *int64          `json:"defaultScopeId"`
	Parameters       []ParameterDef  `json:"parameters"`
	MCPAllowed       bool            `json:"mcp_allowed"`
	RequireApproval  bool            `json:"require_approval"`
	CreatedBy        *int64          `json:"createdBy"`
	UpdatedBy        *int64          `json:"updatedBy"`
	CreatedAt        time.Time       `json:"createdAt"`
	UpdatedAt        time.Time       `json:"updatedAt"`
	LastRun          *LastRunSummary `json:"lastRun"`
}

// Summary provides fleet runbook summary counts for the library view.
type Summary struct {
	TotalRunbooks      int `json:"totalRunbooks"`
	ActiveRuns         int `json:"activeRuns"`
	Completed24h       int `json:"completed24h"`
	FailedOrPartial24h int `json:"failedOrPartial24h"`
}

// ListResponse is the response payload for GET /api/v1/runbooks.
type ListResponse struct {
	Items   []Runbook `json:"items"`
	Summary Summary   `json:"summary"`
}

// RunbookRun records one fleet execution of a runbook.
type RunbookRun struct {
	ID                  int64             `json:"id"`
	RunbookID           *int64            `json:"runbookId"`
	RunbookName         string            `json:"runbookName"`
	ScriptSnapshot      string            `json:"scriptSnapshot"`
	Interpreter         string            `json:"interpreter"`
	TimeoutSeconds      int               `json:"timeoutSeconds"`
	MaxConcurrency      int               `json:"maxConcurrency"`
	ScopeType           string            `json:"scopeType"`
	ScopeID             *int64            `json:"scopeId"`
	TargetCount         int               `json:"targetCount"`
	SucceededCount      int               `json:"succeededCount"`
	FailedCount         int               `json:"failedCount"`
	CanceledCount       int               `json:"canceledCount"`
	Status              string            `json:"status"`
	ParameterValues     map[string]string `json:"parameterValues"`
	TriggeredBy         *int64            `json:"triggeredBy"`
	TriggeredByUsername string            `json:"triggeredByUsername"`
	ScheduleID          *int64            `json:"scheduleId"`
	TriggerType         string            `json:"triggerType"`
	ScheduledFor        *time.Time        `json:"scheduledFor"`
	SkipReason          string            `json:"skipReason"`
	StartedAt           time.Time         `json:"startedAt"`
	FinishedAt          *time.Time        `json:"finishedAt"`
}

// RunbookRunTarget records the per-server outcome and bounded output of a run.
type RunbookRunTarget struct {
	ID              int64      `json:"id"`
	RunID           int64      `json:"runId"`
	ServerID        *int64     `json:"serverId"`
	ServerName      string     `json:"serverName"`
	Status          string     `json:"status"`
	ExitCode        *int       `json:"exitCode"`
	Output          string     `json:"output"`
	OutputTruncated bool       `json:"outputTruncated"`
	ErrorMessage    string     `json:"errorMessage"`
	StartedAt       *time.Time `json:"startedAt"`
	FinishedAt      *time.Time `json:"finishedAt"`
}

// RunDetail is the response payload for GET /api/v1/runbooks/runs/{runId}.
type RunDetail struct {
	Run     RunbookRun         `json:"run"`
	Targets []RunbookRunTarget `json:"targets"`
}

// Pagination holds standard page metadata for paginated lists.
type Pagination struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"pageSize"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"totalPages"`
}

// RunListFilter filters and paginates run history queries.
type RunListFilter struct {
	Page       int
	PageSize   int
	Status     string
	RunbookID  int64
	ScheduleID int64
}

// RunListPage is the paginated response for GET /api/v1/runbooks/runs.
type RunListPage struct {
	Items      []RunbookRun `json:"items"`
	Pagination Pagination   `json:"pagination"`
}

// CreateRequest defines fields for creating a runbook.
type CreateRequest struct {
	Name             string         `json:"name"`
	Description      string         `json:"description"`
	Script           string         `json:"script"`
	Interpreter      string         `json:"interpreter"`
	TimeoutSeconds   int            `json:"timeoutSeconds"`
	MaxConcurrency   int            `json:"maxConcurrency"`
	DefaultScopeType string         `json:"defaultScopeType"`
	DefaultScopeID   *int64         `json:"defaultScopeId"`
	Parameters       []ParameterDef `json:"parameters"`
	MCPAllowed       bool           `json:"mcp_allowed"`
	RequireApproval  bool           `json:"require_approval"`
}

// UpdateRequest defines partial fields for updating a runbook.
type UpdateRequest struct {
	Name              *string
	Description       *string
	Script            *string
	Interpreter       *string
	TimeoutSeconds    *int
	MaxConcurrency    *int
	DefaultScopeType  *string
	DefaultScopeIDSet bool
	DefaultScopeID    *int64
	Parameters        *[]ParameterDef
	MCPAllowed        *bool
	RequireApproval   *bool
}

// ExecuteRequest configures a fleet execution of an existing runbook.
type ExecuteRequest struct {
	ScopeType           string            `json:"scopeType"`
	ScopeID             *int64            `json:"scopeId"`
	ServerIDs           []int64           `json:"serverIds"`
	ParameterValues     map[string]string `json:"parameters"`
	ApprovalReason      string            `json:"approval_reason,omitempty"`
	ExpectedScript      *string           `json:"-"`
	ExpectedInterpreter *string           `json:"-"`
}

// ResolvedTarget captures one effective target server and its JIT policy for
// pre-execution approval evaluation.
type ResolvedTarget struct {
	ServerID              int64
	ServerName            string
	JITApprovalRequired   bool
	JITMaxDurationMinutes int
	JITEnforceForAdmins   bool
}

// ExecutePreflight holds validated runbook execution inputs and resolved
// targets before launching SSH work (used by HITL approval enforcement).
type ExecutePreflight struct {
	Runbook        Runbook
	ScopeType      string
	ScopeID        *int64
	Targets        []ResolvedTarget
	ExecEnv        map[string]string
	RedactedParams map[string]string
}
