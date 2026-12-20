package runbooks

import "time"

const (
	ScheduleTypeOnce      = "once"
	ScheduleTypeRecurring = "recurring"

	OverlapPolicySkip  = "skip"
	OverlapPolicyAllow = "allow"

	MisfirePolicySkip    = "skip"
	MisfirePolicyRunOnce = "run_once"

	TriggerManual            = "manual"
	TriggerScheduled         = "scheduled"
	TriggerScheduleManualNow = "schedule_manual_now"

	RunStatusTimedOut       = "timed_out"
	RunStatusSkippedOverlap = "skipped_overlap"
	RunStatusSkippedMisfire = "skipped_misfire"

	DefaultScheduleTimezone = "UTC"
	MaxScheduleNameRunes    = 120
	MaxPreviewCount         = 5

	ScopeModeInherit  = "inherit"
	ScopeModeOverride = "override"
)

// RunbookSchedule represents a persisted one-time or recurring runbook schedule.
type RunbookSchedule struct {
	ID              int64             `json:"id"`
	Name            string            `json:"name"`
	RunbookID       int64             `json:"runbookId"`
	RunbookName     string            `json:"runbookName"`
	Enabled         bool              `json:"enabled"`
	ScheduleType    string            `json:"scheduleType"`
	CronExpr        *string           `json:"cronExpr"`
	RunAt           *time.Time        `json:"runAt"`
	Timezone        string            `json:"timezone"`
	ScopeMode       string            `json:"scopeMode"`
	ScopeType       string            `json:"scopeType"`
	ScopeID         *int64            `json:"scopeId"`
	ServerIDs       []int64           `json:"serverIds"`
	ParameterValues map[string]string `json:"parameterValues"`
	OverlapPolicy   string            `json:"overlapPolicy"`
	MisfirePolicy   string            `json:"misfirePolicy"`
	TimeoutSeconds  int               `json:"timeoutSeconds"`
	NextRunAt       *time.Time        `json:"nextRunAt"`
	LastRunAt       *time.Time        `json:"lastRunAt"`
	LastStatus      *string           `json:"lastStatus"`
	CreatedBy       *int64            `json:"createdBy"`
	UpdatedBy       *int64            `json:"updatedBy"`
	CreatedAt       time.Time         `json:"createdAt"`
	UpdatedAt       time.Time         `json:"updatedAt"`
}

// ScheduleDetail returns one schedule alongside its most recent executions.
type ScheduleDetail struct {
	Schedule   RunbookSchedule `json:"schedule"`
	RecentRuns []RunbookRun    `json:"recentRuns"`
}

// ScheduleListFilter filters runbook schedule queries.
type ScheduleListFilter struct {
	RunbookID int64
	Enabled   *bool
}

// ScheduleCreateRequest defines fields for creating a runbook schedule.
type ScheduleCreateRequest struct {
	Name            string            `json:"name"`
	RunbookID       int64             `json:"runbookId"`
	Enabled         *bool             `json:"enabled"`
	ScheduleType    string            `json:"scheduleType"`
	CronExpr        *string           `json:"cronExpr"`
	RunAt           *time.Time        `json:"runAt"`
	Timezone        string            `json:"timezone"`
	ScopeMode       string            `json:"scopeMode"`
	ScopeType       string            `json:"scopeType"`
	ScopeID         *int64            `json:"scopeId"`
	ServerIDs       []int64           `json:"serverIds"`
	ParameterValues map[string]string `json:"parameterValues"`
	OverlapPolicy   string            `json:"overlapPolicy"`
	MisfirePolicy   string            `json:"misfirePolicy"`
	TimeoutSeconds  int               `json:"timeoutSeconds"`
}

// ScheduleUpdateRequest defines partial fields for updating a runbook schedule.
type ScheduleUpdateRequest struct {
	Name            *string
	RunbookID       *int64
	Enabled         *bool
	ScheduleType    *string
	CronExprSet     bool
	CronExpr        *string
	RunAtSet        bool
	RunAt           *time.Time
	Timezone        *string
	ScopeMode       *string
	ScopeType       *string
	ScopeIDSet      bool
	ScopeID         *int64
	ServerIDs       *[]int64
	ParameterValues *map[string]string
	OverlapPolicy   *string
	MisfirePolicy   *string
	TimeoutSeconds  *int
}

// SchedulePreviewRequest validates a cron or one-time spec and previews upcoming runs.
type SchedulePreviewRequest struct {
	ScheduleType string     `json:"scheduleType"`
	CronExpr     string     `json:"cronExpr"`
	RunAt        *time.Time `json:"runAt"`
	Timezone     string     `json:"timezone"`
	Count        int        `json:"count"`
	RunbookID    *int64     `json:"runbookId,omitempty"`
	ScopeMode    string     `json:"scopeMode,omitempty"`
	ScopeType    string     `json:"scopeType,omitempty"`
	ScopeID      *int64     `json:"scopeId,omitempty"`
	ServerIDs    []int64    `json:"serverIds,omitempty"`
}

// SchedulePreviewResponse returns upcoming execution times in UTC and local timezone,
// plus optional effective target summary when runbookId is provided.
type SchedulePreviewResponse struct {
	Timezone             string           `json:"timezone"`
	NextRuns             []PreviewRunTime `json:"nextRuns"`
	EffectiveTargetCount *int             `json:"effectiveTargetCount,omitempty"`
	EffectiveTargets     []string         `json:"effectiveTargets,omitempty"`
	EffectiveScopeType   string           `json:"effectiveScopeType,omitempty"`
	EffectiveScopeID     *int64           `json:"effectiveScopeId,omitempty"`
	TargetError          string           `json:"targetError,omitempty"`
}
