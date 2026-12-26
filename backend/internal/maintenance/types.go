// Package maintenance implements Scheduled Maintenance Windows (one-time and
// recurring 5-field cron with IANA timezones), interval algebra, alert
// suppression checks, and Uptime SLA exclusion intervals.
package maintenance

import (
	"errors"
	"time"
)

const (
	ScheduleTypeOneTime   = "one_time"
	ScheduleTypeRecurring = "recurring"

	TargetTypeAll    = "all"
	TargetTypeGroup  = "group"
	TargetTypeTag    = "tag"
	TargetTypeServer = "server"

	StatusDisabled  = "disabled"
	StatusActive    = "active"
	StatusScheduled = "scheduled"
	StatusExpired   = "expired"

	MaxNameRunes        = 120
	MaxDescriptionRunes = 500
	MinDurationMinutes  = 1
	MaxDurationMinutes  = 10080 // 7 days
)

var (
	ErrNotFound         = errors.New("maintenance window not found")
	ErrInvalidInput     = errors.New("invalid maintenance window input")
	ErrTargetNotFound   = errors.New("maintenance window target not found")
	ErrAuditUnavailable = errors.New("audit logging unavailable")
)

// Interval represents a half-open UTC time interval [Start, End).
type Interval struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Window is a persisted maintenance window configuration.
type Window struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	Enabled         bool       `json:"enabled"`
	ScheduleType    string     `json:"schedule_type"`
	StartsAt        *time.Time `json:"starts_at,omitempty"`
	EndsAt          *time.Time `json:"ends_at,omitempty"`
	CronExpr        *string    `json:"cron_expr,omitempty"`
	DurationMinutes *int       `json:"duration_minutes,omitempty"`
	Timezone        string     `json:"timezone"`
	TargetType      string     `json:"target_type"`
	TargetID        *int64     `json:"target_id,omitempty"`
	TargetName      string     `json:"target_name,omitempty"`
	SuppressAlerts  bool       `json:"suppress_alerts"`
	ExcludeFromSLA  bool       `json:"exclude_from_sla"`
	CreatedBy       *int64     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// WindowView enriches a persisted Window with computed status metadata at a point in time.
type WindowView struct {
	Window
	Status      string     `json:"status"`
	ActiveUntil *time.Time `json:"active_until,omitempty"`
	NextStartAt *time.Time `json:"next_start_at,omitempty"`
}

// ServerTarget holds a server ID and its group/tag memberships for target matching.
type ServerTarget struct {
	ServerID int64
	GroupIDs []int64
	TagIDs   []int64
}

// ActiveFilter filters active window queries by behavior flags.
type ActiveFilter struct {
	SuppressAlertsOnly bool
	ExcludeFromSLAOnly bool
}

// ActiveSummary summarizes currently active maintenance windows and affected servers.
type ActiveSummary struct {
	Windows           []WindowView `json:"windows"`
	AffectedServerIDs []int64      `json:"affected_server_ids"`
}

// UpsertInput is the validated payload for creating or updating a maintenance window.
type UpsertInput struct {
	Name            string
	Description     string
	Enabled         bool
	ScheduleType    string
	StartsAt        *time.Time
	EndsAt          *time.Time
	CronExpr        *string
	DurationMinutes *int
	Timezone        string
	TargetType      string
	TargetID        *int64
	SuppressAlerts  bool
	ExcludeFromSLA  bool
}
