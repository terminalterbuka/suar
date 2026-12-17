package triage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // Embed IANA timezone database for minimal/distroless containers.
	"unicode/utf8"

	"suar/internal/alerts"
)

const (
	ScopeAll    = "all"
	ScopeGroup  = "group"
	ScopeTag    = "tag"
	ScopeServer = "server"

	DeliveryAlways         = "always"
	DeliveryOnlyOnFindings = "only_on_findings"

	DefaultScheduleTimezone = "Asia/Jakarta"
	MaxScheduleNameRunes    = 120
	MaxScheduleRunTimes     = 6

	ScheduleStatusSkipped = "skipped"
	ScheduleStatusFailed  = "failed"
)

var (
	// ErrDuplicateName is returned when a schedule name conflicts case-insensitively.
	ErrDuplicateName = errors.New("triage schedule name already exists")
	// ErrInvalidReference is returned when a referenced scope target or alert channel does not exist.
	ErrInvalidReference = errors.New("invalid triage reference")
)

// DigestSender delivers a combined triage digest to configured alert channels.
type DigestSender interface {
	SendDigestToChannels(ctx context.Context, channelIDs []int64, msg alerts.DigestMessage) (alerts.DigestSendReport, error)
}

// CreateScheduleInput defines the payload for creating a scheduled triage policy.
type CreateScheduleInput struct {
	Name         string   `json:"name"`
	Enabled      *bool    `json:"enabled,omitempty"`
	ScopeType    string   `json:"scopeType"`
	ScopeID      *int64   `json:"scopeId,omitempty"`
	Checks       []string `json:"checks"`
	RunTimes     []string `json:"runTimes"`
	Timezone     string   `json:"timezone"`
	WindowHours  *int     `json:"windowHours,omitempty"`
	DeliveryMode string   `json:"deliveryMode"`
	ChannelIDs   []int64  `json:"channelIds"`
}

// UpdateScheduleInput defines fields for updating an existing scheduled triage policy.
type UpdateScheduleInput struct {
	Name         *string   `json:"name,omitempty"`
	Enabled      *bool     `json:"enabled,omitempty"`
	ScopeType    *string   `json:"scopeType,omitempty"`
	ScopeIDSet   bool      `json:"-"`
	ScopeID      *int64    `json:"scopeId,omitempty"`
	Checks       *[]string `json:"checks,omitempty"`
	RunTimes     *[]string `json:"runTimes,omitempty"`
	Timezone     *string   `json:"timezone,omitempty"`
	WindowHours  *int      `json:"windowHours,omitempty"`
	DeliveryMode *string   `json:"deliveryMode,omitempty"`
	ChannelIDs   *[]int64  `json:"channelIds,omitempty"`
}

// ScheduleTargetServer represents a resolved trusted server target and its latest
// monitoring telemetry for digest aggregation.
type ScheduleTargetServer struct {
	ID             int64
	Name           string
	Hostname       string
	TempCPUC       *float64
	TempMaxC       *float64
	RebootRequired *bool
}

// ScheduleRunOutcome captures one server's result within a schedule execution.
type ScheduleRunOutcome struct {
	ServerID   int64      `json:"serverId"`
	ServerName string     `json:"serverName"`
	RunID      *int64     `json:"runId,omitempty"`
	Status     string     `json:"status"`
	Error      string     `json:"error,omitempty"`
	Run        *TriageRun `json:"-"`
}

// ScheduleExecutionResult summarizes one schedule run across all targets and
// the resulting digest delivery.
type ScheduleExecutionResult struct {
	ScheduleID      int64                `json:"scheduleId"`
	ScheduleName    string               `json:"scheduleName"`
	TriggerSource   string               `json:"triggerSource"`
	OverallStatus   string               `json:"overallStatus"`
	DeliveryStatus  string               `json:"deliveryStatus"`
	TotalTargets    int                  `json:"totalTargets"`
	CleanCount      int                  `json:"cleanCount"`
	WarningCount    int                  `json:"warningCount"`
	CriticalCount   int                  `json:"criticalCount"`
	RestrictedCount int                  `json:"restrictedCount"`
	FailedCount     int                  `json:"failedCount"`
	SentCount       int                  `json:"sentCount"`
	DeliveryErrors  []string             `json:"deliveryErrors,omitempty"`
	Outcomes        []ScheduleRunOutcome `json:"outcomes"`
	StartedAt       time.Time            `json:"startedAt"`
	CompletedAt     time.Time            `json:"completedAt"`
}

type validatedScheduleSpec struct {
	Name         string
	Enabled      bool
	ScopeType    string
	ScopeID      *int64
	Checks       []string
	RunTimes     []string
	Timezone     string
	WindowHours  int
	DeliveryMode string
	ChannelIDs   []int64
}

func validateScheduleSpec(
	reg *Registry,
	nameRaw string,
	enabled bool,
	scopeTypeRaw string,
	scopeID *int64,
	checksRaw []string,
	runTimesRaw []string,
	tzRaw string,
	windowHoursRaw *int,
	deliveryModeRaw string,
	channelIDsRaw []int64,
) (validatedScheduleSpec, error) {
	if reg == nil {
		reg = NewDefaultRegistry()
	}

	name := strings.TrimSpace(nameRaw)
	if name == "" {
		return validatedScheduleSpec{}, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(name) > MaxScheduleNameRunes {
		return validatedScheduleSpec{}, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, MaxScheduleNameRunes)
	}

	scopeType := strings.TrimSpace(scopeTypeRaw)
	var cleanScopeID *int64
	switch scopeType {
	case ScopeAll:
		if scopeID != nil {
			return validatedScheduleSpec{}, fmt.Errorf("%w: scopeId must be omitted when scopeType is all", ErrInvalidInput)
		}
	case ScopeGroup, ScopeTag, ScopeServer:
		if scopeID == nil || *scopeID <= 0 {
			return validatedScheduleSpec{}, fmt.Errorf("%w: scopeId must be a positive integer", ErrInvalidInput)
		}
		v := *scopeID
		cleanScopeID = &v
	default:
		return validatedScheduleSpec{}, fmt.Errorf("%w: invalid scopeType %q", ErrInvalidInput, scopeTypeRaw)
	}

	if len(checksRaw) == 0 {
		return validatedScheduleSpec{}, fmt.Errorf("%w: checks must not be empty", ErrInvalidInput)
	}
	resolvedChecks, err := reg.Resolve(checksRaw)
	if err != nil {
		return validatedScheduleSpec{}, err
	}
	checks := make([]string, 0, len(resolvedChecks))
	for _, chk := range resolvedChecks {
		checks = append(checks, string(chk.Descriptor().ID))
	}

	runTimes, err := normalizeRunTimes(runTimesRaw)
	if err != nil {
		return validatedScheduleSpec{}, err
	}

	tz, _, err := validateTimezone(tzRaw)
	if err != nil {
		return validatedScheduleSpec{}, err
	}

	windowHours, err := NormalizeWindowHours(windowHoursRaw)
	if err != nil {
		return validatedScheduleSpec{}, err
	}

	deliveryMode := strings.TrimSpace(deliveryModeRaw)
	switch deliveryMode {
	case DeliveryAlways, DeliveryOnlyOnFindings:
	default:
		return validatedScheduleSpec{}, fmt.Errorf("%w: invalid deliveryMode %q", ErrInvalidInput, deliveryModeRaw)
	}

	channelIDs, err := normalizeChannelIDs(channelIDsRaw)
	if err != nil {
		return validatedScheduleSpec{}, err
	}

	return validatedScheduleSpec{
		Name:         name,
		Enabled:      enabled,
		ScopeType:    scopeType,
		ScopeID:      cleanScopeID,
		Checks:       checks,
		RunTimes:     runTimes,
		Timezone:     tz,
		WindowHours:  windowHours,
		DeliveryMode: deliveryMode,
		ChannelIDs:   channelIDs,
	}, nil
}

func normalizeChannelIDs(raw []int64) ([]int64, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: channelIds must not be empty", ErrInvalidInput)
	}
	seen := make(map[int64]struct{}, len(raw))
	out := make([]int64, 0, len(raw))
	for _, id := range raw {
		if id <= 0 {
			return nil, fmt.Errorf("%w: channelIds must contain positive integers", ErrInvalidInput)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: channelIds must not be empty", ErrInvalidInput)
	}
	return out, nil
}

func validateTimezone(raw string) (string, *time.Location, error) {
	tz := strings.TrimSpace(raw)
	if tz == "" {
		return "", nil, fmt.Errorf("%w: timezone is required", ErrInvalidInput)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid timezone %q", ErrInvalidInput, tz)
	}
	return tz, loc, nil
}

func parseRunTimeHHMM(raw string) (int, int, string, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 5 || s[2] != ':' {
		return 0, 0, "", fmt.Errorf("%w: invalid runTime %q (want HH:MM)", ErrInvalidInput, raw)
	}
	for _, idx := range []int{0, 1, 3, 4} {
		if s[idx] < '0' || s[idx] > '9' {
			return 0, 0, "", fmt.Errorf("%w: invalid runTime %q (want HH:MM)", ErrInvalidInput, raw)
		}
	}
	hh, err := strconv.Atoi(s[:2])
	if err != nil || hh < 0 || hh > 23 {
		return 0, 0, "", fmt.Errorf("%w: invalid runTime hour in %q", ErrInvalidInput, raw)
	}
	mm, err := strconv.Atoi(s[3:])
	if err != nil || mm < 0 || mm > 59 {
		return 0, 0, "", fmt.Errorf("%w: invalid runTime minute in %q", ErrInvalidInput, raw)
	}
	return hh, mm, fmt.Sprintf("%02d:%02d", hh, mm), nil
}

func normalizeRunTimes(raw []string) ([]string, error) {
	if len(raw) == 0 || len(raw) > MaxScheduleRunTimes {
		return nil, fmt.Errorf("%w: runTimes must contain between 1 and %d entries", ErrInvalidInput, MaxScheduleRunTimes)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		_, _, norm, err := parseRunTimeHHMM(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			return nil, fmt.Errorf("%w: duplicate runTime %q", ErrInvalidInput, norm)
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	slices.Sort(out)
	return out, nil
}

// ComputeNextRunAt computes the earliest scheduled timestamp strictly after now
// for runTimes ("HH:MM") in IANA timezone tz, returned in UTC.
func ComputeNextRunAt(now time.Time, runTimes []string, tz string) (time.Time, error) {
	_, loc, err := validateTimezone(tz)
	if err != nil {
		return time.Time{}, err
	}
	normalized, err := normalizeRunTimes(runTimes)
	if err != nil {
		return time.Time{}, err
	}

	localNow := now.In(loc)
	baseDay := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, loc)

	var best time.Time
	for dayOffset := 0; dayOffset <= 2; dayOffset++ {
		day := baseDay.AddDate(0, 0, dayOffset)
		for _, rt := range normalized {
			hh, mm, _, err := parseRunTimeHHMM(rt)
			if err != nil {
				return time.Time{}, err
			}
			cand := time.Date(day.Year(), day.Month(), day.Day(), hh, mm, 0, 0, loc)
			if !cand.After(now) {
				continue
			}
			if best.IsZero() || cand.Before(best) {
				best = cand
			}
		}
	}
	if best.IsZero() {
		return time.Time{}, fmt.Errorf("unable to compute next run time for timezone %q", tz)
	}
	return best.UTC(), nil
}
