package runbooks

import (
	"fmt"
	"time"

	"suar/internal/cronexpr"
)

const (
	// MaxCronSearchYears caps ComputeNextRun search horizon so impossible calendar
	// dates (e.g. Feb 31) terminate deterministically with an error.
	MaxCronSearchYears = cronexpr.MaxSearchYears
)

// ScheduleSpec holds the timing fields needed to compute or preview next runs.
type ScheduleSpec struct {
	ScheduleType string
	CronExpr     string
	RunAt        *time.Time
	Timezone     string
}

// PreviewRunTime represents a computed future execution time in both UTC and
// the schedule's configured IANA timezone.
type PreviewRunTime struct {
	UTC   time.Time `json:"utc"`
	Local string    `json:"local"`
}

// CronSchedule wraps the shared 5-field cronexpr.Schedule so errors wrap ErrInvalidInput.
type CronSchedule struct {
	inner *cronexpr.Schedule
}

// ValidateTimezone parses an IANA timezone name via time.LoadLocation.
func ValidateTimezone(tz string) (*time.Location, error) {
	loc, err := cronexpr.ValidateTimezone(tz)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return loc, nil
}

// ParseCron strictly parses a standard 5-field cron expression (minute hour dom month dow).
func ParseCron(expr string) (*CronSchedule, error) {
	sched, err := cronexpr.Parse(expr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return &CronSchedule{inner: sched}, nil
}

// Next returns the next UTC time strictly after afterUTC that matches the cron
// schedule in loc.
func (s *CronSchedule) Next(afterUTC time.Time, loc *time.Location) (time.Time, error) {
	next, err := s.inner.Next(afterUTC, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return next, nil
}

// ComputeNextRun computes the next UTC run time for a schedule specification.
// For "once", returns RunAt.UTC() if still strictly after nowUTC, or nil otherwise.
func ComputeNextRun(spec ScheduleSpec, nowUTC time.Time) (*time.Time, error) {
	loc, err := ValidateTimezone(spec.Timezone)
	if err != nil {
		return nil, err
	}
	switch spec.ScheduleType {
	case ScheduleTypeOnce:
		if spec.RunAt == nil {
			return nil, fmt.Errorf("%w: runAt is required for one-time schedules", ErrInvalidInput)
		}
		t := spec.RunAt.UTC()
		if !t.After(nowUTC.UTC()) {
			return nil, nil
		}
		return &t, nil
	case ScheduleTypeRecurring:
		cron, err := ParseCron(spec.CronExpr)
		if err != nil {
			return nil, err
		}
		next, err := cron.Next(nowUTC.UTC(), loc)
		if err != nil {
			return nil, err
		}
		return &next, nil
	default:
		return nil, fmt.Errorf("%w: scheduleType must be 'once' or 'recurring'", ErrInvalidInput)
	}
}

// PreviewNextRuns returns up to count (clamped to [1..5]) upcoming execution
// times in both UTC and the schedule's IANA timezone.
func PreviewNextRuns(spec ScheduleSpec, nowUTC time.Time, count int) ([]PreviewRunTime, error) {
	if count <= 0 {
		count = 5
	}
	if count > 5 {
		count = 5
	}
	loc, err := ValidateTimezone(spec.Timezone)
	if err != nil {
		return nil, err
	}
	switch spec.ScheduleType {
	case ScheduleTypeOnce:
		if spec.RunAt == nil {
			return nil, fmt.Errorf("%w: runAt is required for one-time schedules", ErrInvalidInput)
		}
		t := spec.RunAt.UTC()
		if !t.After(nowUTC.UTC()) {
			return nil, fmt.Errorf("%w: runAt must be in the future", ErrInvalidInput)
		}
		return []PreviewRunTime{{UTC: t, Local: t.In(loc).Format(time.RFC3339)}}, nil
	case ScheduleTypeRecurring:
		cron, err := ParseCron(spec.CronExpr)
		if err != nil {
			return nil, err
		}
		out := make([]PreviewRunTime, 0, count)
		cursor := nowUTC.UTC()
		for i := 0; i < count; i++ {
			next, err := cron.Next(cursor, loc)
			if err != nil {
				return nil, err
			}
			out = append(out, PreviewRunTime{
				UTC:   next,
				Local: next.In(loc).Format(time.RFC3339),
			})
			cursor = next
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: scheduleType must be 'once' or 'recurring'", ErrInvalidInput)
	}
}
