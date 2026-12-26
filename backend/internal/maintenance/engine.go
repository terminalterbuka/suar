package maintenance

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/cronexpr"
)

const recurringLookbackPadding = 3*time.Hour + time.Minute

// ValidateInput validates and normalizes a maintenance window create/update payload.
func ValidateInput(in UpsertInput) (UpsertInput, error) {
	out := in
	out.Name = strings.TrimSpace(out.Name)
	if out.Name == "" {
		return out, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(out.Name) > MaxNameRunes {
		return out, fmt.Errorf("%w: name must be at most %d characters", ErrInvalidInput, MaxNameRunes)
	}

	out.Description = strings.TrimSpace(out.Description)
	if utf8.RuneCountInString(out.Description) > MaxDescriptionRunes {
		return out, fmt.Errorf("%w: description must be at most %d characters", ErrInvalidInput, MaxDescriptionRunes)
	}

	out.Timezone = strings.TrimSpace(out.Timezone)
	if out.Timezone == "" {
		out.Timezone = "UTC"
	}
	if _, err := cronexpr.ValidateTimezone(out.Timezone); err != nil {
		return out, fmt.Errorf("%w: invalid timezone %q", ErrInvalidInput, out.Timezone)
	}

	out.ScheduleType = strings.ToLower(strings.TrimSpace(out.ScheduleType))
	switch out.ScheduleType {
	case ScheduleTypeOneTime:
		if out.StartsAt == nil || out.EndsAt == nil {
			return out, fmt.Errorf("%w: starts_at and ends_at are required for one_time schedules", ErrInvalidInput)
		}
		s := out.StartsAt.UTC()
		e := out.EndsAt.UTC()
		if !e.After(s) {
			return out, fmt.Errorf("%w: ends_at must be after starts_at", ErrInvalidInput)
		}
		out.StartsAt = &s
		out.EndsAt = &e
		out.CronExpr = nil
		out.DurationMinutes = nil
	case ScheduleTypeRecurring:
		if out.CronExpr == nil || strings.TrimSpace(*out.CronExpr) == "" {
			return out, fmt.Errorf("%w: cron_expr is required for recurring schedules", ErrInvalidInput)
		}
		expr := strings.TrimSpace(*out.CronExpr)
		if _, err := cronexpr.Parse(expr); err != nil {
			return out, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if out.DurationMinutes == nil || *out.DurationMinutes < MinDurationMinutes || *out.DurationMinutes > MaxDurationMinutes {
			return out, fmt.Errorf("%w: duration_minutes must be between %d and %d", ErrInvalidInput, MinDurationMinutes, MaxDurationMinutes)
		}
		dur := *out.DurationMinutes
		out.CronExpr = &expr
		out.DurationMinutes = &dur
		out.StartsAt = nil
		out.EndsAt = nil
	default:
		return out, fmt.Errorf("%w: schedule_type must be 'one_time' or 'recurring'", ErrInvalidInput)
	}

	out.TargetType = strings.ToLower(strings.TrimSpace(out.TargetType))
	switch out.TargetType {
	case TargetTypeAll:
		out.TargetID = nil
	case TargetTypeGroup, TargetTypeTag, TargetTypeServer:
		if out.TargetID == nil || *out.TargetID <= 0 {
			return out, fmt.Errorf("%w: target_id must be positive for target_type %q", ErrInvalidInput, out.TargetType)
		}
		tid := *out.TargetID
		out.TargetID = &tid
	default:
		return out, fmt.Errorf("%w: target_type must be 'all', 'group', 'tag', or 'server'", ErrInvalidInput)
	}

	return out, nil
}

// MergeIntervals filters out invalid/empty intervals (End <= Start), sorts by
// Start ascending, and merges overlapping or adjacent intervals.
func MergeIntervals(intervals []Interval) []Interval {
	if len(intervals) == 0 {
		return nil
	}
	valid := make([]Interval, 0, len(intervals))
	for _, iv := range intervals {
		s := iv.Start.UTC()
		e := iv.End.UTC()
		if e.After(s) {
			valid = append(valid, Interval{Start: s, End: e})
		}
	}
	if len(valid) == 0 {
		return nil
	}
	sort.Slice(valid, func(i, j int) bool {
		if !valid[i].Start.Equal(valid[j].Start) {
			return valid[i].Start.Before(valid[j].Start)
		}
		return valid[i].End.Before(valid[j].End)
	})

	merged := make([]Interval, 0, len(valid))
	cur := valid[0]
	for i := 1; i < len(valid); i++ {
		next := valid[i]
		if !next.Start.After(cur.End) {
			if next.End.After(cur.End) {
				cur.End = next.End
			}
		} else {
			merged = append(merged, cur)
			cur = next
		}
	}
	merged = append(merged, cur)
	return merged
}

// SubtractIntervals subtracts exclusions from base intervals, returning sorted,
// merged remaining intervals.
func SubtractIntervals(base []Interval, exclusions []Interval) []Interval {
	mergedBase := MergeIntervals(base)
	if len(mergedBase) == 0 {
		return nil
	}
	mergedExcl := MergeIntervals(exclusions)
	if len(mergedExcl) == 0 {
		return mergedBase
	}

	out := make([]Interval, 0, len(mergedBase))
	ei := 0
	for _, b := range mergedBase {
		curStart := b.Start
		for ei < len(mergedExcl) && !mergedExcl[ei].End.After(curStart) {
			ei++
		}
		j := ei
		for j < len(mergedExcl) && mergedExcl[j].Start.Before(b.End) {
			ex := mergedExcl[j]
			if ex.Start.After(curStart) {
				out = append(out, Interval{Start: curStart, End: ex.Start})
			}
			if !ex.End.Before(b.End) {
				curStart = b.End
				break
			}
			if ex.End.After(curStart) {
				curStart = ex.End
			}
			j++
		}
		if curStart.Before(b.End) {
			out = append(out, Interval{Start: curStart, End: b.End})
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ExpandWindow expands w into sorted, merged UTC intervals clipped to [rangeStart, rangeEnd].
// Disabled windows return nil without error.
func ExpandWindow(w Window, rangeStart, rangeEnd time.Time) ([]Interval, error) {
	if !w.Enabled {
		return nil, nil
	}
	rs := rangeStart.UTC()
	re := rangeEnd.UTC()
	if !re.After(rs) {
		return nil, nil
	}

	switch w.ScheduleType {
	case ScheduleTypeOneTime:
		if w.StartsAt == nil || w.EndsAt == nil {
			return nil, fmt.Errorf("%w: one_time window missing starts_at or ends_at", ErrInvalidInput)
		}
		s := w.StartsAt.UTC()
		e := w.EndsAt.UTC()
		if !e.After(s) {
			return nil, nil
		}
		if !e.After(rs) || !s.Before(re) {
			return nil, nil
		}
		if s.Before(rs) {
			s = rs
		}
		if e.After(re) {
			e = re
		}
		return []Interval{{Start: s, End: e}}, nil

	case ScheduleTypeRecurring:
		if w.CronExpr == nil || w.DurationMinutes == nil {
			return nil, fmt.Errorf("%w: recurring window missing cron_expr or duration_minutes", ErrInvalidInput)
		}
		if *w.DurationMinutes < MinDurationMinutes || *w.DurationMinutes > MaxDurationMinutes {
			return nil, fmt.Errorf("%w: invalid duration_minutes %d", ErrInvalidInput, *w.DurationMinutes)
		}
		cron, err := cronexpr.Parse(*w.CronExpr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		tz := w.Timezone
		if tz == "" {
			tz = "UTC"
		}
		loc, err := cronexpr.ValidateTimezone(tz)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		dur := time.Duration(*w.DurationMinutes) * time.Minute
		// Search back by duration + 3h1m to guarantee midnight-crossing and DST
		// fall-back occurrences that started before rangeStart are captured.
		cursor := rs.Add(-dur - recurringLookbackPadding)
		var out []Interval
		for {
			trigger, err := cron.Next(cursor, loc)
			if err != nil {
				break
			}
			if !trigger.Before(re) {
				break
			}
			end := trigger.Add(dur)
			if end.After(rs) {
				s := trigger
				if s.Before(rs) {
					s = rs
				}
				e := end
				if e.After(re) {
					e = re
				}
				if e.After(s) {
					out = append(out, Interval{Start: s, End: e})
				}
			}
			cursor = trigger
		}
		return MergeIntervals(out), nil

	default:
		return nil, fmt.Errorf("%w: unsupported schedule_type %q", ErrInvalidInput, w.ScheduleType)
	}
}

// ExpandWindows expands multiple windows over [rangeStart, rangeEnd] and merges the result.
func ExpandWindows(windows []Window, rangeStart, rangeEnd time.Time) ([]Interval, error) {
	var all []Interval
	for _, w := range windows {
		ivs, err := ExpandWindow(w, rangeStart, rangeEnd)
		if err != nil {
			return nil, err
		}
		all = append(all, ivs...)
	}
	return MergeIntervals(all), nil
}

// IsActiveAt reports whether w is enabled and active at timestamp at (Start <= at < End).
// When active, it also returns the active_until timestamp (End of the active occurrence).
func IsActiveAt(w Window, at time.Time) (bool, *time.Time, error) {
	if !w.Enabled {
		return false, nil, nil
	}
	atUTC := at.UTC()
	switch w.ScheduleType {
	case ScheduleTypeOneTime:
		if w.StartsAt == nil || w.EndsAt == nil {
			return false, nil, fmt.Errorf("%w: one_time window missing starts_at or ends_at", ErrInvalidInput)
		}
		s := w.StartsAt.UTC()
		e := w.EndsAt.UTC()
		if !atUTC.Before(s) && atUTC.Before(e) {
			return true, &e, nil
		}
		return false, nil, nil

	case ScheduleTypeRecurring:
		if w.CronExpr == nil || w.DurationMinutes == nil {
			return false, nil, fmt.Errorf("%w: recurring window missing cron_expr or duration_minutes", ErrInvalidInput)
		}
		if *w.DurationMinutes < MinDurationMinutes || *w.DurationMinutes > MaxDurationMinutes {
			return false, nil, fmt.Errorf("%w: invalid duration_minutes %d", ErrInvalidInput, *w.DurationMinutes)
		}
		cron, err := cronexpr.Parse(*w.CronExpr)
		if err != nil {
			return false, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		tz := w.Timezone
		if tz == "" {
			tz = "UTC"
		}
		loc, err := cronexpr.ValidateTimezone(tz)
		if err != nil {
			return false, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		dur := time.Duration(*w.DurationMinutes) * time.Minute
		cursor := atUTC.Add(-dur - recurringLookbackPadding)
		var latestEnd *time.Time
		for {
			trigger, err := cron.Next(cursor, loc)
			if err != nil {
				break
			}
			if trigger.After(atUTC) {
				break
			}
			end := trigger.Add(dur)
			if !atUTC.Before(trigger) && atUTC.Before(end) {
				if latestEnd == nil || end.After(*latestEnd) {
					e := end
					latestEnd = &e
				}
			}
			cursor = trigger
		}
		if latestEnd != nil {
			return true, latestEnd, nil
		}
		return false, nil, nil

	default:
		return false, nil, fmt.Errorf("%w: unsupported schedule_type %q", ErrInvalidInput, w.ScheduleType)
	}
}

// ComputeWindowMeta computes display metadata (status, active_until, next_start_at)
// for w at the given point in time.
func ComputeWindowMeta(w Window, at time.Time) (status string, activeUntil *time.Time, nextStartAt *time.Time) {
	if !w.Enabled {
		return StatusDisabled, nil, nil
	}
	atUTC := at.UTC()
	active, until, err := IsActiveAt(w, atUTC)
	if err == nil && active {
		if w.ScheduleType == ScheduleTypeRecurring && w.CronExpr != nil {
			if cron, cErr := cronexpr.Parse(*w.CronExpr); cErr == nil {
				tz := w.Timezone
				if tz == "" {
					tz = "UTC"
				}
				if loc, lErr := cronexpr.ValidateTimezone(tz); lErr == nil {
					if next, nErr := cron.Next(atUTC, loc); nErr == nil {
						n := next.UTC()
						nextStartAt = &n
					}
				}
			}
		}
		return StatusActive, until, nextStartAt
	}

	switch w.ScheduleType {
	case ScheduleTypeOneTime:
		if w.StartsAt != nil && atUTC.Before(w.StartsAt.UTC()) {
			s := w.StartsAt.UTC()
			return StatusScheduled, nil, &s
		}
		return StatusExpired, nil, nil
	case ScheduleTypeRecurring:
		if w.CronExpr != nil {
			if cron, cErr := cronexpr.Parse(*w.CronExpr); cErr == nil {
				tz := w.Timezone
				if tz == "" {
					tz = "UTC"
				}
				if loc, lErr := cronexpr.ValidateTimezone(tz); lErr == nil {
					if next, nErr := cron.Next(atUTC, loc); nErr == nil {
						n := next.UTC()
						return StatusScheduled, nil, &n
					}
				}
			}
		}
		return StatusExpired, nil, nil
	default:
		return StatusExpired, nil, nil
	}
}

// ToWindowView enriches a Window with computed status metadata at timestamp at.
func ToWindowView(w Window, at time.Time) WindowView {
	status, activeUntil, nextStartAt := ComputeWindowMeta(w, at)
	return WindowView{
		Window:      w,
		Status:      status,
		ActiveUntil: activeUntil,
		NextStartAt: nextStartAt,
	}
}

// MatchesServer reports whether w targets the given server (all, server, group, or tag).
func MatchesServer(w Window, target ServerTarget) bool {
	switch w.TargetType {
	case TargetTypeAll:
		return true
	case TargetTypeServer:
		return w.TargetID != nil && *w.TargetID == target.ServerID
	case TargetTypeGroup:
		return w.TargetID != nil && slices.Contains(target.GroupIDs, *w.TargetID)
	case TargetTypeTag:
		return w.TargetID != nil && slices.Contains(target.TagIDs, *w.TargetID)
	default:
		return false
	}
}
