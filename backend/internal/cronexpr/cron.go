// Package cronexpr implements strict standard 5-field cron parsing and IANA
// timezone evaluation shared by runbook schedules and maintenance windows.
package cronexpr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // Embed IANA timezone database for minimal/distroless containers.
)

const (
	// MaxSearchYears caps Next search horizon so impossible calendar dates
	// (e.g. Feb 31) terminate deterministically with an error.
	MaxSearchYears = 5
)

// ErrInvalid indicates an invalid 5-field cron expression or IANA timezone.
var ErrInvalid = errors.New("invalid cron expression")

// Schedule is a compiled standard 5-field cron expression:
// minute [0-59], hour [0-23], dom [1-31], month [1-12], dow [0-6] (Sun=0).
type Schedule struct {
	minutes       [60]bool
	hours         [24]bool
	daysOfMonth   [32]bool // 1..31
	months        [13]bool // 1..12
	daysOfWeek    [7]bool  // 0..6 (Sun=0)
	domRestricted bool
	dowRestricted bool
}

// ValidateTimezone parses an IANA timezone name via time.LoadLocation.
func ValidateTimezone(tz string) (*time.Location, error) {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return nil, fmt.Errorf("%w: timezone is required", ErrInvalid)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid IANA timezone %q", ErrInvalid, tz)
	}
	return loc, nil
}

// Parse strictly parses a standard 5-field cron expression (minute hour dom month dow).
// Sub-minute expressions, 6-field expressions, and descriptors (e.g. @daily) are rejected.
func Parse(expr string) (*Schedule, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: cron expression is required", ErrInvalid)
	}
	if strings.HasPrefix(trimmed, "@") {
		return nil, fmt.Errorf("%w: cron descriptors like %q are not supported; use 5-field cron", ErrInvalid, trimmed)
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 5 {
		return nil, fmt.Errorf("%w: cron expression must have exactly 5 fields (minute hour dom month dow)", ErrInvalid)
	}

	s := &Schedule{}
	if err := parseField(fields[0], 0, 59, false, s.minutes[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid minute field %q: %v", ErrInvalid, fields[0], err)
	}
	if err := parseField(fields[1], 0, 23, false, s.hours[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid hour field %q: %v", ErrInvalid, fields[1], err)
	}
	s.domRestricted = fields[2] != "*"
	if err := parseField(fields[2], 1, 31, false, s.daysOfMonth[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid day-of-month field %q: %v", ErrInvalid, fields[2], err)
	}
	if err := parseField(fields[3], 1, 12, false, s.months[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid month field %q: %v", ErrInvalid, fields[3], err)
	}
	s.dowRestricted = fields[4] != "*"
	if err := parseField(fields[4], 0, 7, true, s.daysOfWeek[:]); err != nil {
		return nil, fmt.Errorf("%w: invalid day-of-week field %q: %v", ErrInvalid, fields[4], err)
	}
	return s, nil
}

func parseField(field string, minVal, maxVal int, isDOW bool, target []bool) error {
	if field == "" {
		return fmt.Errorf("empty field")
	}
	parts := strings.Split(field, ",")
	for _, part := range parts {
		if part == "" {
			return fmt.Errorf("empty list item")
		}
		step := 1
		rangePart := part
		if strings.Contains(part, "/") {
			halves := strings.Split(part, "/")
			if len(halves) != 2 || halves[0] == "" || halves[1] == "" {
				return fmt.Errorf("invalid step syntax")
			}
			rangePart = halves[0]
			parsedStep, err := strconv.Atoi(halves[1])
			if err != nil || parsedStep <= 0 || parsedStep > (maxVal-minVal+1) {
				return fmt.Errorf("step must be a positive integer")
			}
			step = parsedStep
		}

		var start, end int
		switch {
		case rangePart == "*":
			start, end = minVal, maxVal
			if isDOW {
				end = 6
			}
		case strings.Contains(rangePart, "-"):
			bounds := strings.Split(rangePart, "-")
			if len(bounds) != 2 || bounds[0] == "" || bounds[1] == "" {
				return fmt.Errorf("invalid range syntax")
			}
			var err error
			start, err = strconv.Atoi(bounds[0])
			if err != nil {
				return fmt.Errorf("invalid range start")
			}
			end, err = strconv.Atoi(bounds[1])
			if err != nil {
				return fmt.Errorf("invalid range end")
			}
			if start < minVal || end > maxVal || start > end {
				return fmt.Errorf("range out of bounds [%d-%d]", minVal, maxVal)
			}
		default:
			val, err := strconv.Atoi(rangePart)
			if err != nil {
				return fmt.Errorf("invalid value")
			}
			if val < minVal || val > maxVal {
				return fmt.Errorf("value out of bounds [%d-%d]", minVal, maxVal)
			}
			start = val
			if step > 1 {
				end = maxVal
				if isDOW && end == 7 {
					end = 6
				}
			} else {
				end = val
			}
		}

		for v := start; v <= end; v += step {
			idx := v
			if isDOW && idx == 7 {
				idx = 0
			}
			target[idx] = true
		}
	}
	return nil
}

func (s *Schedule) matchesDay(t time.Time) bool {
	domMatch := s.daysOfMonth[t.Day()]
	dowMatch := s.daysOfWeek[int(t.Weekday())]
	if s.domRestricted && s.dowRestricted {
		return domMatch || dowMatch
	}
	if s.domRestricted {
		return domMatch
	}
	if s.dowRestricted {
		return dowMatch
	}
	return true
}

// Next returns the next UTC time strictly after afterUTC that matches the cron
// schedule in loc. Non-existent DST spring-forward times are skipped cleanly;
// repeated fall-back times trigger only once.
func (s *Schedule) Next(afterUTC time.Time, loc *time.Location) (time.Time, error) {
	if loc == nil {
		loc = time.UTC
	}
	baseUTC := afterUTC.UTC().Truncate(time.Minute).Add(time.Minute)
	candidate := baseUTC.In(loc)
	limit := candidate.AddDate(MaxSearchYears, 0, 0)

	year, month, day := candidate.Date()
	hour := candidate.Hour()
	min := candidate.Minute()
	afterNano := afterUTC.UTC()

	for {
		cur := time.Date(year, month, day, hour, min, 0, 0, loc)
		if !cur.After(limit) {
			if !s.months[int(month)] {
				month++
				day, hour, min = 1, 0, 0
				if month > time.December {
					year++
					month = time.January
				}
				continue
			}

			cy, cm, cd := cur.Date()
			if cy != year || cm != month || cd != day {
				year, month, day = cy, cm, cd
				hour, min = 0, 0
				continue
			}

			if !s.matchesDay(cur) {
				nextDay := time.Date(year, month, day+1, 0, 0, 0, 0, loc)
				year, month, day = nextDay.Date()
				hour, min = 0, 0
				continue
			}

			if !s.hours[hour] {
				hour++
				min = 0
				if hour > 23 {
					nextDay := time.Date(year, month, day+1, 0, 0, 0, 0, loc)
					year, month, day = nextDay.Date()
					hour = 0
				}
				continue
			}

			if !s.minutes[min] {
				min++
				if min > 59 {
					min = 0
					hour++
					if hour > 23 {
						nextDay := time.Date(year, month, day+1, 0, 0, 0, 0, loc)
						year, month, day = nextDay.Date()
						hour = 0
					}
				}
				continue
			}

			// Skip DST spring-forward gaps where Go shifts wall-clock time forward.
			if cur.Hour() != hour || cur.Minute() != min || cur.Day() != day || cur.Month() != month || cur.Year() != year {
				min++
				if min > 59 {
					min = 0
					hour++
					if hour > 23 {
						nextDay := time.Date(year, month, day+1, 0, 0, 0, 0, loc)
						year, month, day = nextDay.Date()
						hour = 0
					}
				}
				continue
			}

			utc := cur.UTC()
			if !utc.After(afterNano) {
				min++
				if min > 59 {
					min = 0
					hour++
					if hour > 23 {
						nextDay := time.Date(year, month, day+1, 0, 0, 0, 0, loc)
						year, month, day = nextDay.Date()
						hour = 0
					}
				}
				continue
			}

			return utc, nil
		}
		return time.Time{}, fmt.Errorf("%w: no matching execution time within %d years", ErrInvalid, MaxSearchYears)
	}
}
