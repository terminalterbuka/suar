package logs

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultLines = 200
	MinLines     = 1
	MaxLines     = 1000
)

const (
	cmdJournaldTargets = "systemctl list-units --type=service --all --no-legend --no-pager --plain"
	cmdDockerTargets   = `docker ps -a --format '{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'`
	cmdPodmanTargets   = `podman ps -a --format '{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'`
)

var (
	journaldTargetPattern  = regexp.MustCompile(`\A[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}\z`)
	containerTargetPattern = regexp.MustCompile(`\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\z`)
)

var validSincePresets = map[string]struct{}{
	"":    {},
	"15m": {},
	"1h":  {},
	"6h":  {},
	"24h": {},
	"7d":  {},
	"14d": {},
	"30d": {},
}

var (
	naiveTimestampLayouts = []string{
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
		"2006-01-02",
	}
	tzTimestampLayouts = []string{
		time.RFC3339Nano,
		time.RFC3339,
	}
)

// parseLogTimestamp strictly parses an absolute log timestamp into UTC,
// rejecting shell metacharacters, quotes, newlines, and leading dashes.
func parseLogTimestamp(raw string) (time.Time, error) {
	if raw == "" || strings.HasPrefix(raw, "-") || hasShellOrControlChars(raw, true) {
		return time.Time{}, fmt.Errorf("%w: invalid timestamp", ErrInvalidParams)
	}
	for _, layout := range tzTimestampLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	for _, layout := range naiveTimestampLayouts {
		if t, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%w: invalid timestamp format", ErrInvalidParams)
}

func formatLogTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

var validPriorities = map[string]struct{}{
	"":        {},
	"emerg":   {},
	"alert":   {},
	"crit":    {},
	"err":     {},
	"warning": {},
	"notice":  {},
	"info":    {},
	"debug":   {},
}

// ValidateSource verifies that source is one of journald, docker, podman, or file.
func ValidateSource(raw string) (Source, error) {
	switch Source(raw) {
	case SourceJournald, SourceDocker, SourcePodman, SourceFile:
		return Source(raw), nil
	default:
		return "", fmt.Errorf("%w: invalid source", ErrInvalidParams)
	}
}

// ParseSnapshotParams validates raw HTTP query parameters into a normalized
// SnapshotRequest.
func ParseSnapshotParams(source, target, linesRaw, since, priority string) (SnapshotRequest, error) {
	return ParseSnapshotParamsExtended(source, target, linesRaw, since, "", priority, "", "")
}

// ParseSnapshotParamsExtended validates raw HTTP query parameters including
// absolute time bounds, archive selection, and file substring filtering into a
// normalized SnapshotRequest.
func ParseSnapshotParamsExtended(source, target, linesRaw, since, until, priority, archive, filter string) (SnapshotRequest, error) {
	lines := DefaultLines
	if linesRaw != "" {
		n, err := strconv.Atoi(linesRaw)
		if err != nil || n < MinLines || n > MaxLines {
			return SnapshotRequest{}, fmt.Errorf("%w: invalid lines", ErrInvalidParams)
		}
		lines = n
	}
	req := SnapshotRequest{
		Source:   Source(source),
		Target:   target,
		Lines:    lines,
		Since:    since,
		Until:    until,
		Priority: priority,
		Archive:  archive,
		Filter:   filter,
	}
	if err := req.Validate(); err != nil {
		return SnapshotRequest{}, err
	}
	return req, nil
}

// Validate checks every field of SnapshotRequest against strict allowlists
// and regexes, rejecting path traversal, leading dashes, control characters,
// and shell metacharacters.
func (r SnapshotRequest) Validate() error {
	if _, err := ValidateSource(string(r.Source)); err != nil {
		return err
	}
	if r.Lines < MinLines || r.Lines > MaxLines {
		return fmt.Errorf("%w: lines out of range", ErrInvalidParams)
	}
	if _, ok := validPriorities[r.Priority]; !ok {
		return fmt.Errorf("%w: invalid priority", ErrInvalidParams)
	}
	if r.Source != SourceJournald && r.Priority != "" {
		return fmt.Errorf("%w: priority is only valid for journald", ErrInvalidParams)
	}
	if r.Source != SourceFile && r.Archive != "" {
		return fmt.Errorf("%w: archive is only valid for file source", ErrInvalidParams)
	}
	if r.Source != SourceFile && r.Filter != "" {
		return fmt.Errorf("%w: filter is only valid for file source", ErrInvalidParams)
	}

	switch r.Source {
	case SourceJournald:
		if strings.Contains(r.Target, "..") {
			return fmt.Errorf("%w: invalid target", ErrInvalidParams)
		}
		if r.Target != "" && !journaldTargetPattern.MatchString(r.Target) {
			return fmt.Errorf("%w: invalid journald target", ErrInvalidParams)
		}
		var sinceT time.Time
		hasAbsSince := false
		if _, ok := validSincePresets[r.Since]; !ok {
			t, err := parseLogTimestamp(r.Since)
			if err != nil {
				return err
			}
			sinceT = t
			hasAbsSince = true
		}
		if r.Until != "" {
			untilT, err := parseLogTimestamp(r.Until)
			if err != nil {
				return err
			}
			if hasAbsSince && sinceT.After(untilT) {
				return fmt.Errorf("%w: since must not be after until", ErrInvalidParams)
			}
		}
	case SourceDocker, SourcePodman:
		if strings.Contains(r.Target, "..") {
			return fmt.Errorf("%w: invalid target", ErrInvalidParams)
		}
		if r.Target == "" || !containerTargetPattern.MatchString(r.Target) {
			return fmt.Errorf("%w: invalid container target", ErrInvalidParams)
		}
		if _, ok := validSincePresets[r.Since]; !ok {
			return fmt.Errorf("%w: invalid since preset", ErrInvalidParams)
		}
		if r.Until != "" {
			return fmt.Errorf("%w: until is not supported for container logs", ErrInvalidParams)
		}
	case SourceFile:
		if err := ValidateAllowedLogFile(r.Target, nil); err != nil {
			return err
		}
		if r.Archive != "" {
			if _, err := ValidateArchiveFilename(r.Target, r.Archive); err != nil {
				return err
			}
		}
		if r.Since != "" || r.Until != "" {
			return fmt.Errorf("%w: since/until are not supported for file source", ErrInvalidParams)
		}
		if err := ValidateFilter(r.Filter); err != nil {
			return err
		}
	}
	return nil
}

// BuildTargetsCommand returns the compile-time fixed target-discovery command
// for source.
func BuildTargetsCommand(source Source) (string, error) {
	switch source {
	case SourceJournald:
		return cmdJournaldTargets, nil
	case SourceDocker:
		return cmdDockerTargets, nil
	case SourcePodman:
		return cmdPodmanTargets, nil
	case SourceFile:
		return BuildListFileTargetsCommand(nil), nil
	default:
		return "", fmt.Errorf("%w: invalid source", ErrInvalidParams)
	}
}

// BuildLogsCommand builds a fixed-template snapshot or follow command after
// validating every parameter. Unsanitized input is never interpolated.
func BuildLogsCommand(req SnapshotRequest, follow bool) (string, error) {
	if req.Lines == 0 {
		req.Lines = DefaultLines
	}
	if err := req.Validate(); err != nil {
		return "", err
	}
	if follow && req.Until != "" {
		return "", fmt.Errorf("%w: until cannot be used with live stream", ErrInvalidParams)
	}
	if follow && req.Source == SourceFile {
		return "", fmt.Errorf("%w: file source does not support live streaming", ErrInvalidParams)
	}
	switch req.Source {
	case SourceJournald:
		var b strings.Builder
		b.WriteString("journalctl --no-pager --output=short-iso -n ")
		b.WriteString(strconv.Itoa(req.Lines))
		if req.Target != "" {
			b.WriteString(" --unit=")
			b.WriteString(req.Target)
		}
		if req.Priority != "" {
			b.WriteString(" --priority=")
			b.WriteString(req.Priority)
		}
		if req.Since != "" {
			if _, ok := validSincePresets[req.Since]; ok {
				b.WriteString(" --since=-")
				b.WriteString(req.Since)
			} else {
				t, err := parseLogTimestamp(req.Since)
				if err != nil {
					return "", err
				}
				b.WriteString(" --since=")
				b.WriteString(shellQuote(formatLogTimestamp(t)))
			}
		}
		if req.Until != "" {
			t, err := parseLogTimestamp(req.Until)
			if err != nil {
				return "", err
			}
			b.WriteString(" --until=")
			b.WriteString(shellQuote(formatLogTimestamp(t)))
		}
		if follow {
			b.WriteString(" -f")
		}
		return b.String(), nil
	case SourceDocker, SourcePodman:
		var b strings.Builder
		b.WriteString(string(req.Source))
		b.WriteString(" logs --tail ")
		b.WriteString(strconv.Itoa(req.Lines))
		b.WriteString(" --timestamps")
		if req.Since != "" {
			b.WriteString(" --since=")
			b.WriteString(containerSinceDuration(req.Since))
		}
		if follow {
			b.WriteString(" -f")
		}
		b.WriteByte(' ')
		b.WriteString(req.Target)
		return b.String(), nil
	case SourceFile:
		return BuildReadFileArchiveCommand(req.Target, req.Archive, req.Filter, req.Lines, DefaultLimits().MaxSnapshotBytes)
	default:
		return "", fmt.Errorf("%w: invalid source", ErrInvalidParams)
	}
}

// containerSinceDuration maps presets to Go time.ParseDuration syntax expected
// by Docker and Podman --since (Go durations do not accept "d").
func containerSinceDuration(since string) string {
	switch since {
	case "7d":
		return "168h"
	case "14d":
		return "336h"
	case "30d":
		return "720h"
	default:
		return since
	}
}
