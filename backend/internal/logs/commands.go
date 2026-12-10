package logs

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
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

// ValidateSource verifies that source is one of journald, docker, or podman.
func ValidateSource(raw string) (Source, error) {
	switch Source(raw) {
	case SourceJournald, SourceDocker, SourcePodman:
		return Source(raw), nil
	default:
		return "", fmt.Errorf("%w: invalid source", ErrInvalidParams)
	}
}

// ParseSnapshotParams validates raw HTTP query parameters into a normalized
// SnapshotRequest.
func ParseSnapshotParams(source, target, linesRaw, since, priority string) (SnapshotRequest, error) {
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
		Priority: priority,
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
	if _, ok := validSincePresets[r.Since]; !ok {
		return fmt.Errorf("%w: invalid since preset", ErrInvalidParams)
	}
	if _, ok := validPriorities[r.Priority]; !ok {
		return fmt.Errorf("%w: invalid priority", ErrInvalidParams)
	}
	if r.Source != SourceJournald && r.Priority != "" {
		return fmt.Errorf("%w: priority is only valid for journald", ErrInvalidParams)
	}
	if strings.Contains(r.Target, "..") {
		return fmt.Errorf("%w: invalid target", ErrInvalidParams)
	}
	switch r.Source {
	case SourceJournald:
		if r.Target != "" && !journaldTargetPattern.MatchString(r.Target) {
			return fmt.Errorf("%w: invalid journald target", ErrInvalidParams)
		}
	case SourceDocker, SourcePodman:
		if r.Target == "" || !containerTargetPattern.MatchString(r.Target) {
			return fmt.Errorf("%w: invalid container target", ErrInvalidParams)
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
			b.WriteString(" --since=-")
			b.WriteString(req.Since)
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
	default:
		return "", fmt.Errorf("%w: invalid source", ErrInvalidParams)
	}
}

// containerSinceDuration maps presets to Go time.ParseDuration syntax expected
// by Docker and Podman --since (Go durations do not accept "d").
func containerSinceDuration(since string) string {
	if since == "7d" {
		return "168h"
	}
	return since
}
