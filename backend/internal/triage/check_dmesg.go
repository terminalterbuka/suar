package triage

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const dmesgRestrictedHint = "Add the SSH monitoring user to the systemd-journal or adm group (or set kernel.dmesg_restrict=0)."

var dmesgTimestampLineRe = regexp.MustCompile(`^\[([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\]\s*(.*)$`)

var dmesgCriticalKeywords = []string{
	"out of memory",
	"oom-killer",
	"oom killer",
	"killed process",
	"kernel panic",
	"panic",
	"kernel bug",
	"bug:",
	"i/o error",
	"blk_update_request",
	"ext4-fs error",
	"xfs (",
	"btrfs error",
	"nvme error",
	"hung task",
	"blocked for more than",
	"segfault",
	"general protection fault",
	"hardware error",
	"mce:",
}

// DmesgCheck inspects recent kernel ring buffer and journal errors without root.
type DmesgCheck struct{}

// NewDmesgCheck returns a Check inspecting kernel/dmesg errors.
func NewDmesgCheck() *DmesgCheck {
	return &DmesgCheck{}
}

func (c *DmesgCheck) Descriptor() CheckDescriptor {
	return CheckDescriptor{
		ID:          CheckDmesg,
		Label:       "Kernel & Dmesg Errors",
		Description: "Inspects kernel ring buffer and systemd journal for recent hardware, filesystem, OOM, and panic errors.",
	}
}

func (c *DmesgCheck) Run(ctx context.Context, runner CommandRunner, input CheckInput) (CheckResult, error) {
	started := time.Now()
	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	windowHours := clampWindowHours(input.WindowHours)

	result := CheckResult{
		CheckID:     CheckDmesg,
		Label:       c.Descriptor().Label,
		WindowHours: windowHours,
	}

	journalCmd := fmt.Sprintf(
		`journalctl -k -p err --since "%d hours ago" --no-pager -n 100 --output=short-iso 2>&1`,
		windowHours,
	)
	jRes, err := runner.Run(ctx, journalCmd, defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return CheckResult{}, err
	}

	jCombined := strings.TrimSpace(jRes.Stdout + "\n" + jRes.Stderr)
	if jRes.ExitCode == 0 && !isJournalctlUnavailable(jCombined) {
		lines := parseJournalLines(jRes.Stdout)
		populateDmesgClassification(&result, "journalctl", lines, 0, jRes.Truncated)
		result.DurationMS = time.Since(started).Milliseconds()
		return result, nil
	}

	dRes, err := runner.Run(ctx, "dmesg -T --level=err,crit,alert,emerg 2>&1", defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return CheckResult{}, err
	}
	dCombined := strings.TrimSpace(dRes.Stdout + "\n" + dRes.Stderr)

	if isKernelLogRestricted(dCombined) || (dRes.ExitCode != 0 && isKernelLogRestricted(jCombined)) {
		result.Status = StatusRestricted
		result.Summary = "Kernel log inspection restricted by host permissions"
		result.Hint = dmesgRestrictedHint
		result.Details = map[string]any{
			"source":     "dmesg",
			"restricted": true,
		}
		result.DurationMS = time.Since(started).Milliseconds()
		return result, nil
	}

	if dRes.ExitCode != 0 {
		if isCommandUnsupported(dCombined) {
			result.Status = StatusClean
			result.Summary = "Kernel log check unavailable on host"
			result.Details = map[string]any{
				"supported": false,
				"reason":    "journalctl and dmesg -T unavailable",
			}
			result.DurationMS = time.Since(started).Milliseconds()
			return result, nil
		}
		result.Status = StatusRestricted
		result.Summary = "Kernel log inspection restricted or unavailable"
		result.Hint = dmesgRestrictedHint
		result.Details = map[string]any{
			"source":     "dmesg",
			"restricted": true,
			"exitCode":   dRes.ExitCode,
		}
		result.DurationMS = time.Since(started).Milliseconds()
		return result, nil
	}

	lines, filteredOld := filterDmesgLinesInWindow(dRes.Stdout, now, windowHours)
	populateDmesgClassification(&result, "dmesg", lines, filteredOld, dRes.Truncated)
	result.DurationMS = time.Since(started).Milliseconds()
	return result, nil
}

func clampWindowHours(h int) int {
	if h < MinWindowHours {
		return DefaultWindowHours
	}
	if h > MaxWindowHours {
		return MaxWindowHours
	}
	return h
}

func isJournalctlUnavailable(output string) bool {
	if output == "" {
		return false
	}
	lower := strings.ToLower(output)
	for _, marker := range []string{
		"command not found",
		"not found",
		"no such file or directory",
		"insufficient permissions",
		"operation not permitted",
		"permission denied",
		"no journal files",
		"not seeing messages from other users",
		"failed to open",
		"access denied",
		"system has not been booted with systemd",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isKernelLogRestricted(output string) bool {
	lower := strings.ToLower(output)
	for _, marker := range []string{
		"operation not permitted",
		"read kernel buffer failed",
		"dmesg_restrict",
		"permission denied",
		"insufficient permissions",
		"no journal files",
		"not seeing messages from other users",
		"access denied",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isCommandUnsupported(output string) bool {
	lower := strings.ToLower(output)
	for _, marker := range []string{
		"command not found",
		"not found",
		"invalid option",
		"unrecognized option",
		"illegal option",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func parseJournalLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "-- No entries --") ||
			strings.HasPrefix(trimmed, "-- Logs begin") ||
			strings.HasPrefix(trimmed, "-- Boot ") ||
			strings.HasPrefix(trimmed, "-- Journal begins") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func filterDmesgLinesInWindow(raw string, now time.Time, windowHours int) (matched []string, filteredOld int) {
	windowStart := now.Add(-time.Duration(windowHours) * time.Hour)
	windowEnd := now.Add(5 * time.Minute)
	loc := now.Location()

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		m := dmesgTimestampLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		tsText := collapseSpaces(m[1])
		ts, err := time.ParseInLocation("Jan 2 15:04:05 2006", tsText, loc)
		if err != nil {
			continue
		}
		if ts.Before(windowStart) || ts.After(windowEnd) {
			filteredOld++
			continue
		}
		matched = append(matched, trimmed)
	}
	return matched, filteredOld
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func isCriticalDmesgLine(line string) bool {
	lower := strings.ToLower(line)
	for _, kw := range dmesgCriticalKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	// Match nvme device/controller errors in kernel error stream (e.g. "nvme0q1: I/O tag ...").
	if strings.Contains(lower, "nvme") &&
		(strings.Contains(lower, "error") || strings.Contains(lower, "timeout") ||
			strings.Contains(lower, "reset") || strings.Contains(lower, "fail") ||
			strings.Contains(lower, "abort")) {
		return true
	}
	return false
}

func populateDmesgClassification(res *CheckResult, source string, lines []string, filteredOld int, truncated bool) {
	critCount := 0
	for _, line := range lines {
		if isCriticalDmesgLine(line) {
			critCount++
		}
	}

	sampleLimit := 20
	samples := lines
	if len(samples) > sampleLimit {
		samples = samples[:sampleLimit]
	}
	if samples == nil {
		samples = []string{}
	}

	details := map[string]any{
		"source":          source,
		"matchedLines":    len(lines),
		"criticalMatches": critCount,
		"sampleLines":     samples,
		"truncated":       truncated,
	}
	if filteredOld > 0 {
		details["filteredOutOldCount"] = filteredOld
	}

	res.Details = details
	res.FindingsCount = len(lines)

	switch {
	case len(lines) == 0:
		res.Status = StatusClean
		res.Summary = fmt.Sprintf("No kernel errors detected in the last %dh", res.WindowHours)
	case critCount > 0:
		res.Status = StatusCritical
		res.Summary = fmt.Sprintf("Detected %d kernel error(s) including %d critical issue(s) in the last %dh", len(lines), critCount, res.WindowHours)
	default:
		res.Status = StatusWarning
		res.Summary = fmt.Sprintf("Detected %d kernel error(s) in the last %dh", len(lines), res.WindowHours)
	}
}
