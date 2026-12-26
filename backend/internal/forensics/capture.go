package forensics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const sectionMarkerPrefix = "===SUAR_SECTION:"
const sectionMarkerSuffix = "==="

// ForensicCommand is a strictly read-only compound POSIX shell command that
// gathers lightweight host diagnostics separated by deterministic delimiters.
const ForensicCommand = "" +
	"printf '===SUAR_SECTION:uptime_load===\\n'; " +
	"(uptime 2>/dev/null || true); (cat /proc/loadavg 2>/dev/null || true); " +
	"printf '===SUAR_SECTION:top_cpu===\\n'; " +
	"(ps -eo pid,ppid,user,%cpu,%mem,stat,comm --sort=-%cpu 2>/dev/null | head -n 13 || true); " +
	"printf '===SUAR_SECTION:top_mem===\\n'; " +
	"(ps -eo pid,ppid,user,%cpu,%mem,stat,comm --sort=-%mem 2>/dev/null | head -n 13 || true); " +
	"printf '===SUAR_SECTION:memory_disk===\\n'; " +
	"(free -m 2>/dev/null || true); printf '\\n---\\n'; (df -hP 2>/dev/null || true); " +
	"printf '===SUAR_SECTION:sockets_logs===\\n'; " +
	"(ss -s 2>/dev/null || true); printf '\\n---\\n'; " +
	"(journalctl -p err -n 15 --no-pager 2>/dev/null || dmesg -T 2>/dev/null | tail -n 15 || true)"

var sectionTitles = map[string]string{
	"uptime_load":  "Load & Uptime",
	"top_cpu":      "Top CPU Processes",
	"top_mem":      "Top Memory Processes",
	"memory_disk":  "Memory & Disk",
	"sockets_logs": "Sockets & Recent Errors",
}

// TruncateUTF8 truncates s so its byte length is at most maxBytes without
// splitting a multi-byte UTF-8 rune. Returns the trimmed string and whether
// truncation occurred.
func TruncateUTF8(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		return "", len(s) > 0
	}
	if len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// ParseSections parses delimiter-separated diagnostic output into structured
// sections and enforces a strict total JSON byte cap of maxBytes (default 32 KiB).
func ParseSections(raw string, maxBytes int) ([]Section, int, bool) {
	if maxBytes <= 0 || maxBytes > MaxSnapshotBytes {
		maxBytes = MaxSnapshotBytes
	}
	rawTruncated := false
	if len(raw) > maxBytes {
		raw, rawTruncated = TruncateUTF8(raw, maxBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []Section{}, 2, rawTruncated // "[]" is 2 bytes
	}

	var parsed []Section
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var currentKey string
	var currentLines []string

	flush := func() {
		if currentKey == "" {
			return
		}
		out := strings.TrimSpace(strings.Join(currentLines, "\n"))
		title := sectionTitles[currentKey]
		if title == "" {
			title = currentKey
		}
		parsed = append(parsed, Section{
			Key:    currentKey,
			Title:  title,
			Output: out,
		})
	}

	for _, line := range lines {
		lineTrim := strings.TrimSpace(line)
		if strings.HasPrefix(lineTrim, sectionMarkerPrefix) && strings.HasSuffix(lineTrim, sectionMarkerSuffix) {
			flush()
			key := strings.TrimSuffix(strings.TrimPrefix(lineTrim, sectionMarkerPrefix), sectionMarkerSuffix)
			currentKey = strings.TrimSpace(key)
			currentLines = nil
			continue
		}
		if currentKey != "" {
			currentLines = append(currentLines, line)
		}
	}
	flush()

	// Fallback if output contained no known section markers.
	if len(parsed) == 0 {
		parsed = []Section{{
			Key:    "raw",
			Title:  "Diagnostic Output",
			Output: trimmed,
		}}
	}

	// Enforce strict JSON serialized byte cap <= maxBytes.
	truncated := rawTruncated
	encoded, err := json.Marshal(parsed)
	if err == nil && len(encoded) <= maxBytes {
		return parsed, len(encoded), truncated
	}

	// Iteratively trim the largest section outputs until JSON fits strictly inside maxBytes.
	truncated = true
	for i := len(parsed) - 1; i >= 0; i-- {
		encoded, err = json.Marshal(parsed)
		if err == nil && len(encoded) <= maxBytes {
			return parsed, len(encoded), true
		}
		overflow := len(encoded) - maxBytes
		if overflow <= 0 {
			break
		}
		if len(parsed[i].Output) > 0 {
			// Leave extra headroom for JSON escaping expansion and `"truncated":true`.
			targetLen := len(parsed[i].Output) - overflow - 32
			if targetLen < 0 {
				targetLen = 0
			}
			parsed[i].Output, _ = TruncateUTF8(parsed[i].Output, targetLen)
			parsed[i].Truncated = true
		}
	}

	// Final safety check: if still over cap (e.g. tiny maxBytes), drop trailing sections.
	for len(parsed) > 0 {
		encoded, err = json.Marshal(parsed)
		if err == nil && len(encoded) <= maxBytes {
			return parsed, len(encoded), true
		}
		parsed = parsed[:len(parsed)-1]
	}
	return []Section{}, 2, true
}

// ValidatePostmortemInput validates and normalizes operator postmortem fields.
func ValidatePostmortemInput(in UpsertPostmortemInput) (UpsertPostmortemInput, error) {
	out := UpsertPostmortemInput{
		Status:      strings.ToLower(strings.TrimSpace(in.Status)),
		Summary:     strings.TrimSpace(in.Summary),
		RootCause:   strings.TrimSpace(in.RootCause),
		Impact:      strings.TrimSpace(in.Impact),
		Remediation: strings.TrimSpace(in.Remediation),
		Notes:       strings.TrimSpace(in.Notes),
	}
	if out.Status == "" {
		out.Status = PostmortemStatusDraft
	}
	if out.Status != PostmortemStatusDraft && out.Status != PostmortemStatusFinal {
		return out, fmt.Errorf("%w: status must be 'draft' or 'final'", ErrInvalidInput)
	}
	if utf8.RuneCountInString(out.Summary) > MaxSummaryRunes {
		return out, fmt.Errorf("%w: summary exceeds %d characters", ErrInvalidInput, MaxSummaryRunes)
	}
	for name, val := range map[string]string{
		"root_cause":  out.RootCause,
		"impact":      out.Impact,
		"remediation": out.Remediation,
		"notes":       out.Notes,
	} {
		if utf8.RuneCountInString(val) > MaxSectionRunes {
			return out, fmt.Errorf("%w: %s exceeds %d characters", ErrInvalidInput, name, MaxSectionRunes)
		}
	}
	return out, nil
}

// SanitizeError converts an internal capture error into a concise, secret-free summary.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Forensic capture timed out after 10s"
	}
	if errors.Is(err, context.Canceled) {
		return "Forensic capture canceled"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "Forensic capture timed out"
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "no route") || strings.Contains(msg, "unreachable"):
		return "Target host unreachable over SSH"
	case strings.Contains(msg, "host key"):
		return "SSH host key verification failed"
	case strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "permission denied"):
		return "SSH authentication failed"
	default:
		return "SSH diagnostic command failed"
	}
}
