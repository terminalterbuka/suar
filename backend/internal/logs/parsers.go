package logs

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// isoTimestampLayouts matches ISO-8601 timestamps emitted by
// journalctl --output=short-iso and docker/podman --timestamps.
var isoTimestampLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999-0700",
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
}

// SanitizeText ensures valid UTF-8 and strips NUL and control characters
// (preserving tab) so raw remote output is safe for JSON serialization and UI
// rendering.
func SanitizeText(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || (r >= 0x20 && r != 0x7f && !(r >= 0x80 && r <= 0x9f)) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ParseLogLine extracts an optional leading ISO-8601 timestamp and sanitizes
// the log text without failing on arbitrary input.
func ParseLogLine(raw string, stream string) LogLine {
	clean := SanitizeText(strings.TrimRight(raw, "\r\n"))
	if stream != "stderr" {
		stream = "stdout"
	}
	if idx := strings.IndexByte(clean, ' '); idx > 0 {
		candidate := clean[:idx]
		if isISOTimestamp(candidate) {
			return LogLine{
				Timestamp: candidate,
				Stream:    stream,
				Text:      clean[idx+1:],
			}
		}
	}
	return LogLine{
		Timestamp: "",
		Stream:    stream,
		Text:      clean,
	}
}

func isISOTimestamp(s string) bool {
	if len(s) < 19 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't') {
		return false
	}
	for _, layout := range isoTimestampLayouts {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

// ParseSnapshotLines splits bounded stdout into sanitized LogLine records.
// If truncated is true and stdout ended without a trailing newline, the final
// partial fragment is preserved cleanly.
func ParseSnapshotLines(stdout []byte, _ bool) []LogLine {
	if len(stdout) == 0 {
		return []LogLine{}
	}
	rawLines := bytes.Split(stdout, []byte{'\n'})
	// Drop only the single trailing empty slice caused by a terminating '\n'.
	if len(rawLines) > 0 && len(rawLines[len(rawLines)-1]) == 0 {
		rawLines = rawLines[:len(rawLines)-1]
	}
	out := make([]LogLine, 0, len(rawLines))
	for _, line := range rawLines {
		out = append(out, ParseLogLine(string(line), "stdout"))
	}
	return out
}

// ParseTargets parses target discovery output for source, capping at maxTargets.
func ParseTargets(source Source, stdout []byte, truncatedBySize bool, maxTargets int) ([]Target, bool) {
	if source == SourceFile {
		targets, trunc := ParseFileTargets(stdout, maxTargets)
		return targets, truncatedBySize || trunc
	}
	if maxTargets <= 0 {
		maxTargets = 500
	}
	if len(stdout) == 0 {
		return []Target{}, truncatedBySize
	}

	targets := make([]Target, 0)
	truncated := truncatedBySize
	rawLines := bytes.Split(stdout, []byte{'\n'})
	for _, raw := range rawLines {
		line := strings.TrimRight(string(raw), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var t Target
		var ok bool
		switch source {
		case SourceJournald:
			t, ok = parseJournaldTargetLine(line)
		case SourceDocker, SourcePodman:
			t, ok = parseContainerTargetLine(line)
		}
		if !ok {
			continue
		}
		if len(targets) >= maxTargets {
			truncated = true
			break
		}
		targets = append(targets, t)
	}
	return targets, truncated
}

func parseJournaldTargetLine(line string) (Target, bool) {
	// Columns: UNIT LOAD ACTIVE SUB [DESCRIPTION...]
	// Trim any leading systemd status glyph if present.
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "●") {
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "●"))
	}
	fields := splitNFields(trimmed, 4)
	if len(fields) < 4 {
		return Target{}, false
	}
	unit := SanitizeText(fields[0].val)
	if unit == "" {
		return Target{}, false
	}
	state := SanitizeText(fields[2].val)
	status := SanitizeText(fields[3].val)
	detail := ""
	if fields[3].end < len(trimmed) {
		detail = SanitizeText(strings.TrimSpace(trimmed[fields[3].end:]))
	}
	return Target{
		ID:     unit,
		Name:   unit,
		State:  state,
		Status: status,
		Detail: detail,
	}, true
}

type fieldSpan struct {
	val string
	end int
}

func splitNFields(s string, n int) []fieldSpan {
	out := make([]fieldSpan, 0, n)
	i := 0
	for len(out) < n && i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, fieldSpan{val: s[start:i], end: i})
	}
	return out
}

func parseContainerTargetLine(line string) (Target, bool) {
	parts := strings.SplitN(line, "\t", 5)
	if len(parts) < 2 {
		return Target{}, false
	}
	id := SanitizeText(strings.TrimSpace(parts[0]))
	name := SanitizeText(strings.TrimSpace(parts[1]))
	if id == "" && name == "" {
		return Target{}, false
	}
	if id == "" {
		id = name
	}
	if name == "" {
		name = id
	}
	var state, status, detail string
	if len(parts) > 2 {
		state = SanitizeText(strings.TrimSpace(parts[2]))
	}
	if len(parts) > 3 {
		status = SanitizeText(strings.TrimSpace(parts[3]))
	}
	if len(parts) > 4 {
		detail = SanitizeText(strings.TrimSpace(parts[4]))
	}
	return Target{
		ID:     id,
		Name:   name,
		State:  state,
		Status: status,
		Detail: detail,
	}, true
}

// ReadStreamLines reads lines from r without ever failing on arbitrarily long
// lines: lines longer than maxLineBytes are split into <= maxLineBytes chunks
// on valid UTF-8 boundaries. onRaw (if non-nil) receives raw bytes as read.
// onLine returns false to stop reading early.
func ReadStreamLines(r io.Reader, stream string, maxLineBytes int, onLine func(LogLine) bool, onRaw func([]byte)) {
	if maxLineBytes < 64 {
		maxLineBytes = 16 << 10
	}
	br := bufio.NewReaderSize(r, maxLineBytes)
	var carry []byte
	splitCarry := false

	emit := func(raw string) bool {
		return onLine(ParseLogLine(raw, stream))
	}

	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 && onRaw != nil {
			onRaw(frag)
		}
		if err == nil {
			// Complete line ending with '\n'.
			if len(carry) > 0 {
				combined := make([]byte, len(carry)+len(frag))
				copy(combined, carry)
				copy(combined[len(carry):], frag)
				carry = carry[:0]
				if !emit(string(combined)) {
					return
				}
			} else if !splitCarry || len(bytes.TrimRight(frag, "\r\n")) > 0 {
				if !emit(string(frag)) {
					return
				}
			}
			splitCarry = false
			continue
		}

		if errors.Is(err, bufio.ErrBufferFull) {
			// Line exceeds maxLineBytes: combine any UTF-8 carry and emit up to
			// a clean UTF-8 boundary, holding trailing partial rune bytes.
			chunk := frag
			if len(carry) > 0 {
				combined := make([]byte, len(carry)+len(frag))
				copy(combined, carry)
				copy(combined[len(carry):], frag)
				chunk = combined
				carry = carry[:0]
			}
			cut := utf8SafeCut(chunk)
			if cut < len(chunk) {
				carry = append(carry[:0], chunk[cut:]...)
				chunk = chunk[:cut]
			}
			if len(chunk) > 0 {
				if !emit(string(chunk)) {
					return
				}
				splitCarry = true
			}
			continue
		}

		// EOF or read error: flush remaining data if any.
		if len(carry) > 0 || len(frag) > 0 {
			combined := make([]byte, len(carry)+len(frag))
			copy(combined, carry)
			copy(combined[len(carry):], frag)
			if len(bytes.TrimRight(combined, "\r\n")) > 0 {
				_ = emit(string(combined))
			}
		}
		return
	}
}

// utf8SafeCut returns the largest prefix length <= len(b) that does not split
// a trailing incomplete multi-byte UTF-8 rune.
func utf8SafeCut(b []byte) int {
	n := len(b)
	for i := 1; i <= 3 && i <= n; i++ {
		if utf8.RuneStart(b[n-i]) {
			r, size := utf8.DecodeRune(b[n-i:])
			if r == utf8.RuneError && size == 1 && n-i+utf8.UTFMax > n {
				// Incomplete multi-byte sequence at the tail.
				return n - i
			}
			return n
		}
	}
	return n
}

// ClassifyCommandFailure maps remote command exit status and bounded stderr
// tail onto either ErrTargetNotFound or an UnavailableReason with a safe,
// constant message (raw stderr is never returned to clients).
func ClassifyCommandFailure(source Source, hasTarget bool, exitCode int, exitMissing bool, stderrTail string) (targetNotFound bool, reason UnavailableReason, message string) {
	lower := strings.ToLower(stderrTail)

	if hasTarget && (source == SourceDocker || source == SourcePodman) && isContainerNotFound(lower) {
		return true, "", ""
	}
	if source == SourceFile && exitCode == 44 {
		return false, ReasonPermissionDenied, SafeUnavailableMessage(ReasonPermissionDenied)
	}
	if exitCode == 127 || isNotInstalledStderr(source, lower) {
		return false, ReasonNotInstalled, SafeUnavailableMessage(ReasonNotInstalled)
	}
	if isPermissionDeniedStderr(lower) {
		return false, ReasonPermissionDenied, SafeUnavailableMessage(ReasonPermissionDenied)
	}
	if source == SourceFile && exitCode == 45 {
		return true, "", ""
	}
	if isNotRunningStderr(lower) {
		return false, ReasonNotRunning, SafeUnavailableMessage(ReasonNotRunning)
	}
	if exitMissing || exitCode != 0 {
		return false, ReasonUnavailable, SafeUnavailableMessage(ReasonUnavailable)
	}
	return false, "", ""
}

// SafeUnavailableMessage returns a constant, client-safe explanation for reason.
func SafeUnavailableMessage(reason UnavailableReason) string {
	switch reason {
	case ReasonNotInstalled:
		return "Log tool is not installed on this host."
	case ReasonNotRunning:
		return "Log service or container daemon is not running on this host."
	case ReasonPermissionDenied:
		return "SSH user lacks permission to read these logs on this host."
	default:
		return "Log source is unavailable on this host."
	}
}

func isContainerNotFound(lower string) bool {
	return strings.Contains(lower, "no such container") ||
		strings.Contains(lower, "no container with name or id") ||
		strings.Contains(lower, "unable to find container") ||
		strings.Contains(lower, "no such object")
}

func isNotInstalledStderr(source Source, lower string) bool {
	if strings.Contains(lower, "command not found") {
		return true
	}
	switch source {
	case SourceJournald:
		return strings.Contains(lower, "systemctl: not found") || strings.Contains(lower, "journalctl: not found")
	case SourceDocker:
		return strings.Contains(lower, "docker: not found")
	case SourcePodman:
		return strings.Contains(lower, "podman: not found")
	default:
		return false
	}
}

func isPermissionDeniedStderr(lower string) bool {
	return strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "insufficient permissions") ||
		strings.Contains(lower, "insufficient privileges") ||
		strings.Contains(lower, "not seeing messages from other users")
}

func isNotRunningStderr(lower string) bool {
	return strings.Contains(lower, "system has not been booted with systemd") ||
		strings.Contains(lower, "failed to connect to bus") ||
		strings.Contains(lower, "cannot connect to the docker daemon") ||
		strings.Contains(lower, "is the docker daemon running") ||
		strings.Contains(lower, "cannot connect to podman") ||
		strings.Contains(lower, "unable to connect to podman") ||
		strings.Contains(lower, "daemon is not running") ||
		strings.Contains(lower, "connection refused")
}
