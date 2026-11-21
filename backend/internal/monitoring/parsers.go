package monitoring

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"suar/internal/server"
)

// ErrParse marks malformed remote output. Raw output never accompanies it.
var ErrParse = errors.New("parse failure")

const maxParsedLines = 1024

func parseLines(out []byte) [][]byte {
	if len(out) == 0 {
		return nil
	}
	parts := bytes.Split(out, []byte("\n"))
	if len(parts) > maxParsedLines {
		parts = parts[:maxParsedLines]
	}
	return parts
}

func fields(line []byte) []string {
	return strings.Fields(string(line))
}

func parseFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || v > 1e15 {
		return 0, fmt.Errorf("%w: number", ErrParse)
	}
	return v, nil
}

func parseInt(s string) (int64, error) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 || v > 1<<62 {
		return 0, fmt.Errorf("%w: integer", ErrParse)
	}
	return v, nil
}

func parseUptime(out []byte) (int64, error) {
	lines := parseLines(out)
	if len(lines) == 0 {
		return 0, fmt.Errorf("%w: uptime", ErrParse)
	}
	f := fields(lines[0])
	if len(f) < 1 {
		return 0, fmt.Errorf("%w: uptime", ErrParse)
	}
	v, err := parseFloat(f[0])
	if err != nil {
		return 0, err
	}
	return int64(v), nil
}

func parseLoad(out []byte) (float64, float64, float64, error) {
	lines := parseLines(out)
	if len(lines) == 0 {
		return 0, 0, 0, fmt.Errorf("%w: loadavg", ErrParse)
	}
	f := fields(lines[0])
	if len(f) < 3 {
		return 0, 0, 0, fmt.Errorf("%w: loadavg", ErrParse)
	}
	l1, err := parseFloat(f[0])
	if err != nil {
		return 0, 0, 0, err
	}
	l5, err := parseFloat(f[1])
	if err != nil {
		return 0, 0, 0, err
	}
	l15, err := parseFloat(f[2])
	if err != nil {
		return 0, 0, 0, err
	}
	return l1, l5, l15, nil
}

func parseMeminfo(out []byte) (total int64, available int64, usedPercent float64, err error) {
	for _, line := range parseLines(out) {
		f := fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total, err = parseInt(f[1])
		case "MemAvailable:":
			available, err = parseInt(f[1])
		}
		if err != nil {
			return 0, 0, 0, err
		}
	}
	if total <= 0 || available < 0 || available > total {
		return 0, 0, 0, fmt.Errorf("%w: meminfo", ErrParse)
	}
	used := total - available
	return total, available, clampPercent(float64(used) / float64(total) * 100), nil
}

type statSample struct {
	total uint64
	idle  uint64
}

func parseStat(out []byte) (statSample, error) {
	lines := parseLines(out)
	if len(lines) == 0 {
		return statSample{}, fmt.Errorf("%w: /proc/stat", ErrParse)
	}
	f := fields(lines[0])
	if len(f) < 5 || f[0] != "cpu" {
		return statSample{}, fmt.Errorf("%w: /proc/stat", ErrParse)
	}
	var sample statSample
	for _, token := range f[1:] {
		v, err := strconv.ParseUint(token, 10, 64)
		if err != nil || v > 1<<60 {
			return statSample{}, fmt.Errorf("%w: cpu counter", ErrParse)
		}
		sample.total += v
	}
	idle, err := strconv.ParseUint(f[4], 10, 64)
	if err != nil {
		return statSample{}, fmt.Errorf("%w: idle counter", ErrParse)
	}
	sample.idle = idle
	if sample.total == 0 {
		return statSample{}, fmt.Errorf("%w: empty cpu counters", ErrParse)
	}
	return sample, nil
}

func cpuPercent(first, second statSample) (float64, error) {
	if second.total <= first.total || second.idle < first.idle {
		return 0, fmt.Errorf("%w: cpu delta", ErrParse)
	}
	totalDelta := second.total - first.total
	idleDelta := second.idle - first.idle
	if idleDelta > totalDelta {
		return 0, fmt.Errorf("%w: cpu idle delta", ErrParse)
	}
	return clampPercent(float64(totalDelta-idleDelta) / float64(totalDelta) * 100), nil
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func parseDisk(out []byte) (*server.DiskData, error) {
	lines := parseLines(out)
	if len(lines) < 2 {
		return nil, fmt.Errorf("%w: df output", ErrParse)
	}
	data := fields(lines[1])
	if len(data) < 5 {
		return nil, fmt.Errorf("%w: df fields", ErrParse)
	}
	total, err := parseInt(data[1])
	if err != nil {
		return nil, err
	}
	used, err := parseInt(data[2])
	if err != nil {
		return nil, err
	}
	available, err := parseInt(data[3])
	if err != nil {
		return nil, err
	}
	if used > total || available > total || total > 1<<50 {
		return nil, fmt.Errorf("%w: df sizes", ErrParse)
	}
	pct := float64(used) / float64(total) * 100
	if raw := strings.TrimSuffix(data[4], "%"); raw != data[4] {
		if v, err := parseFloat(raw); err == nil {
			pct = v
		}
	}
	mount := "/"
	if len(data) >= 6 {
		mount = data[5]
	}
	return &server.DiskData{Root: &server.DiskRoot{
		Filesystem:     data[0],
		MountPoint:     mount,
		TotalBytes:     total * 1024,
		UsedBytes:      used * 1024,
		AvailableBytes: available * 1024,
		UsedPercent:    clampPercent(pct),
	}}, nil
}

func osReleaseValue(out []byte, key string) string {
	for _, line := range parseLines(out) {
		text := strings.TrimSpace(string(line))
		rest, ok := strings.CutPrefix(text, key+"=")
		if !ok {
			continue
		}
		return strings.Trim(rest, `"'`)
	}
	return ""
}

func parseUname(out []byte) (kernel, arch string, err error) {
	lines := parseLines(out)
	if len(lines) == 0 {
		return "", "", fmt.Errorf("%w: uname", ErrParse)
	}
	f := fields(lines[0])
	if len(f) < 3 {
		return "", "", fmt.Errorf("%w: uname", ErrParse)
	}
	return f[1], f[2], nil
}

func parseVersion(out []byte) (string, error) {
	for _, line := range parseLines(out) {
		for _, token := range fields(line) {
			if !strings.ContainsAny(token, "0123456789") || !strings.Contains(token, ".") {
				continue
			}
			clean := sanitizeCode(token)
			if clean != "" {
				return clean, nil
			}
		}
	}
	return "", fmt.Errorf("%w: version", ErrParse)
}

func sanitizeCode(s string) string {
	var b strings.Builder
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-' || r == '+'
		if !ok {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}
