package monitoring

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	"suar/internal/server"
)

// ErrParse marks malformed remote output. Raw output never accompanies it.
var ErrParse = errors.New("parse failure")

const (
	maxParsedLines = 1024
	maxUpdateLines = 4096
	kiB            = int64(1024)
)

func parseLinesCap(out []byte, limit int) [][]byte {
	if len(out) == 0 {
		return nil
	}
	parts := bytes.Split(out, []byte("\n"))
	if len(parts) > limit {
		parts = parts[:limit]
	}
	return parts
}

func parseLines(out []byte) [][]byte {
	return parseLinesCap(out, maxParsedLines)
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

// parseMeminfo converts /proc/meminfo KiB values into bytes. Both MemTotal
// and MemAvailable are required: a missing MemAvailable would report a
// misleading 100% used value, so the collector must fail instead.
func parseMeminfo(out []byte) (totalBytes int64, availableBytes int64, usedPercent float64, err error) {
	var totalKiB, availableKiB int64
	var haveTotal, haveAvailable bool
	for _, line := range parseLines(out) {
		f := fields(line)
		if len(f) < 3 {
			continue
		}
		var target *int64
		switch f[0] {
		case "MemTotal:":
			target, haveTotal = &totalKiB, true
		case "MemAvailable:":
			target, haveAvailable = &availableKiB, true
		default:
			continue
		}
		// /proc/meminfo reports kB, which the kernel defines as KiB (1024 bytes).
		if f[2] != "kB" {
			return 0, 0, 0, fmt.Errorf("%w: meminfo unit", ErrParse)
		}
		v, parseErr := parseInt(f[1])
		if parseErr != nil {
			return 0, 0, 0, parseErr
		}
		*target = v
	}
	if !haveTotal || !haveAvailable || totalKiB <= 0 || availableKiB < 0 || availableKiB > totalKiB {
		return 0, 0, 0, fmt.Errorf("%w: meminfo", ErrParse)
	}
	if totalKiB > math.MaxInt64/kiB {
		return 0, 0, 0, fmt.Errorf("%w: meminfo overflow", ErrParse)
	}
	totalBytes = totalKiB * kiB
	availableBytes = availableKiB * kiB
	used := totalBytes - availableBytes
	return totalBytes, availableBytes, clampPercent(float64(used) / float64(totalBytes) * 100), nil
}

type statSample struct {
	total uint64
	idle  uint64
	cpus  int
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
	// f[4] is the "idle" field. iowait (f[5]) is deliberately not folded into
	// idle here: this collector defines busy time as all non-idle ticks. The
	// distinction is documented in docs/API.md and is stable across samples.
	idle, err := strconv.ParseUint(f[4], 10, 64)
	if err != nil {
		return statSample{}, fmt.Errorf("%w: idle counter", ErrParse)
	}
	sample.idle = idle
	if sample.total == 0 {
		return statSample{}, fmt.Errorf("%w: empty cpu counters", ErrParse)
	}
	// Count per-CPU lines from the same /proc/stat output so no extra remote
	// command is needed. Only "cpuN" lines count, not the aggregate "cpu" line.
	for _, line := range lines[1:] {
		f := fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(f[0], "cpu")); err == nil {
			sample.cpus++
		}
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

// parseDisk reads a full `df -PTk` listing. It keeps every relevant mounted
// filesystem (including "/" and persistent storage such as /var) and excludes
// pseudo-filesystems explicitly. Root is the filesystem mounted at "/";
// Primary is the largest physical filesystem (one representative per device)
// and may differ from Root.
func parseDisk(out []byte) (*server.DiskData, error) {
	lines := parseLines(out)
	if len(lines) < 2 {
		return nil, fmt.Errorf("%w: df output", ErrParse)
	}
	header := fields(lines[0])
	hasType := len(header) >= 2 && header[1] == "Type"

	entries := make([]server.DiskEntry, 0, len(lines)-1)
	for _, line := range lines[1:] {
		f := fields(line)
		want := 6
		if hasType {
			want = 7
		}
		if len(f) < want {
			continue
		}
		fs, typ := f[0], ""
		i := 1
		if hasType {
			typ, i = f[1], 2
		}
		totalKiB, err := parseInt(f[i])
		if err != nil {
			continue
		}
		usedKiB, err := parseInt(f[i+1])
		if err != nil {
			continue
		}
		availableKiB, err := parseInt(f[i+2])
		if err != nil {
			continue
		}
		mount := extractFieldTail(line, i+4)
		if mount == "" {
			continue
		}
		if isPseudoFilesystem(strings.ToLower(typ), strings.ToLower(fs), mount) {
			continue
		}
		if totalKiB <= 0 || usedKiB > totalKiB || availableKiB > totalKiB || totalKiB > (1<<50)/kiB {
			continue
		}
		total, used, available := totalKiB*kiB, usedKiB*kiB, availableKiB*kiB
		entries = append(entries, server.DiskEntry{
			Filesystem:     fs,
			Type:           typ,
			MountPoint:     mount,
			TotalBytes:     total,
			UsedBytes:      used,
			AvailableBytes: available,
			UsedPercent:    clampPercent(float64(used) / float64(total) * 100),
		})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no usable df rows", ErrParse)
	}

	// Root keeps the original contract: the filesystem actually mounted at
	// "/". It is never replaced by the primary capacity filesystem.
	var root *server.DiskRoot
	for _, e := range entries {
		if e.MountPoint == "/" {
			r := diskRoot(e)
			root = &r
			break
		}
	}

	// Primary is selected from one representative per physical filesystem so
	// bind/subdirectory mounts of the same device are not treated as separate
	// capacity resources. The largest representative wins; ties prefer the
	// conventional persistent mount points.
	representatives := make(map[string]server.DiskEntry)
	for _, e := range entries {
		key := diskPhysicalKey(e)
		cur, exists := representatives[key]
		if !exists || mountPreference(e.MountPoint) < mountPreference(cur.MountPoint) {
			representatives[key] = e
		}
	}
	var primary server.DiskEntry
	for _, e := range representatives {
		if primary.Filesystem == "" || e.TotalBytes > primary.TotalBytes ||
			(e.TotalBytes == primary.TotalBytes && mountPreference(e.MountPoint) < mountPreference(primary.MountPoint)) {
			primary = e
		}
	}
	p := diskRoot(primary)
	return &server.DiskData{Root: root, Primary: &p, Filesystems: entries}, nil
}

func diskRoot(e server.DiskEntry) server.DiskRoot {
	return server.DiskRoot{
		Filesystem:     e.Filesystem,
		Type:           e.Type,
		MountPoint:     e.MountPoint,
		TotalBytes:     e.TotalBytes,
		UsedBytes:      e.UsedBytes,
		AvailableBytes: e.AvailableBytes,
		UsedPercent:    e.UsedPercent,
	}
}

func diskPhysicalKey(e server.DiskEntry) string {
	return fmt.Sprintf("%s|%d|%d|%d", e.Filesystem, e.TotalBytes, e.UsedBytes, e.AvailableBytes)
}

// mountPreference ranks persistent data mounts above generic ones when
// choosing a representative for a physical filesystem.
func mountPreference(mount string) int {
	switch mount {
	case "/var":
		return 0
	case "/":
		return 1
	case "/var/lib", "/var/lib/containers/storage/overlay":
		return 2
	default:
		return 3
	}
}

// extractFieldTail skips skipFields whitespace-delimited fields in line and
// returns the remainder with any trailing carriage return stripped, preserving
// spaces inside mount points.
func extractFieldTail(line []byte, skipFields int) string {
	s := strings.TrimRight(string(line), "\r")
	for range skipFields {
		s = strings.TrimLeftFunc(s, unicode.IsSpace)
		i := strings.IndexFunc(s, unicode.IsSpace)
		if i < 0 {
			return ""
		}
		s = s[i:]
	}
	return strings.TrimLeftFunc(s, unicode.IsSpace)
}

// isPseudoFilesystem filters mounts that do not represent persistent host
// storage. The root filesystem is never filtered by mount point, even when
// it is an immutable overlay/composefs mount.
func isPseudoFilesystem(typ, fs, mount string) bool {
	switch typ {
	case "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
		"securityfs", "debugfs", "tracefs", "bpf", "pstore", "efivarfs",
		"mqueue", "hugetlbfs", "configfs", "fusectl", "binfmt_misc",
		"autofs", "nsfs", "ramfs", "rootfs",
		"squashfs", "iso9660", "devpts", "rpc_pipefs":
		return true
	}
	if fs == "none" {
		return true
	}
	for _, prefix := range []string{"/dev/", "/proc", "/sys", "/run/"} {
		if strings.HasPrefix(mount, prefix) {
			return true
		}
	}
	return false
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

// parseHostname reads the first non-empty line, trims surrounding whitespace,
// and rejects empty, oversized (>253 chars), or whitespace/control-containing values.
func parseHostname(out []byte) (string, error) {
	for _, line := range parseLines(out) {
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}
		if len(trimmed) > 253 {
			return "", fmt.Errorf("%w: hostname", ErrParse)
		}
		for _, r := range trimmed {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return "", fmt.Errorf("%w: hostname", ErrParse)
			}
		}
		return trimmed, nil
	}
	return "", fmt.Errorf("%w: hostname", ErrParse)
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

// parseAptUpdates parses simulated/cached output from `apt-get -s ... upgrade` or
// `apt list --upgradable`. Unrecognized/empty output returns ok=false.
func parseAptUpdates(out []byte) (pending int, security int, ok bool) {
	lines := parseLinesCap(out, maxUpdateLines)
	if len(lines) == 0 {
		return 0, 0, false
	}
	recognized := false
	listMode := false
	for _, raw := range lines {
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "Inst "):
			recognized = true
			pending++
			if strings.Contains(lower, "-security") {
				security++
			}
		case strings.Contains(lower, "[upgradable from:"):
			recognized = true
			pending++
			if strings.Contains(lower, "-security") {
				security++
			}
		case strings.HasPrefix(line, "Listing..."):
			recognized = true
			listMode = true
		case strings.Contains(lower, "upgraded,") && strings.Contains(lower, "not upgraded"):
			recognized = true
		case strings.HasPrefix(line, "Reading package lists") || strings.HasPrefix(line, "Building dependency tree"):
			recognized = true
		case listMode && strings.HasPrefix(line, "WARNING:"):
			recognized = true
		}
	}
	if !recognized {
		return 0, 0, false
	}
	return pending, security, true
}

// parseDnfUpdates parses `dnf/yum -q check-update --cacheonly` exit status and output.
// Exit code 0 means up to date; exit code 100 means updates are listed on stdout.
func parseDnfUpdates(out []byte, exitCode int) (pending int, ok bool) {
	if exitCode == 0 {
		return 0, true
	}
	if exitCode != 100 {
		return 0, false
	}
	lines := parseLinesCap(out, maxUpdateLines)
	for _, raw := range lines {
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "obsoleting packages") {
			break
		}
		if strings.HasPrefix(lower, "last metadata expiration") ||
			strings.HasPrefix(lower, "loaded plugins:") ||
			strings.HasPrefix(lower, "security:") ||
			strings.HasPrefix(lower, "updating subscription") ||
			strings.HasPrefix(lower, "this system is not") ||
			strings.HasPrefix(lower, "not root,") ||
			strings.HasPrefix(lower, "warning:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && strings.Contains(f[0], ".") && !strings.HasSuffix(f[0], ":") {
			pending++
		}
	}
	return pending, true
}

// parseApkUpdates parses `apk version -l '<'` (or `apk list --upgradable`) cache output.
func parseApkUpdates(out []byte, exitCode int) (pending int, ok bool) {
	if exitCode != 0 {
		return 0, false
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return 0, true
	}
	lines := parseLinesCap(out, maxUpdateLines)
	recognized := false
	for _, raw := range lines {
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "Installed:") && strings.Contains(line, "Available:"):
			recognized = true
		case strings.Contains(line, " < "):
			recognized = true
			pending++
		case strings.Contains(lower, "[upgradable from:"):
			recognized = true
			pending++
		}
	}
	if !recognized {
		return 0, false
	}
	return pending, true
}
