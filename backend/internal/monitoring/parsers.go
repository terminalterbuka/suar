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
	l1, l5, l15, _, _, err := parseLoadDetail(out)
	return l1, l5, l15, err
}

func parseLoadDetail(out []byte) (float64, float64, float64, *int, *int, error) {
	lines := parseLines(out)
	if len(lines) == 0 {
		return 0, 0, 0, nil, nil, fmt.Errorf("%w: loadavg", ErrParse)
	}
	f := fields(lines[0])
	if len(f) < 3 {
		return 0, 0, 0, nil, nil, fmt.Errorf("%w: loadavg", ErrParse)
	}
	l1, err := parseFloat(f[0])
	if err != nil {
		return 0, 0, 0, nil, nil, err
	}
	l5, err := parseFloat(f[1])
	if err != nil {
		return 0, 0, 0, nil, nil, err
	}
	l15, err := parseFloat(f[2])
	if err != nil {
		return 0, 0, 0, nil, nil, err
	}
	var runqSize, procsTotal *int
	if len(f) >= 4 {
		if rq, pt, ok := parseRunqPair(f[3]); ok {
			runqSize = &rq
			procsTotal = &pt
		}
	}
	return l1, l5, l15, runqSize, procsTotal, nil
}

func parseRunqPair(token string) (int, int, bool) {
	parts := strings.Split(token, "/")
	if len(parts) != 2 {
		return 0, 0, false
	}
	rq, err := parseInt(parts[0])
	if err != nil || rq > math.MaxInt32 {
		return 0, 0, false
	}
	pt, err := parseInt(parts[1])
	if err != nil || pt > math.MaxInt32 {
		return 0, 0, false
	}
	return int(rq), int(pt), true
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
	total        uint64
	user         uint64
	system       uint64
	idle         uint64
	iowait       uint64
	irq          uint64
	other        uint64
	cpus         int
	procsBlocked *int
}

// CPUBreakdown holds percentage breakdown across CPU states.
type CPUBreakdown struct {
	UserPct   float64
	SystemPct float64
	IowaitPct float64
	IRQPct    float64
	OtherPct  float64
	IdlePct   float64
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
	vals := make([]uint64, 0, len(f)-1)
	var sample statSample
	for _, token := range f[1:] {
		v, err := strconv.ParseUint(token, 10, 64)
		if err != nil || v > 1<<60 {
			return statSample{}, fmt.Errorf("%w: cpu counter", ErrParse)
		}
		vals = append(vals, v)
		sample.total += v
	}
	// f[4] is the "idle" field. iowait (f[5]) is deliberately not folded into
	// idle here: this collector defines busy time as all non-idle ticks. The
	// distinction is documented in docs/API.md and is stable across samples.
	sample.user = vals[0] + vals[1]
	sample.system = vals[2]
	sample.idle = vals[3]
	if len(f) >= 6 {
		sample.iowait = vals[4]
	}
	if len(f) >= 8 {
		sample.irq = vals[5] + vals[6]
	} else if len(f) == 7 {
		sample.irq = vals[5]
	}
	known := sample.user + sample.system + sample.idle + sample.iowait + sample.irq
	if sample.total >= known {
		sample.other = sample.total - known
	}
	if sample.total == 0 {
		return statSample{}, fmt.Errorf("%w: empty cpu counters", ErrParse)
	}
	// Count per-CPU lines and procs_blocked from the same /proc/stat output so
	// no extra remote command is needed. Only "cpuN" lines count as CPUs.
	for _, line := range lines[1:] {
		lf := fields(line)
		if len(lf) < 2 {
			continue
		}
		if lf[0] == "procs_blocked" {
			if pb, err := parseInt(lf[1]); err == nil && pb <= math.MaxInt32 {
				v := int(pb)
				sample.procsBlocked = &v
			}
			continue
		}
		if !strings.HasPrefix(lf[0], "cpu") {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(lf[0], "cpu")); err == nil {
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

func deltaUint64(first, second uint64) uint64 {
	if second <= first {
		return 0
	}
	return second - first
}

func cpuBreakdown(first, second statSample) (CPUBreakdown, error) {
	if second.total <= first.total || second.idle < first.idle {
		return CPUBreakdown{}, fmt.Errorf("%w: cpu delta", ErrParse)
	}
	totalDelta := second.total - first.total
	idleDelta := second.idle - first.idle
	if idleDelta > totalDelta {
		return CPUBreakdown{}, fmt.Errorf("%w: cpu idle delta", ErrParse)
	}
	denom := float64(totalDelta)
	return CPUBreakdown{
		UserPct:   clampPercent(float64(deltaUint64(first.user, second.user)) / denom * 100),
		SystemPct: clampPercent(float64(deltaUint64(first.system, second.system)) / denom * 100),
		IowaitPct: clampPercent(float64(deltaUint64(first.iowait, second.iowait)) / denom * 100),
		IRQPct:    clampPercent(float64(deltaUint64(first.irq, second.irq)) / denom * 100),
		OtherPct:  clampPercent(float64(deltaUint64(first.other, second.other)) / denom * 100),
		IdlePct:   clampPercent(float64(idleDelta) / denom * 100),
	}, nil
}

func clampPercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, -1) || v < 0 {
		return 0
	}
	if math.IsInf(v, 1) || v > 100 {
		return 100
	}
	return v
}

// parseDisk reads a `df -PTk` or POSIX `df -Pk` listing. It handles wrapped
// filesystem lines, old coreutils spacing, negative ext4 reserved-block
// available counts, and legacy rootfs/simfs entries on Debian 8 and similar
// hosts.
func parseDisk(out []byte) (*server.DiskData, error) {
	rawLines := parseLines(out)
	if len(rawLines) < 2 {
		return nil, fmt.Errorf("%w: df output", ErrParse)
	}
	lines := joinWrappedDFRows(rawLines[1:])

	entries := make([]server.DiskEntry, 0, len(lines))
	for _, line := range lines {
		f := fields(line)
		var fs, typ string
		var i int
		switch {
		case len(f) >= 6 && isNonNegativeInt(f[1]):
			// POSIX 6-column format: Filesystem 1024-blocks Used Available Capacity Mounted-on
			fs, typ, i = f[0], "", 1
		case len(f) >= 7 && isNonNegativeInt(f[2]):
			// 7-column format: Filesystem Type 1024-blocks Used Available Capacity Mounted-on
			fs, typ, i = f[0], f[1], 2
		default:
			continue
		}

		totalKiB, err := parseInt(f[i])
		if err != nil {
			continue
		}
		usedKiB, err := parseInt(f[i+1])
		if err != nil {
			continue
		}
		availableKiB, err := parseSignedInt(f[i+2])
		if err != nil {
			continue
		}
		if availableKiB < 0 {
			// Ext4 reserves blocks for root; df can report negative Available when near 100%.
			availableKiB = 0
		}

		mountFieldIdx := i + 4
		if mountFieldIdx < len(f) && f[mountFieldIdx] == "%" {
			mountFieldIdx++
		}
		mount := extractFieldTail(line, mountFieldIdx)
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
	entries = dedupRootFSEntries(entries)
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

// joinWrappedDFRows merges df output rows where a long device/mount path caused
// coreutils df to wrap numeric columns onto the following line.
func joinWrappedDFRows(lines [][]byte) [][]byte {
	out := make([][]byte, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		trimmed := bytes.TrimSpace(lines[i])
		if len(trimmed) == 0 {
			continue
		}
		if len(fields(trimmed)) == 1 && i+1 < len(lines) {
			nextTrimmed := bytes.TrimSpace(lines[i+1])
			nextFields := fields(nextTrimmed)
			if len(nextFields) >= 5 {
				joined := make([]byte, 0, len(trimmed)+1+len(nextTrimmed))
				joined = append(joined, trimmed...)
				joined = append(joined, ' ')
				joined = append(joined, nextTrimmed...)
				out = append(out, joined)
				i++
				continue
			}
		}
		out = append(out, lines[i])
	}
	return out
}

func isNonNegativeInt(s string) bool {
	_, err := parseInt(s)
	return err == nil
}

func parseSignedInt(s string) (int64, error) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < -(1<<62) || v > 1<<62 {
		return 0, fmt.Errorf("%w: signed integer", ErrParse)
	}
	return v, nil
}

// dedupRootFSEntries prefers a real block/container device on "/" over the
// redundant Debian/Ubuntu "rootfs" mount row when both are present, while keeping
// "rootfs" when it is the only entry reporting "/".
func dedupRootFSEntries(entries []server.DiskEntry) []server.DiskEntry {
	hasRealRoot := false
	hasRootfsAlias := false
	for _, e := range entries {
		if e.MountPoint != "/" {
			continue
		}
		if strings.EqualFold(e.Filesystem, "rootfs") || strings.EqualFold(e.Type, "rootfs") {
			hasRootfsAlias = true
		} else {
			hasRealRoot = true
		}
	}
	if !hasRealRoot || !hasRootfsAlias {
		return entries
	}
	filtered := make([]server.DiskEntry, 0, len(entries))
	for _, e := range entries {
		if e.MountPoint == "/" && (strings.EqualFold(e.Filesystem, "rootfs") || strings.EqualFold(e.Type, "rootfs")) {
			continue
		}
		filtered = append(filtered, e)
	}
	return filtered
}

// isPseudoFilesystem filters mounts that do not represent persistent host
// storage. The root filesystem is never filtered by mount point, even when
// it is an immutable overlay/composefs mount or legacy rootfs alias.
func isPseudoFilesystem(typ, fs, mount string) bool {
	if typ == "rootfs" && mount == "/" {
		return false
	}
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
	if mount != "/" && (fs == "udev" || fs == "tmpfs" || fs == "devtmpfs" || mount == "/dev" || mount == "/run") {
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
