package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxTopProcesses caps the number of processes stored and sent per alert.
	MaxTopProcesses = 5
	// MaxTopProcessCommLen caps sanitized process binary names.
	MaxTopProcessCommLen = 64
	// MaxTopProcessUserLen caps sanitized process usernames.
	MaxTopProcessUserLen = 32
	// DefaultTopProcessTimeout bounds on-demand top process capture so alerts are never delayed.
	DefaultTopProcessTimeout = 3 * time.Second
	// MaxTopProcessOutputBytes caps stdout read from a target host during process capture.
	MaxTopProcessOutputBytes = 32 * 1024
	// MinRestrictedVisibleUsagePct is the minimum summed metric percentage
	// required to retain own-user processes when /proc visibility is restricted
	// (hidepid / CageFS), preventing misleading attribution to idle processes.
	MinRestrictedVisibleUsagePct = 5.0

	procVisMarkerFull       = "SUAR_PROC_VIS=full"
	procVisMarkerRestricted = "SUAR_PROC_VIS=restricted"
	procSelfPIDPrefix       = "SUAR_SELF_PID="
)

// TopProcessCaptureResult bundles captured top processes with whether /proc
// visibility on the target host was restricted (e.g., hidepid=2 or CageFS).
type TopProcessCaptureResult struct {
	Processes  []TopProcess
	Restricted bool
}

// TopProcess is a sanitized, comm-only process entry captured when a high CPU
// or high Memory alert fires. Raw command-line arguments are NEVER collected,
// stored, logged, or transmitted.
type TopProcess struct {
	PID    int     `json:"pid"`
	User   string  `json:"user"`
	Comm   string  `json:"comm"`
	CPUPct float64 `json:"cpu_pct"`
	MemPct float64 `json:"mem_pct"`
}

// ProcessCommandRunner executes a read-only command on a target host over SSH.
type ProcessCommandRunner interface {
	Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error)
}

// ProcessCapturer collects sanitized top processes on demand when a high CPU
// or high Memory alert fires.
type ProcessCapturer interface {
	CaptureTopProcesses(ctx context.Context, serverID int64, condition string) (TopProcessCaptureResult, error)
}

// TopProcessesCommand is a read-only cross-distro POSIX command that checks
// /proc/1/stat readability (detecting hidepid=2 / CageFS without sudo or extra
// round-trips) and emits "pid user pcpu pmem comm" lines without ever reading
// cmdline or arguments. Uses procps-ng ps on Debian/Ubuntu/RHEL and falls back
// to a single-pass /proc/*/status + /proc/*/stat awk reader on Alpine/BusyBox.
const TopProcessesCommand = `[ -r /proc/1/stat ] && echo "SUAR_PROC_VIS=full" || echo "SUAR_PROC_VIS=restricted"
echo "SUAR_SELF_PID=$$"
ps -eo pid=,user=,pcpu=,pmem=,comm= 2>/dev/null || awk -v sp="$$" '
FNR==NR { split($0,a,":"); u[a[3]]=a[1]; next }
FILENAME=="/proc/meminfo" { if ($1=="MemTotal:") mt=$2+0; next }
FILENAME=="/proc/uptime" { up=$1+0; next }
FILENAME ~ /\/status$/ {
	split(FILENAME,p,"/"); pid=p[3]
	if (pid==sp) next
	if ($1=="Name:") { sub(/^Name:[ \t]+/,""); nm[pid]=$0 }
	else if ($1=="Uid:") uid[pid]=$2
	else if ($1=="VmRSS:") rss[pid]=$2+0
	next
}
FILENAME ~ /\/stat$/ {
	split(FILENAME,p,"/"); pid=p[3]
	if (pid==sp) next
	i=index($0,")"); if (i>0) {
		split(substr($0,i+2),f," ")
		tot=(f[12]+f[13])/100
		age=up-(f[20]/100)
		if (age>0) cpu[pid]=(tot*100)/age
	}
}
END {
	for (pid in nm) {
		usr=(uid[pid] in u) ? u[uid[pid]] : uid[pid]
		if (usr=="") usr="unknown"
		mem=(mt>0) ? (rss[pid]*100)/mt : 0
		printf "%s %s %.1f %.1f %s\n", pid, usr, cpu[pid]+0, mem, nm[pid]
	}
}' /etc/passwd /proc/meminfo /proc/uptime /proc/[0-9]*/status /proc/[0-9]*/stat 2>/dev/null`

// SSHProcessCapturer implements ProcessCapturer over Suar's central SSH runner.
type SSHProcessCapturer struct {
	runner ProcessCommandRunner
}

// NewSSHProcessCapturer wraps runner as a ProcessCapturer.
func NewSSHProcessCapturer(runner ProcessCommandRunner) *SSHProcessCapturer {
	return &SSHProcessCapturer{runner: runner}
}

// CaptureTopProcesses runs TopProcessesCommand on serverID and returns up to
// MaxTopProcesses sanitized entries sorted for condition (cpu_high or memory_high)
// along with whether /proc visibility was restricted.
func (c *SSHProcessCapturer) CaptureTopProcesses(ctx context.Context, serverID int64, condition string) (TopProcessCaptureResult, error) {
	if c == nil || c.runner == nil || serverID <= 0 {
		return TopProcessCaptureResult{}, nil
	}
	if condition != ConditionCPUHigh && condition != ConditionMemoryHigh {
		return TopProcessCaptureResult{}, nil
	}
	out, err := c.runner.Run(ctx, serverID, TopProcessesCommand, MaxTopProcessOutputBytes)
	if err != nil {
		return TopProcessCaptureResult{}, err
	}
	return ParseTopProcessesWithVisibility(out, condition), nil
}

// SanitizeProcessComm cleans a process binary name (comm only, never args):
// keeps only the first token / basename, strips control chars, newlines,
// backticks, and HTML-unsafe chars, and caps at MaxTopProcessCommLen runes.
func SanitizeProcessComm(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	// Take only the first whitespace-delimited token so args can never leak even
	// if a host outputs unexpected extra columns.
	if idx := strings.IndexAny(trimmed, " \t\r\n"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	// If an absolute path appears (e.g., /usr/sbin/mysqld), keep basename only.
	if strings.HasPrefix(trimmed, "/") {
		if base := path.Base(trimmed); base != "" && base != "/" && base != "." {
			trimmed = base
		}
	}
	clean := stripUnsafeProcessChars(trimmed)
	clean = truncateRunes(clean, MaxTopProcessCommLen)
	if clean == "" {
		return "unknown"
	}
	return clean
}

// SanitizeProcessUser cleans a process username, stripping control chars,
// newlines, backticks, and HTML-unsafe chars, capped at MaxTopProcessUserLen runes.
func SanitizeProcessUser(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexAny(trimmed, " \t\r\n"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	clean := stripUnsafeProcessChars(trimmed)
	clean = truncateRunes(clean, MaxTopProcessUserLen)
	if clean == "" {
		return "unknown"
	}
	return clean
}

func stripUnsafeProcessChars(raw string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		switch r {
		case '`', '<', '>', '&', '"', '\'':
			return -1
		default:
			return r
		}
	}, raw)
}

// SanitizeTopProcesses returns a defensive sanitized copy capped to MaxTopProcesses.
func SanitizeTopProcesses(procs []TopProcess, condition string) []TopProcess {
	if len(procs) == 0 {
		return nil
	}
	out := make([]TopProcess, 0, len(procs))
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		cpuPct := p.CPUPct
		if !isFinite(cpuPct) || cpuPct < 0 {
			cpuPct = 0
		}
		memPct := p.MemPct
		if !isFinite(memPct) || memPct < 0 {
			memPct = 0
		}
		out = append(out, TopProcess{
			PID:    p.PID,
			User:   SanitizeProcessUser(p.User),
			Comm:   SanitizeProcessComm(p.Comm),
			CPUPct: math.Round(cpuPct*10) / 10,
			MemPct: math.Round(memPct*10) / 10,
		})
	}
	if len(out) == 0 {
		return nil
	}
	sortTopProcesses(out, condition)
	if len(out) > MaxTopProcesses {
		out = out[:MaxTopProcesses]
	}
	return out
}

func isSelfCaptureComm(comm string) bool {
	switch strings.ToLower(comm) {
	case "ps", "sh", "awk":
		return true
	default:
		return false
	}
}

// ParseTopProcesses parses "pid user pcpu pmem comm" lines into up to
// MaxTopProcesses sanitized TopProcess entries sorted descending by CPU or Memory.
func ParseTopProcesses(raw, condition string) []TopProcess {
	return ParseTopProcessesWithVisibility(raw, condition).Processes
}

// ParseTopProcessesWithVisibility parses optional SUAR_PROC_VIS / SUAR_SELF_PID
// markers and "pid user pcpu pmem comm" lines, filtering out the capture
// subshell's own ephemeral ps/sh/awk processes. When /proc visibility is
// restricted (hidepid / CageFS) and visible own-user usage for the firing
// metric sums to < 5.0%, Processes is suppressed (nil) while Restricted stays
// true so alerts never misattribute load to idle own-user processes.
func ParseTopProcessesWithVisibility(raw, condition string) TopProcessCaptureResult {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	parsed := make([]TopProcess, 0, 16)
	var restricted bool
	var selfPID int
	var visibleMetricSum float64

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed == procVisMarkerFull {
			restricted = false
			continue
		}
		if trimmed == procVisMarkerRestricted {
			restricted = true
			continue
		}
		if strings.HasPrefix(trimmed, procSelfPIDPrefix) {
			if pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, procSelfPIDPrefix))); err == nil && pid > 0 {
				selfPID = pid
			}
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 5 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		if selfPID > 0 && pid == selfPID {
			continue
		}
		cpuPct, err := strconv.ParseFloat(fields[2], 64)
		if err != nil || !isFinite(cpuPct) || cpuPct < 0 {
			continue
		}
		memPct, err := strconv.ParseFloat(fields[3], 64)
		if err != nil || !isFinite(memPct) || memPct < 0 {
			continue
		}
		// Strictly fields[4] only: ignore any trailing tokens so arguments never leak.
		comm := SanitizeProcessComm(fields[4])
		if isSelfCaptureComm(comm) {
			continue
		}
		roundedCPU := math.Round(cpuPct*10) / 10
		roundedMem := math.Round(memPct*10) / 10
		if condition == ConditionMemoryHigh {
			visibleMetricSum += roundedMem
		} else {
			visibleMetricSum += roundedCPU
		}
		parsed = append(parsed, TopProcess{
			PID:    pid,
			User:   SanitizeProcessUser(fields[1]),
			Comm:   comm,
			CPUPct: roundedCPU,
			MemPct: roundedMem,
		})
	}
	if len(parsed) == 0 {
		return TopProcessCaptureResult{Restricted: restricted}
	}
	if restricted && visibleMetricSum < MinRestrictedVisibleUsagePct {
		return TopProcessCaptureResult{Restricted: true}
	}
	sortTopProcesses(parsed, condition)
	if len(parsed) > MaxTopProcesses {
		parsed = parsed[:MaxTopProcesses]
	}
	return TopProcessCaptureResult{
		Processes:  parsed,
		Restricted: restricted,
	}
}

func sortTopProcesses(procs []TopProcess, condition string) {
	sort.Slice(procs, func(i, j int) bool {
		a, b := procs[i], procs[j]
		if condition == ConditionMemoryHigh {
			if a.MemPct != b.MemPct {
				return a.MemPct > b.MemPct
			}
			if a.CPUPct != b.CPUPct {
				return a.CPUPct > b.CPUPct
			}
			return a.PID < b.PID
		}
		if a.CPUPct != b.CPUPct {
			return a.CPUPct > b.CPUPct
		}
		if a.MemPct != b.MemPct {
			return a.MemPct > b.MemPct
		}
		return a.PID < b.PID
	})
}

// FormatTopProcessesText formats sanitized top processes as a concise plain-text
// block for Telegram, ntfy, and plain-text SMTP notifications.
func FormatTopProcessesText(procs []TopProcess) string {
	return FormatTopProcessesBlock(procs, false)
}

// FormatTopProcessesBlock formats sanitized top processes and optional /proc
// visibility restriction context for plain-text notification channels.
func FormatTopProcessesBlock(procs []TopProcess, restricted bool) string {
	if len(procs) == 0 {
		if restricted {
			return "Top processes: unavailable (monitoring user restricted by /proc hidepid or CageFS)"
		}
		return ""
	}
	var b strings.Builder
	if restricted {
		b.WriteString("Top processes (partial — own user only):")
	} else {
		b.WriteString("Top processes:")
	}
	for _, p := range procs {
		comm := SanitizeProcessComm(p.Comm)
		user := SanitizeProcessUser(p.User)
		fmt.Fprintf(&b, "\n- %s (PID %d, %s) %.1f%% CPU / %.1f%% MEM", comm, p.PID, user, p.CPUPct, p.MemPct)
	}
	return b.String()
}

// FormatTopProcessesHTML formats sanitized top processes with HTML escaping.
func FormatTopProcessesHTML(procs []TopProcess) string {
	if len(procs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<b>Top processes:</b><ul>")
	for _, p := range procs {
		comm := html.EscapeString(SanitizeProcessComm(p.Comm))
		user := html.EscapeString(SanitizeProcessUser(p.User))
		fmt.Fprintf(&b, "<li>%s (PID %d, %s) %.1f%% CPU / %.1f%% MEM</li>", comm, p.PID, user, p.CPUPct, p.MemPct)
	}
	b.WriteString("</ul>")
	return b.String()
}

func encodeTopProcessesJSON(procs []TopProcess) ([]byte, error) {
	if len(procs) == 0 {
		return nil, nil
	}
	return json.Marshal(procs)
}

func decodeTopProcessesJSON(raw []byte) []TopProcess {
	if len(raw) == 0 {
		return nil
	}
	var procs []TopProcess
	if err := json.Unmarshal(raw, &procs); err != nil || len(procs) == 0 {
		return nil
	}
	return procs
}
