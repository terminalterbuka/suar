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
)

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
	CaptureTopProcesses(ctx context.Context, serverID int64, condition string) ([]TopProcess, error)
}

// TopProcessesCommand is a read-only cross-distro POSIX command that emits
// "pid user pcpu pmem comm" lines without ever reading cmdline or arguments.
// It uses procps-ng ps on Debian/Ubuntu/RHEL and falls back to a single-pass
// /proc/*/status + /proc/*/stat awk reader on Alpine/BusyBox.
const TopProcessesCommand = `ps -eo pid=,user=,pcpu=,pmem=,comm= 2>/dev/null || awk '
FNR==NR { split($0,a,":"); u[a[3]]=a[1]; next }
FILENAME=="/proc/meminfo" { if ($1=="MemTotal:") mt=$2+0; next }
FILENAME=="/proc/uptime" { up=$1+0; next }
FILENAME ~ /\/status$/ {
	split(FILENAME,p,"/"); pid=p[3]
	if ($1=="Name:") { sub(/^Name:[ \t]+/,""); nm[pid]=$0 }
	else if ($1=="Uid:") uid[pid]=$2
	else if ($1=="VmRSS:") rss[pid]=$2+0
	next
}
FILENAME ~ /\/stat$/ {
	split(FILENAME,p,"/"); pid=p[3]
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
// MaxTopProcesses sanitized entries sorted for condition (cpu_high or memory_high).
func (c *SSHProcessCapturer) CaptureTopProcesses(ctx context.Context, serverID int64, condition string) ([]TopProcess, error) {
	if c == nil || c.runner == nil || serverID <= 0 {
		return nil, nil
	}
	if condition != ConditionCPUHigh && condition != ConditionMemoryHigh {
		return nil, nil
	}
	out, err := c.runner.Run(ctx, serverID, TopProcessesCommand, MaxTopProcessOutputBytes)
	if err != nil {
		return nil, err
	}
	return ParseTopProcesses(out, condition), nil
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

// ParseTopProcesses parses "pid user pcpu pmem comm" lines into up to
// MaxTopProcesses sanitized TopProcess entries sorted descending by CPU or Memory.
func ParseTopProcesses(raw, condition string) []TopProcess {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	parsed := make([]TopProcess, 0, 16)
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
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
		parsed = append(parsed, TopProcess{
			PID:    pid,
			User:   SanitizeProcessUser(fields[1]),
			Comm:   SanitizeProcessComm(fields[4]),
			CPUPct: math.Round(cpuPct*10) / 10,
			MemPct: math.Round(memPct*10) / 10,
		})
	}
	if len(parsed) == 0 {
		return nil
	}
	sortTopProcesses(parsed, condition)
	if len(parsed) > MaxTopProcesses {
		parsed = parsed[:MaxTopProcesses]
	}
	return parsed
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
	if len(procs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Top processes:")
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
