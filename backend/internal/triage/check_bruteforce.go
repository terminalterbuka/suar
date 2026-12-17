package triage

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	bruteforceRestrictedHint = "Add the SSH user to the adm or systemd-journal group to inspect SSH authentication logs."

	bruteforceWarnFailures = 20
	bruteforceCritFailures = 100
	bruteforceWarnSynRecv  = 10
	bruteforceCritSynRecv  = 50
)

const (
	cmdAuthLogFallback = `sh -c 'for f in /var/log/auth.log /var/log/secure; do [ -e "$f" ] || continue; [ -r "$f" ] || { echo "Permission denied: $f" >&2; exit 13; }; tail -n 2000 "$f"; exit 0; done; echo "No auth log file found" >&2; exit 2' 2>&1`
	cmdFail2BanStatus  = `fail2ban-client status sshd 2>&1`
	cmdConnProbe       = `ss -Htan 2>/dev/null || cat /proc/net/tcp /proc/net/tcp6 2>/dev/null`
)

var (
	reAuthFromIP      = regexp.MustCompile(`(?i)\bfrom\s+\[?([0-9a-fA-F:.]+)\]?(?:\s+port\b|\s|$)`)
	reAuthRhostIP     = regexp.MustCompile(`(?i)\brhost=([0-9a-fA-F:.]+)`)
	reAuthUserAddrIP  = regexp.MustCompile(`(?i)authenticating user\s+\S+\s+([0-9a-fA-F:.]+)\s+port\b`)
	reSyslogTimestamp = regexp.MustCompile(`^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+`)
)

// IPCount summarizes event or connection volume for one remote IP.
type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

// BruteforceCheck inspects SSH authentication failures, optional fail2ban state,
// and TCP SYN-RECV / per-IP connection floods.
type BruteforceCheck struct{}

// NewBruteforceCheck returns a Check inspecting SSH brute-force and connection floods.
func NewBruteforceCheck() *BruteforceCheck {
	return &BruteforceCheck{}
}

func (c *BruteforceCheck) Descriptor() CheckDescriptor {
	return CheckDescriptor{
		ID:          CheckBruteforce,
		Label:       "SSH Brute-Force & Connection Floods",
		Description: "Analyzes SSH authentication failures, fail2ban bans (if installed), and abnormal SYN-RECV or per-IP TCP connections.",
	}
}

func (c *BruteforceCheck) Run(ctx context.Context, runner CommandRunner, input CheckInput) (CheckResult, error) {
	started := time.Now()
	now := input.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	windowHours := clampWindowHours(input.WindowHours)

	authStats, err := probeSSHAuthLogs(ctx, runner, now, windowHours)
	if err != nil {
		return CheckResult{}, err
	}

	f2bInfo, err := probeFail2Ban(ctx, runner)
	if err != nil {
		return CheckResult{}, err
	}

	connStats, err := probeTCPConnections(ctx, runner)
	if err != nil {
		return CheckResult{}, err
	}

	status := StatusClean
	hint := ""
	switch {
	case authStats.failedAttempts >= bruteforceCritFailures || connStats.synRecvCount >= bruteforceCritSynRecv:
		status = StatusCritical
	case authStats.failedAttempts >= bruteforceWarnFailures || connStats.synRecvCount >= bruteforceWarnSynRecv:
		status = StatusWarning
	case authStats.restricted:
		status = StatusRestricted
		hint = bruteforceRestrictedHint
	}

	summary := buildBruteforceSummary(status, windowHours, authStats, connStats, f2bInfo)

	details := map[string]any{
		"authLog": map[string]any{
			"source":         authStats.source,
			"readable":       !authStats.restricted && authStats.available,
			"restricted":     authStats.restricted,
			"failedAttempts": authStats.failedAttempts,
			"uniqueIPs":      len(authStats.ipCounts),
			"topSourceIPs":   topIPCounts(authStats.ipCounts, 10),
		},
		"connections": map[string]any{
			"synRecvCount":        connStats.synRecvCount,
			"totalRemoteSockets":  connStats.totalSockets,
			"maxConnectionsPerIP": connStats.maxPerIP,
			"topRemoteIPs":        topIPCounts(connStats.ipCounts, 10),
		},
		"fail2ban": f2bInfo,
	}

	return CheckResult{
		CheckID:       CheckBruteforce,
		Label:         c.Descriptor().Label,
		Status:        status,
		Summary:       summary,
		Details:       details,
		Hint:          hint,
		FindingsCount: authStats.failedAttempts + connStats.synRecvCount,
		WindowHours:   windowHours,
		DurationMS:    time.Since(started).Milliseconds(),
	}, nil
}

type authLogStats struct {
	source         string
	available      bool
	restricted     bool
	failedAttempts int
	ipCounts       map[string]int
}

func probeSSHAuthLogs(ctx context.Context, runner CommandRunner, now time.Time, windowHours int) (authLogStats, error) {
	journalCmd := fmt.Sprintf(
		`journalctl -u ssh -u sshd -u dropbear --since "%d hours ago" --no-pager -n 2000 --output=short-iso 2>&1`,
		windowHours,
	)
	jRes, err := runner.Run(ctx, journalCmd, defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return authLogStats{}, err
	}

	jCombined := strings.TrimSpace(jRes.Stdout + "\n" + jRes.Stderr)
	jRestricted := isKernelLogRestricted(jCombined)
	if jRes.ExitCode == 0 && !isJournalctlUnavailable(jCombined) {
		attempts, ips := parseSSHAuthLines(jRes.Stdout, now, windowHours, false)
		return authLogStats{
			source:         "journalctl",
			available:      true,
			failedAttempts: attempts,
			ipCounts:       ips,
		}, nil
	}

	fRes, err := runner.Run(ctx, cmdAuthLogFallback, defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return authLogStats{}, err
	}
	fCombined := strings.TrimSpace(fRes.Stdout + "\n" + fRes.Stderr)
	if fRes.ExitCode != 0 {
		restricted := jRestricted ||
			fRes.ExitCode == 13 ||
			strings.Contains(strings.ToLower(fCombined), "permission denied")
		return authLogStats{
			source:     "auth_log",
			available:  false,
			restricted: restricted,
			ipCounts:   map[string]int{},
		}, nil
	}

	attempts, ips := parseSSHAuthLines(fRes.Stdout, now, windowHours, true)
	return authLogStats{
		source:         "auth_log",
		available:      true,
		failedAttempts: attempts,
		ipCounts:       ips,
	}, nil
}

func parseSSHAuthLines(raw string, now time.Time, windowHours int, filterByTimestamp bool) (int, map[string]int) {
	ipCounts := make(map[string]int)
	attempts := 0
	windowStart := now.Add(-time.Duration(windowHours) * time.Hour)
	windowEnd := now.Add(5 * time.Minute)

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "-- ") {
			continue
		}
		if filterByTimestamp {
			ts, ok := parseLogLineTimestamp(trimmed, now)
			if !ok || ts.Before(windowStart) || ts.After(windowEnd) {
				continue
			}
		}
		if !isSSHAuthFailureLine(trimmed) {
			continue
		}
		attempts++
		if ip := extractAuthSourceIP(trimmed); ip != "" {
			ipCounts[ip]++
		}
	}
	return attempts, ipCounts
}

func parseLogLineTimestamp(line string, now time.Time) (time.Time, bool) {
	fields := strings.Fields(line)
	if len(fields) > 0 {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05.000000-0700"} {
			if ts, err := time.Parse(layout, fields[0]); err == nil {
				return ts, true
			}
		}
	}
	if m := reSyslogTimestamp.FindStringSubmatch(line); m != nil {
		tsText := collapseSpaces(m[1])
		ts, err := time.ParseInLocation("Jan 2 15:04:05 2006", fmt.Sprintf("%s %d", tsText, now.Year()), now.Location())
		if err == nil {
			if ts.After(now.Add(24 * time.Hour)) {
				ts = ts.AddDate(-1, 0, 0)
			}
			return ts, true
		}
	}
	return time.Time{}, false
}

func isSSHAuthFailureLine(line string) bool {
	lower := strings.ToLower(line)
	for _, marker := range []string{
		"failed password for",
		"failed publickey for",
		"failed none for",
		"invalid user ",
		"authentication failure",
		"did not receive identification string from",
		"bad protocol version identification",
		"connection closed by authenticating user",
		"disconnected from authenticating user",
		"too many authentication failures",
		"maximum authentication attempts exceeded",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func extractAuthSourceIP(line string) string {
	for _, re := range []*regexp.Regexp{reAuthFromIP, reAuthRhostIP, reAuthUserAddrIP} {
		if m := re.FindStringSubmatch(line); len(m) > 1 {
			if parsed := net.ParseIP(strings.TrimSpace(m[1])); parsed != nil {
				return parsed.String()
			}
		}
	}
	return ""
}

func probeFail2Ban(ctx context.Context, runner CommandRunner) (map[string]any, error) {
	res, err := runner.Run(ctx, cmdFail2BanStatus, defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return nil, err
	}
	combined := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if res.ExitCode != 0 || (!strings.Contains(combined, "Currently banned") && !strings.Contains(combined, "Total banned")) {
		return map[string]any{"available": false}, nil
	}

	currentlyBanned := 0
	totalBanned := 0
	bannedIPs := []string{}

	for _, line := range strings.Split(res.Stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.Contains(trimmed, "Currently banned:"):
			parts := strings.SplitN(trimmed, "Currently banned:", 2)
			if len(parts) == 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
					currentlyBanned = n
				}
			}
		case strings.Contains(trimmed, "Total banned:"):
			parts := strings.SplitN(trimmed, "Total banned:", 2)
			if len(parts) == 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
					totalBanned = n
				}
			}
		case strings.Contains(trimmed, "Banned IP list:"):
			parts := strings.SplitN(trimmed, "Banned IP list:", 2)
			if len(parts) == 2 {
				for _, tok := range strings.Fields(parts[1]) {
					if parsed := net.ParseIP(tok); parsed != nil {
						bannedIPs = append(bannedIPs, parsed.String())
						if len(bannedIPs) >= 25 {
							break
						}
					}
				}
			}
		}
	}

	return map[string]any{
		"available":       true,
		"jail":            "sshd",
		"currentlyBanned": currentlyBanned,
		"totalBanned":     totalBanned,
		"bannedIPs":       bannedIPs,
	}, nil
}

type tcpConnStats struct {
	synRecvCount int
	totalSockets int
	maxPerIP     int
	ipCounts     map[string]int
}

func probeTCPConnections(ctx context.Context, runner CommandRunner) (tcpConnStats, error) {
	res, err := runner.Run(ctx, cmdConnProbe, defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return tcpConnStats{}, err
	}
	stats := parseTCPConnections(res.Stdout)
	return stats, nil
}

func parseTCPConnections(raw string) tcpConnStats {
	stats := tcpConnStats{
		ipCounts: make(map[string]int),
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "sl ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 4 && strings.HasSuffix(fields[0], ":") && strings.Contains(fields[1], ":") && strings.Contains(fields[2], ":") {
			// /proc/net/tcp or /proc/net/tcp6 format: sl local rem st ...
			stateHex := strings.ToUpper(fields[3])
			if stateHex == "03" {
				stats.synRecvCount++
			}
			if ip := decodeProcNetIP(fields[2]); ip != "" && !isIgnoredRemoteIP(ip) {
				stats.totalSockets++
				stats.ipCounts[ip]++
				if stats.ipCounts[ip] > stats.maxPerIP {
					stats.maxPerIP = stats.ipCounts[ip]
				}
			}
			continue
		}
		// ss -Htan format: STATE RECV-Q SEND-Q LOCAL_ADDR:PORT PEER_ADDR:PORT
		if len(fields) >= 5 {
			state := strings.ToUpper(fields[0])
			if state == "SYN-RECV" || state == "SYN_RECV" {
				stats.synRecvCount++
			}
			if ip := parseSocketHost(fields[4]); ip != "" && !isIgnoredRemoteIP(ip) {
				stats.totalSockets++
				stats.ipCounts[ip]++
				if stats.ipCounts[ip] > stats.maxPerIP {
					stats.maxPerIP = stats.ipCounts[ip]
				}
			}
		}
	}
	return stats
}

func parseSocketHost(addrPort string) string {
	idx := strings.LastIndex(addrPort, ":")
	if idx <= 0 {
		return ""
	}
	host := strings.TrimSpace(addrPort[:idx])
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if zone := strings.Index(host, "%"); zone >= 0 {
		host = host[:zone]
	}
	if host == "*" || host == "0.0.0.0" || host == "::" {
		return ""
	}
	parsed := net.ParseIP(host)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func decodeProcNetIP(hexAddrPort string) string {
	parts := strings.SplitN(hexAddrPort, ":", 2)
	if len(parts) != 2 {
		return ""
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	switch len(raw) {
	case 4:
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, binary.BigEndian.Uint32(raw))
		return ip.String()
	case 16:
		ip := make(net.IP, 16)
		for i := 0; i < 16; i += 4 {
			binary.LittleEndian.PutUint32(ip[i:i+4], binary.BigEndian.Uint32(raw[i:i+4]))
		}
		return ip.String()
	default:
		return ""
	}
}

func isIgnoredRemoteIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsUnspecified()
}

func topIPCounts(counts map[string]int, limit int) []IPCount {
	if len(counts) == 0 {
		return []IPCount{}
	}
	items := make([]IPCount, 0, len(counts))
	for ip, cnt := range counts {
		items = append(items, IPCount{IP: ip, Count: cnt})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].IP < items[j].IP
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

func buildBruteforceSummary(status CheckStatus, windowHours int, authStats authLogStats, connStats tcpConnStats, f2b map[string]any) string {
	if status == StatusRestricted {
		return "SSH authentication logs are restricted by host permissions"
	}
	parts := []string{
		fmt.Sprintf("%d failed SSH login(s) in %dh", authStats.failedAttempts, windowHours),
		fmt.Sprintf("%d SYN-RECV socket(s)", connStats.synRecvCount),
	}
	if avail, _ := f2b["available"].(bool); avail {
		if cur, ok := f2b["currentlyBanned"].(int); ok {
			parts = append(parts, fmt.Sprintf("%d fail2ban banned IP(s)", cur))
		}
	}
	return strings.Join(parts, "; ")
}
