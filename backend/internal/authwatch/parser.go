package authwatch

import (
	"bufio"
	"bytes"
	"sort"
	"strconv"
	"strings"
	"time"

	"suar/internal/secposture"
)

type ipFailCounts struct {
	count1h  int
	count24h int
}

// ParseCollectorOutput parses the bounded stdout of AuthWatchCollectorScript
// into a deterministic ServerAuthSnapshot. It enforces the 64 KiB cap, MOTD-safe
// BEGIN/END framing, strict IP normalization, and zero mistyped-password leaks.
func ParseCollectorOutput(raw []byte, now time.Time) (ServerAuthSnapshot, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	if len(raw) > MaxAuthWatchOutputBytes {
		raw = raw[:MaxAuthWatchOutputBytes]
	}

	snap := ServerAuthSnapshot{
		LogSource:        LogSourceWtmpOnly,
		TopFailedIPs:     []TopFailedIP{},
		RecentLogins:     []AcceptedLogin{},
		NewUsersDetected: []NewLinuxUser{},
		KnownPasswdUsers: []PasswdUserFact{},
		GuardStatus: GuardStatus{
			Engine: GuardEngineNone,
		},
		Anomalies: []AuthAnomaly{},
		AuditedAt: now,
		UpdatedAt: now,
	}

	inBlock := false
	sawEnd := false
	inPasswd := false

	failByIP := make(map[string]*ipFailCounts)
	var accLogins []AcceptedLogin
	var wtmpLogins []AcceptedLogin
	passwdByUser := make(map[string]PasswdUserFact)
	useraddByUser := make(map[string]NewLinuxUser)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), MaxAuthWatchOutputBytes+1024)

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		trimmed := strings.TrimSpace(line)

		if !inBlock {
			if trimmed == "SUAR_AUTH_BEGIN" {
				inBlock = true
			}
			continue
		}

		if trimmed == "SUAR_AUTH_END" {
			sawEnd = true
			break
		}

		if trimmed == "SUAR_AUTH_PASSWD_BEGIN" {
			inPasswd = true
			continue
		}
		if trimmed == "SUAR_AUTH_PASSWD_END" {
			inPasswd = false
			continue
		}

		if inPasswd {
			parsePasswdLine(line, passwdByUser)
			continue
		}

		switch {
		case strings.HasPrefix(line, "SUAR_AUTH_LOG_SOURCE="):
			snap.LogSource = normalizeLogSource(strings.TrimPrefix(line, "SUAR_AUTH_LOG_SOURCE="))
		case strings.HasPrefix(line, "SUAR_AUTH_LOG_RESTRICTED="):
			snap.LogSourceRestricted = parseYesNo(strings.TrimPrefix(line, "SUAR_AUTH_LOG_RESTRICTED="))
		case strings.HasPrefix(line, "SUAR_AUTH_FAIL\t"):
			parseFailLine(line, failByIP)
		case strings.HasPrefix(line, "SUAR_AUTH_ACC\t"):
			if entry, ok := parseAcceptedLine(line); ok {
				accLogins = append(accLogins, entry)
			}
		case strings.HasPrefix(line, "SUAR_AUTH_WTMP\t"):
			if entry, ok := parseWtmpLine(line); ok {
				wtmpLogins = append(wtmpLogins, entry)
			}
		case strings.HasPrefix(line, "SUAR_AUTH_USERADD\t"):
			parseUseraddLine(line, useraddByUser)
		case strings.HasPrefix(line, "SUAR_AUTH_GUARD_ENGINE="):
			snap.GuardStatus.Engine = normalizeGuardEngine(strings.TrimPrefix(line, "SUAR_AUTH_GUARD_ENGINE="))
		case strings.HasPrefix(line, "SUAR_AUTH_GUARD_ACTIVE="):
			snap.GuardStatus.Active = parseYesNo(strings.TrimPrefix(line, "SUAR_AUTH_GUARD_ACTIVE="))
		case strings.HasPrefix(line, "SUAR_AUTH_GUARD_RESTRICTED="):
			snap.GuardStatus.Restricted = parseYesNo(strings.TrimPrefix(line, "SUAR_AUTH_GUARD_RESTRICTED="))
		case strings.HasPrefix(line, "SUAR_AUTH_GUARD_BANNED="):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "SUAR_AUTH_GUARD_BANNED="))); err == nil && n > 0 {
				snap.GuardStatus.BannedCount = n
			}
		case strings.HasPrefix(line, "SUAR_AUTH_GUARD_JAILS="):
			snap.GuardStatus.Jails = parseGuardJails(strings.TrimPrefix(line, "SUAR_AUTH_GUARD_JAILS="))
		case strings.HasPrefix(line, "SUAR_AUTH_GUARD_NOTE="):
			snap.GuardStatus.Note = secposture.SanitizeSingleLine(strings.TrimPrefix(line, "SUAR_AUTH_GUARD_NOTE="), 256)
		}
	}

	if err := scanner.Err(); err != nil {
		return ServerAuthSnapshot{}, ErrInvalidOutput
	}
	if !inBlock || !sawEnd {
		return ServerAuthSnapshot{}, ErrInvalidOutput
	}

	// Failed login counters: honor log_source_restricted explicitly.
	if snap.LogSourceRestricted {
		snap.FailedLogins1h = 0
		snap.FailedLogins24h = 0
		snap.TopFailedIPs = []TopFailedIP{}
	} else {
		topIPs := make([]TopFailedIP, 0, len(failByIP))
		for ip, counts := range failByIP {
			snap.FailedLogins1h += counts.count1h
			snap.FailedLogins24h += counts.count24h
			topIPs = append(topIPs, TopFailedIP{
				IP:       ip,
				Count1h:  counts.count1h,
				Count24h: counts.count24h,
			})
		}
		sort.Slice(topIPs, func(i, j int) bool {
			if topIPs[i].Count1h != topIPs[j].Count1h {
				return topIPs[i].Count1h > topIPs[j].Count1h
			}
			if topIPs[i].Count24h != topIPs[j].Count24h {
				return topIPs[i].Count24h > topIPs[j].Count24h
			}
			return topIPs[i].IP < topIPs[j].IP
		})
		if len(topIPs) > MaxTopFailedIPs {
			topIPs = topIPs[:MaxTopFailedIPs]
		}
		snap.TopFailedIPs = topIPs
	}

	// Merge accepted logins (newest-first) + wtmp fallback, deduplicating identical user+IP.
	snap.RecentLogins = mergeRecentLogins(accLogins, wtmpLogins)
	if len(accLogins) > 0 {
		snap.AcceptedLogins24h = len(accLogins)
	} else {
		snap.AcceptedLogins24h = len(snap.RecentLogins)
	}

	// Deterministic /etc/passwd baseline list.
	if len(passwdByUser) > 0 {
		users := make([]PasswdUserFact, 0, len(passwdByUser))
		for _, u := range passwdByUser {
			users = append(users, u)
		}
		sort.Slice(users, func(i, j int) bool {
			return users[i].Username < users[j].Username
		})
		if len(users) > MaxPasswdUsers {
			users = users[:MaxPasswdUsers]
		}
		snap.KnownPasswdUsers = users
	}

	// Preserve raw useradd_log observations for EvaluateAnomalies.
	if len(useraddByUser) > 0 {
		ua := make([]NewLinuxUser, 0, len(useraddByUser))
		for _, u := range useraddByUser {
			if pf, ok := passwdByUser[u.Username]; ok && pf.Shell != "" {
				u.Shell = pf.Shell
			}
			ua = append(ua, u)
		}
		sort.Slice(ua, func(i, j int) bool {
			return ua[i].Username < ua[j].Username
		})
		snap.NewUsersDetected = ua
	}

	return snap, nil
}

func parseYesNo(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	return v == "yes" || v == "true" || v == "1"
}

func normalizeLogSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case LogSourceJournalctl:
		return LogSourceJournalctl
	case LogSourceAuthLog:
		return LogSourceAuthLog
	case LogSourceSecure:
		return LogSourceSecure
	case LogSourceMessages:
		return LogSourceMessages
	case LogSourceWtmpOnly:
		return LogSourceWtmpOnly
	default:
		return LogSourceWtmpOnly
	}
}

func normalizeGuardEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case GuardEngineFail2ban:
		return GuardEngineFail2ban
	case GuardEngineCrowdSec:
		return GuardEngineCrowdSec
	case GuardEngineLFD:
		return GuardEngineLFD
	default:
		return GuardEngineNone
	}
}

func normalizeAuthMethod(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "publickey":
		return "publickey"
	case "password":
		return "password"
	case "keyboard-interactive", "keyboard-interactive/pam":
		return "keyboard-interactive"
	case "wtmp":
		return "wtmp"
	default:
		return "other"
	}
}

func parseFailLine(line string, failByIP map[string]*ipFailCounts) {
	// Format: SUAR_AUTH_FAIL\t<bucket>\t<kind>\t<ip>
	// Never reads or stores any username or raw log text.
	parts := strings.Split(line, "\t")
	if len(parts) < 4 {
		return
	}
	bucket := strings.TrimSpace(parts[1])
	_, normIP, ok := ParseNormalizedIP(parts[3])
	if !ok {
		return
	}
	c := failByIP[normIP]
	if c == nil {
		c = &ipFailCounts{}
		failByIP[normIP] = c
	}
	if bucket == "1h" {
		c.count1h++
	}
	c.count24h++
}

func parseAcceptedLine(line string) (AcceptedLogin, bool) {
	// Format: SUAR_AUTH_ACC\t<ts_token>\t<user>\t<method>\t<ip>
	parts := strings.Split(line, "\t")
	if len(parts) < 5 {
		return AcceptedLogin{}, false
	}
	user := sanitizeUsername(parts[2])
	if user == "" {
		return AcceptedLogin{}, false
	}
	_, normIP, ok := ParseNormalizedIP(parts[4])
	if !ok {
		return AcceptedLogin{}, false
	}
	return AcceptedLogin{
		OSUser:     user,
		SourceIP:   normIP,
		AuthMethod: normalizeAuthMethod(parts[3]),
		ObservedAt: normalizeObservedTimestamp(parts[1]),
	}, true
}

func parseWtmpLine(line string) (AcceptedLogin, bool) {
	// Format: SUAR_AUTH_WTMP\t<user>\t<ip>\t<ts_token>
	parts := strings.Split(line, "\t")
	if len(parts) < 4 {
		return AcceptedLogin{}, false
	}
	user := sanitizeUsername(parts[1])
	if user == "" || user == "reboot" || user == "shutdown" || user == "wtmp" || user == "btmp" {
		return AcceptedLogin{}, false
	}
	_, normIP, ok := ParseNormalizedIP(parts[2])
	if !ok {
		return AcceptedLogin{}, false
	}
	return AcceptedLogin{
		OSUser:     user,
		SourceIP:   normIP,
		AuthMethod: "wtmp",
		ObservedAt: normalizeObservedTimestamp(parts[3]),
	}, true
}

func parsePasswdLine(line string, out map[string]PasswdUserFact) {
	parts := strings.Split(line, "\t")
	if len(parts) < 2 {
		return
	}
	user := sanitizeUsername(parts[0])
	if user == "" {
		return
	}
	uid, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || uid < 0 {
		return
	}
	shell := ""
	if len(parts) >= 3 {
		shell = secposture.SanitizeSingleLine(parts[2], 128)
	}
	out[user] = PasswdUserFact{
		Username: user,
		UID:      uid,
		Shell:    shell,
	}
}

func parseUseraddLine(line string, out map[string]NewLinuxUser) {
	parts := strings.Split(line, "\t")
	if len(parts) < 3 {
		return
	}
	user := sanitizeUsername(parts[1])
	if user == "" {
		return
	}
	uid, err := strconv.Atoi(strings.TrimSpace(parts[2]))
	if err != nil || uid < 0 {
		return
	}
	out[user] = NewLinuxUser{
		Username: user,
		UID:      uid,
		Source:   "useradd_log",
	}
}

func parseGuardJails(raw string) []string {
	clean := secposture.SanitizeSingleLine(raw, 512)
	if clean == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var jails []string
	for _, part := range strings.Split(clean, ",") {
		j := strings.TrimSpace(part)
		if j == "" || len(j) > 64 {
			continue
		}
		if _, dup := seen[j]; dup {
			continue
		}
		seen[j] = struct{}{}
		jails = append(jails, j)
	}
	sort.Strings(jails)
	if len(jails) > 32 {
		jails = jails[:32]
	}
	return jails
}

func sanitizeUsername(raw string) string {
	clean := secposture.SanitizeSingleLine(raw, 64)
	if clean == "" || strings.ContainsAny(clean, " \t") {
		return ""
	}
	return clean
}

func normalizeObservedTimestamp(raw string) string {
	s := secposture.SanitizeSingleLine(raw, 64)
	if s == "" {
		return ""
	}
	// Unix epoch seconds (optionally with fractional part from journalctl -o short-unix).
	epochPart := s
	if dot := strings.IndexByte(epochPart, '.'); dot > 0 {
		epochPart = epochPart[:dot]
	}
	if sec, err := strconv.ParseInt(epochPart, 10, 64); err == nil && sec > 1_000_000_000 && sec < 10_000_000_000 {
		return time.Unix(sec, 0).UTC().Format(time.RFC3339)
	}
	// ISO-8601 RFC3339 timestamp.
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return s
}

func mergeRecentLogins(acc []AcceptedLogin, wtmp []AcceptedLogin) []AcceptedLogin {
	seen := make(map[string]struct{})
	merged := make([]AcceptedLogin, 0, MaxRecentLogins)

	// accLogins come in chronological order from log tail; iterate newest-first.
	for i := len(acc) - 1; i >= 0; i-- {
		key := acc[i].OSUser + "\x00" + acc[i].SourceIP
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, acc[i])
		if len(merged) >= MaxRecentLogins {
			return merged
		}
	}

	// wtmp output from `last` is already newest-first.
	for _, entry := range wtmp {
		key := entry.OSUser + "\x00" + entry.SourceIP
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, entry)
		if len(merged) >= MaxRecentLogins {
			return merged
		}
	}

	return merged
}
