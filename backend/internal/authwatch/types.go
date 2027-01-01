// Package authwatch provides agentless, read-only Linux authentication and
// login anomaly monitoring (failed login IP aggregation, accepted login IP
// baselining, new Linux user detection, brute-force guard status, and trusted
// CIDR allowlisting) without leaking raw auth log lines or failed usernames.
package authwatch

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/secposture"
)

const (
	MaxAuthWatchOutputBytes = 64 * 1024
	DefaultScanTimeout      = 10 * time.Second
	MaxTopFailedIPs         = 10
	MaxRecentLogins         = 30
	MaxPasswdUsers          = 200

	AnomalyNewLoginIP    = "auth.new_login_ip"
	AnomalyNewLinuxUser  = "auth.new_linux_user"
	AnomalyGuardDegraded = "auth.guard_degraded"

	LogSourceJournalctl = "journalctl"
	LogSourceAuthLog    = "auth.log"
	LogSourceSecure     = "secure"
	LogSourceMessages   = "messages"
	LogSourceWtmpOnly   = "wtmp_only"

	GuardEngineFail2ban = "fail2ban"
	GuardEngineCrowdSec = "crowdsec"
	GuardEngineLFD      = "lfd"
	GuardEngineNone     = "none"
)

// Sentinel errors returned by the authwatch parser and store.
var (
	ErrNotFound      = errors.New("auth watch resource not found")
	ErrInvalidInput  = errors.New("invalid auth watch input")
	ErrDuplicateCIDR = errors.New("trusted CIDR already exists")
	ErrInvalidOutput = errors.New("malformed auth watch collector output")
)

// TopFailedIP summarizes failed SSH authentication counts for one source IP.
type TopFailedIP struct {
	IP       string `json:"ip"`
	Count1h  int    `json:"count_1h"`
	Count24h int    `json:"count_24h"`
}

// AcceptedLogin records one observed successful SSH/system login event.
type AcceptedLogin struct {
	OSUser     string `json:"os_user"`
	SourceIP   string `json:"source_ip"`
	AuthMethod string `json:"auth_method,omitempty"` // "publickey" | "password" | "keyboard-interactive" | "wtmp" | "other"
	ObservedAt string `json:"observed_at,omitempty"`
	IsNewIP    bool   `json:"is_new_ip"`
	IsTrusted  bool   `json:"is_trusted"`
}

// NewLinuxUser represents a newly created or newly observed Linux user account.
type NewLinuxUser struct {
	Username string `json:"username"`
	UID      int    `json:"uid"`
	Shell    string `json:"shell,omitempty"`
	Source   string `json:"source"` // "passwd_diff" | "useradd_log"
}

// PasswdUserFact captures a non-secret /etc/passwd account entry for baseline diffing.
type PasswdUserFact struct {
	Username string `json:"username"`
	UID      int    `json:"uid"`
	Shell    string `json:"shell,omitempty"`
}

// GuardStatus describes the detected brute-force protection daemon posture.
type GuardStatus struct {
	Engine      string   `json:"engine"` // "fail2ban" | "crowdsec" | "lfd" | "none"
	Active      bool     `json:"active"`
	Restricted  bool     `json:"restricted"`
	BannedCount int      `json:"banned_count"`
	Jails       []string `json:"jails,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// AuthAnomaly describes one deterministic authentication or login anomaly.
type AuthAnomaly struct {
	Code        string `json:"code"`     // "auth.new_login_ip" | "auth.new_linux_user" | "auth.guard_degraded"
	Severity    string `json:"severity"` // "critical" | "high" | "medium"
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Subject     string `json:"subject,omitempty"`
	Remediation string `json:"remediation"`
}

// KnownLoginIP represents a baseline/acknowledged login source IP for a server.
type KnownLoginIP struct {
	ServerID    int64     `json:"server_id"`
	SourceIP    string    `json:"source_ip"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// TrustedCIDR represents a fleet-wide trusted IP/CIDR range exempt from auth.new_login_ip.
type TrustedCIDR struct {
	ID        int64     `json:"id"`
	CIDR      string    `json:"cidr"`
	Label     string    `json:"label"`
	CreatedBy *int64    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ServerAuthSnapshot mirrors one persisted server_auth_snapshots row.
type ServerAuthSnapshot struct {
	ServerID            int64            `json:"server_id"`
	LogSource           string           `json:"log_source"`
	LogSourceRestricted bool             `json:"log_source_restricted"`
	FailedLogins1h      int              `json:"failed_logins_1h"`
	FailedLogins24h     int              `json:"failed_logins_24h"`
	AcceptedLogins24h   int              `json:"accepted_logins_24h"`
	TopFailedIPs        []TopFailedIP    `json:"top_failed_ips"`
	RecentLogins        []AcceptedLogin  `json:"recent_logins"`
	NewUsersDetected    []NewLinuxUser   `json:"new_users_detected"`
	KnownPasswdUsers    []PasswdUserFact `json:"known_passwd_users"`
	GuardStatus         GuardStatus      `json:"guard_status"`
	Anomalies           []AuthAnomaly    `json:"anomalies"`
	AnomalyDetected     bool             `json:"anomaly_detected"`
	BaselineInitialized bool             `json:"baseline_initialized"`
	KnownLoginIPs       []KnownLoginIP   `json:"known_login_ips,omitempty"`
	AuditedAt           time.Time        `json:"audited_at"`
	UpdatedAt           time.Time        `json:"updated_at"`
}

// FleetAuthWatchSummary aggregates scoped fleet auth watch metrics.
type FleetAuthWatchSummary struct {
	TotalServers          int `json:"total_servers"`
	ScannedServers        int `json:"scanned_servers"`
	ServersWithAnomalies  int `json:"servers_with_anomalies"`
	TotalFailedLogins1h   int `json:"total_failed_logins_1h"`
	TotalAcceptedLogins24 int `json:"total_accepted_logins_24h"`
	ServersWithoutGuard   int `json:"servers_without_guard"`
	TrustedCIDRsCount     int `json:"trusted_cidrs_count"`
}

// FleetAuthWatchRow projects lightweight auth watch status per server.
type FleetAuthWatchRow struct {
	ServerID            int64      `json:"server_id"`
	ServerName          string     `json:"server_name"`
	Hostname            string     `json:"hostname"`
	AuthAnomalyDetected bool       `json:"auth_anomaly_detected"`
	AuthFailedLogins1h  int        `json:"auth_failed_logins_1h"`
	FailedLogins24h     int        `json:"failed_logins_24h"`
	AcceptedLogins24h   int        `json:"accepted_logins_24h"`
	LogSource           string     `json:"log_source"`
	LogSourceRestricted bool       `json:"log_source_restricted"`
	AuthGuardEngine     string     `json:"auth_guard_engine"`
	GuardActive         bool       `json:"guard_active"`
	GuardRestricted     bool       `json:"guard_restricted"`
	GuardBannedCount    int        `json:"guard_banned_count"`
	AnomaliesCount      int        `json:"anomalies_count"`
	AuthAuditedAt       *time.Time `json:"auth_audited_at"`
}

// FleetAuthWatchResponse combines fleet summary aggregates and per-server rows.
type FleetAuthWatchResponse struct {
	Summary FleetAuthWatchSummary `json:"summary"`
	Servers []FleetAuthWatchRow   `json:"servers"`
}

// ParseNormalizedIP validates raw as an IPv4/IPv6 address, unmaps IPv4-mapped
// IPv6 addresses, and rejects invalid or unspecified (0.0.0.0 / ::) addresses.
func ParseNormalizedIP(raw string) (netip.Addr, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return netip.Addr{}, "", false
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, "", false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return netip.Addr{}, "", false
	}
	return addr, addr.String(), true
}

// ValidateTrustedCIDRInput validates and canonicalizes a CIDR prefix (requiring
// an explicit /prefix length such as 100.64.0.0/10 or 203.0.113.5/32) and
// sanitizes its display label (1..120 runes).
func ValidateTrustedCIDRInput(cidr, label string) (string, string, error) {
	rawCIDR := strings.TrimSpace(cidr)
	if rawCIDR == "" || len(rawCIDR) > 64 || strings.ContainsAny(rawCIDR, " \t\r\n") || !strings.Contains(rawCIDR, "/") {
		return "", "", fmt.Errorf("%w: cidr must be a valid CIDR prefix (e.g. 100.64.0.0/10 or 203.0.113.5/32)", ErrInvalidInput)
	}
	prefix, err := netip.ParsePrefix(rawCIDR)
	if err != nil || !prefix.IsValid() {
		return "", "", fmt.Errorf("%w: invalid CIDR prefix %q", ErrInvalidInput, rawCIDR)
	}
	addr := prefix.Addr()
	if addr.Is4In6() {
		bits := prefix.Bits() - 96
		if bits < 0 || bits > 32 {
			return "", "", fmt.Errorf("%w: invalid IPv4-mapped CIDR prefix %q", ErrInvalidInput, rawCIDR)
		}
		prefix = netip.PrefixFrom(addr.Unmap(), bits)
	}
	canonical := prefix.Masked().String()

	cleanLabel := secposture.SanitizeSingleLine(label, 480)
	nRunes := utf8.RuneCountInString(cleanLabel)
	if nRunes < 1 || nRunes > 120 {
		return "", "", fmt.Errorf("%w: label must be between 1 and 120 characters", ErrInvalidInput)
	}
	return canonical, cleanLabel, nil
}
