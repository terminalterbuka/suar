// Package hardening implements Suar's agentless, read-only Linux hardening
// audit collector, deterministic parser, 16-check security posture evaluator,
// canonical posture hashing, waiver management, and PostgreSQL store.
package hardening

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/secposture"
)

// Hardening check categories.
const (
	CategorySSH      = "ssh"
	CategoryAccounts = "accounts"
	CategoryFirewall = "firewall"
	CategoryKernel   = "kernel"
	CategoryMAC      = "mac"
	CategoryPatches  = "patches"
)

// CheckResult statuses.
const (
	CheckStatusPass       = "pass"
	CheckStatusFail       = "fail"
	CheckStatusRestricted = "restricted"
	CheckStatusInfo       = "info"
)

// The 16 canonical Linux hardening finding/check codes.
const (
	CodeSSHPermitRootLoginYes      = "ssh.permit_root_login_yes"
	CodeSSHPasswordAuthEnabled     = "ssh.password_auth_enabled"
	CodeSSHEmptyPasswordsAllowed   = "ssh.empty_passwords_allowed"
	CodeSSHMaxAuthTriesHigh        = "ssh.max_auth_tries_high"
	CodeSSHX11ForwardingEnabled    = "ssh.x11_forwarding_enabled"
	CodeAccountsExtraUIDZero       = "accounts.extra_uid_zero"
	CodeAccountsEmptyShadowPass    = "accounts.empty_shadow_password"
	CodeAccountsSudoNoPasswdAll    = "accounts.sudo_nopasswd_all"
	CodeFirewallInactive           = "firewall.inactive"
	CodeKernelTCPSyncookiesOff     = "kernel.tcp_syncookies_disabled"
	CodeKernelAcceptRedirectsOn    = "kernel.accept_redirects_enabled"
	CodeKernelDmesgUnrestricted    = "kernel.dmesg_unrestricted"
	CodeKernelKptrUnrestricted     = "kernel.kptr_unrestricted"
	CodeMACNotEnforcing            = "mac.not_enforcing"
	CodePatchesSecurityUpdates     = "patches.security_updates_pending"
	CodePatchesKernelRebootPending = "patches.kernel_reboot_pending"
)

// HighCapCategories are the finding categories where an open high-severity
// finding enforces the hard grade cap <= C (score <= 74).
var HighCapCategories = []string{
	CategorySSH,
	CategoryAccounts,
	CategoryFirewall,
}

var validFindingCodes = map[string]struct{}{
	CodeSSHPermitRootLoginYes:      {},
	CodeSSHPasswordAuthEnabled:     {},
	CodeSSHEmptyPasswordsAllowed:   {},
	CodeSSHMaxAuthTriesHigh:        {},
	CodeSSHX11ForwardingEnabled:    {},
	CodeAccountsExtraUIDZero:       {},
	CodeAccountsEmptyShadowPass:    {},
	CodeAccountsSudoNoPasswdAll:    {},
	CodeFirewallInactive:           {},
	CodeKernelTCPSyncookiesOff:     {},
	CodeKernelAcceptRedirectsOn:    {},
	CodeKernelDmesgUnrestricted:    {},
	CodeKernelKptrUnrestricted:     {},
	CodeMACNotEnforcing:            {},
	CodePatchesSecurityUpdates:     {},
	CodePatchesKernelRebootPending: {},
}

// Sentinel errors returned by the hardening parser and store.
var (
	ErrServerSecuritySnapshotNotFound = errors.New("server security snapshot not found")
	ErrServerNotFound                 = errors.New("server not found")
	ErrWaiverNotFound                 = errors.New("server security waiver not found")
	ErrInvalidWaiver                  = errors.New("invalid server security waiver")
	ErrMalformedCollectorOutput       = errors.New("malformed hardening collector output")
)

const (
	minWaiverReasonRunes = 3
	maxWaiverReasonRunes = 500
)

// IsValidFindingCode reports whether code belongs to the canonical 16-check
// hardening catalog.
func IsValidFindingCode(code string) bool {
	_, ok := validFindingCodes[strings.TrimSpace(code)]
	return ok
}

// ValidateWaiverInput validates and normalizes a Waiver before persistence.
func ValidateWaiverInput(w Waiver) (Waiver, error) {
	code := strings.TrimSpace(w.FindingCode)
	if !IsValidFindingCode(code) {
		return Waiver{}, fmt.Errorf("%w: unknown finding code %q", ErrInvalidWaiver, w.FindingCode)
	}
	reason := secposture.SanitizeSingleLine(w.Reason, 2000)
	nRunes := utf8.RuneCountInString(reason)
	if nRunes < minWaiverReasonRunes || nRunes > maxWaiverReasonRunes {
		return Waiver{}, fmt.Errorf("%w: reason must be between %d and %d characters", ErrInvalidWaiver, minWaiverReasonRunes, maxWaiverReasonRunes)
	}
	out := w
	out.FindingCode = code
	out.Reason = reason
	if out.ExpiresAt != nil {
		t := out.ExpiresAt.UTC()
		out.ExpiresAt = &t
	}
	return out, nil
}

// CheckResult describes the evaluation outcome of one hardening check.
type CheckResult struct {
	Code     string `json:"code"`
	Category string `json:"category"` // "ssh" | "accounts" | "firewall" | "kernel" | "mac" | "patches"
	Status   string `json:"status"`   // "pass" | "fail" | "restricted" | "info"
	Title    string `json:"title"`
	Observed string `json:"observed,omitempty"`
	Expected string `json:"expected,omitempty"`
}

// PatchExposure summarizes OS package security update counts and kernel/reboot state.
type PatchExposure struct {
	OSPretty              string     `json:"os_pretty,omitempty"`
	PackageManager        string     `json:"package_manager,omitempty"`
	RunningKernel         string     `json:"running_kernel,omitempty"`
	LatestInstalledKernel string     `json:"latest_installed_kernel,omitempty"`
	KernelMismatch        bool       `json:"kernel_mismatch"`
	RebootRequired        bool       `json:"reboot_required"`
	RebootRequiredSince   *time.Time `json:"reboot_required_since,omitempty"`
	RebootPendingDays     int        `json:"reboot_pending_days"`
	SecurityUpdates       int        `json:"security_updates"`
	TotalUpdates          int        `json:"total_updates"`
	AutoUpdates           string     `json:"auto_updates,omitempty"`
	BruteforceGuard       string     `json:"bruteforce_guard,omitempty"`
	ProcRestricted        bool       `json:"proc_restricted"`
}

// Waiver represents a server-scoped acceptance of a specific hardening finding.
type Waiver struct {
	ServerID    int64      `json:"server_id"`
	FindingCode string     `json:"finding_code"`
	Reason      string     `json:"reason"`
	CreatedBy   *int64     `json:"created_by,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// PostureFacts holds canonical, deterministic per-check outcomes used to derive
// PostureHash (foundation for Stage 3 Security Drift detection). Because every
// field is a struct field with no Go maps, JSON marshaling order is strictly fixed.
type PostureFacts struct {
	SSHPermitRootLogin       string `json:"ssh_permit_root_login"`
	SSHPasswordAuth          string `json:"ssh_password_auth"`
	SSHEmptyPasswords        string `json:"ssh_empty_passwords"`
	SSHMaxAuthTries          string `json:"ssh_max_auth_tries"`
	SSHX11Forwarding         string `json:"ssh_x11_forwarding"`
	AccountsExtraUIDZero     string `json:"accounts_extra_uid_zero"`
	AccountsEmptyShadowPass  string `json:"accounts_empty_shadow_pass"`
	AccountsSudoNoPasswdAll  string `json:"accounts_sudo_nopasswd_all"`
	FirewallState            string `json:"firewall_state"`
	KernelTCPSyncookies      string `json:"kernel_tcp_syncookies"`
	KernelAcceptRedirects    string `json:"kernel_accept_redirects"`
	KernelDmesgRestrict      string `json:"kernel_dmesg_restrict"`
	KernelKptrRestrict       string `json:"kernel_kptr_restrict"`
	MACState                 string `json:"mac_state"`
	PatchesSecurityUpdates   string `json:"patches_security_updates"`
	PatchesKernelRebootState string `json:"patches_kernel_reboot_state"`
}

// ServerSecuritySnapshot mirrors a persisted server_security_snapshots row
// along with active waivers when queried via GetServerSecuritySnapshot.
type ServerSecuritySnapshot struct {
	ServerID         int64                `json:"server_id"`
	Grade            string               `json:"grade"`
	Score            int                  `json:"score"`
	RawScore         int                  `json:"raw_score"`
	ChecksTotal      int                  `json:"checks_total"`
	ChecksPassed     int                  `json:"checks_passed"`
	ChecksFailed     int                  `json:"checks_failed"`
	ChecksRestricted int                  `json:"checks_restricted"`
	OpenCritical     int                  `json:"open_critical"`
	OpenHigh         int                  `json:"open_high"`
	Checks           []CheckResult        `json:"checks"`
	Findings         []secposture.Finding `json:"findings"`
	PatchExposure    PatchExposure        `json:"patch_exposure"`
	PostureHash      string               `json:"posture_hash"`
	PostureFacts     PostureFacts         `json:"posture_facts"`
	Waivers          []Waiver             `json:"waivers,omitempty"`
	AuditedAt        time.Time            `json:"audited_at"`
	UpdatedAt        time.Time            `json:"updated_at"`
}

// FleetSecuritySummary aggregates fleet-wide security posture metrics.
type FleetSecuritySummary struct {
	TotalServers                int            `json:"total_servers"`
	AuditedServers              int            `json:"audited_servers"`
	AverageScore                *float64       `json:"average_score"`
	GradeDistribution           map[string]int `json:"grade_distribution"`
	ServersWithOpenCritical     int            `json:"servers_with_open_critical"`
	ServersWithOpenHigh         int            `json:"servers_with_open_high"`
	TotalSecurityUpdatesPending int            `json:"total_security_updates_pending"`
	ServersRebootRequired       int            `json:"servers_reboot_required"`
}

// FleetServerSecurityRow projects lightweight security posture columns per server
// without fetching large JSONB snapshot columns.
type FleetServerSecurityRow struct {
	ServerID               int64      `json:"server_id"`
	ServerName             string     `json:"server_name"`
	Hostname               string     `json:"hostname"`
	OS                     string     `json:"os,omitempty"`
	SecurityGrade          *string    `json:"security_grade"`
	SecurityScore          *int       `json:"security_score"`
	RawScore               *int       `json:"raw_score"`
	OpenCritical           int        `json:"security_open_critical"`
	OpenHigh               int        `json:"security_open_high"`
	RestrictedChecks       int        `json:"security_restricted_checks"`
	SecurityUpdatesPending int        `json:"security_updates_pending"`
	RebootRequired         bool       `json:"reboot_required"`
	RebootRequiredSince    *time.Time `json:"reboot_required_since"`
	SecurityAuditedAt      *time.Time `json:"security_audited_at"`
}

// FleetSecurityPosture combines fleet summary aggregates and per-server rows.
type FleetSecurityPosture struct {
	Summary FleetSecuritySummary     `json:"summary"`
	Servers []FleetServerSecurityRow `json:"servers"`
}
