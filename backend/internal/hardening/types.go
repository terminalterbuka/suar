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
	CategorySSH         = "ssh"
	CategoryAccounts    = "accounts"
	CategoryFirewall    = "firewall"
	CategoryKernel      = "kernel"
	CategoryMAC         = "mac"
	CategoryPatches     = "patches"
	CategoryPersistence = "persistence"
)

// Key classification statuses in ssh_known_keys / fleet authorized_keys map.
const (
	KeyStatusTrusted      = "trusted"
	KeyStatusRevoked      = "revoked"
	KeyStatusUnclassified = "unclassified"
)

// Persistence watch item kinds.
const (
	PersistenceKindPreload = "preload"
	PersistenceKindCron    = "cron"
	PersistenceKindSystemd = "systemd"
	PersistenceKindStartup = "startup"
)

// Persistence drift change types.
const (
	DriftChangeAdded    = "added"
	DriftChangeModified = "modified"
	DriftChangeRemoved  = "removed"
)

// Baseline acceptance scopes for AcceptServerSecurityBaseline.
const (
	BaselineScopeAll         = "all"
	BaselineScopePosture     = "posture"
	BaselineScopePersistence = "persistence"
)

// Per-server collector safety caps.
const (
	MaxAuthorizedKeysPerServer   = 200
	MaxPersistenceItemsPerServer = 150
	MaxLoginUsersTracked         = 100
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
	CodeSSHRevokedAuthorizedKey    = "ssh.revoked_authorized_key_present"
	CodePersistenceLDPreload       = "persistence.ld_so_preload_present"
)

// HighCapCategories are the finding categories where an open high-severity
// finding enforces the hard grade cap <= C (score <= 74).
var HighCapCategories = []string{
	CategorySSH,
	CategoryAccounts,
	CategoryFirewall,
	CategoryPersistence,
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
	CodeSSHRevokedAuthorizedKey:    {},
	CodePersistenceLDPreload:       {},
}

// Sentinel errors returned by the hardening parser and store.
var (
	ErrServerSecuritySnapshotNotFound = errors.New("server security snapshot not found")
	ErrServerNotFound                 = errors.New("server not found")
	ErrWaiverNotFound                 = errors.New("server security waiver not found")
	ErrInvalidWaiver                  = errors.New("invalid server security waiver")
	ErrMalformedCollectorOutput       = errors.New("malformed hardening collector output")
	ErrInvalidBaselineScope           = errors.New("invalid security baseline scope")
	ErrInvalidKnownKey                = errors.New("invalid ssh known key")
	ErrKnownKeyNotFound               = errors.New("ssh known key not found")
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

// ValidateBaselineScope validates and normalizes a baseline acceptance scope.
func ValidateBaselineScope(scope string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "" {
		return BaselineScopeAll, nil
	}
	switch s {
	case BaselineScopeAll, BaselineScopePosture, BaselineScopePersistence:
		return s, nil
	default:
		return "", fmt.Errorf("%w: must be one of all, posture, persistence", ErrInvalidBaselineScope)
	}
}

// ValidateKnownSSHKeyInput validates and normalizes a KnownSSHKey before persistence.
func ValidateKnownSSHKeyInput(k KnownSSHKey) (KnownSSHKey, error) {
	fp := strings.TrimSpace(k.FingerprintSHA256)
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) < 16 || len(fp) > 128 || strings.ContainsAny(fp, " \t\r\n") {
		return KnownSSHKey{}, fmt.Errorf("%w: fingerprint_sha256 must be a valid SHA256:... string", ErrInvalidKnownKey)
	}
	label := secposture.SanitizeSingleLine(k.Label, 480)
	labelRunes := utf8.RuneCountInString(label)
	if labelRunes < 1 || labelRunes > 120 {
		return KnownSSHKey{}, fmt.Errorf("%w: label must be between 1 and 120 characters", ErrInvalidKnownKey)
	}
	owner := secposture.SanitizeSingleLine(k.Owner, 480)
	if utf8.RuneCountInString(owner) > 120 {
		return KnownSSHKey{}, fmt.Errorf("%w: owner must be at most 120 characters", ErrInvalidKnownKey)
	}
	status := strings.ToLower(strings.TrimSpace(k.Status))
	if status != KeyStatusTrusted && status != KeyStatusRevoked {
		return KnownSSHKey{}, fmt.Errorf("%w: status must be trusted or revoked", ErrInvalidKnownKey)
	}
	notes := secposture.SanitizeSingleLine(k.Notes, 2000)
	if utf8.RuneCountInString(notes) > 500 {
		return KnownSSHKey{}, fmt.Errorf("%w: notes must be at most 500 characters", ErrInvalidKnownKey)
	}
	out := k
	out.FingerprintSHA256 = fp
	out.Label = label
	out.Owner = owner
	out.Status = status
	out.Notes = notes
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

// AuthorizedKeyEntry represents one parsed SSH public key observed in an
// authorized_keys file (never raw key blobs or private key material).
type AuthorizedKeyEntry struct {
	ServerID          int64      `json:"server_id,omitempty"`
	OSUser            string     `json:"os_user"`
	SourcePath        string     `json:"source_path"`
	FingerprintSHA256 string     `json:"fingerprint_sha256"`
	KeyType           string     `json:"key_type"`
	KeyBits           int        `json:"key_bits"`
	IsWeak            bool       `json:"is_weak"`
	Comment           string     `json:"comment,omitempty"`
	OptionsFlags      string     `json:"options_flags,omitempty"`
	Status            string     `json:"status,omitempty"` // "trusted" | "revoked" | "unclassified"
	Label             string     `json:"label,omitempty"`
	Owner             string     `json:"owner,omitempty"`
	FirstSeenAt       *time.Time `json:"first_seen_at,omitempty"`
	LastSeenAt        *time.Time `json:"last_seen_at,omitempty"`
}

// PersistenceItem represents one tracked Linux persistence artifact.
type PersistenceItem struct {
	Kind        string `json:"kind"` // "preload" | "cron" | "systemd" | "startup"
	Path        string `json:"path"`
	Owner       string `json:"owner,omitempty"`
	SHA256      string `json:"sha256"`
	ExecSummary string `json:"exec_summary,omitempty"`
}

// PostureDriftEntry describes one security posture regression or critical change
// relative to the accepted baseline.
type PostureDriftEntry struct {
	Field    string `json:"field"`
	Previous string `json:"previous"`
	Current  string `json:"current"`
	Severity string `json:"severity"` // "critical" | "high" | "medium" | "low"
}

// PersistenceDriftEntry describes one persistence surface change relative to baseline.
type PersistenceDriftEntry struct {
	Kind           string `json:"kind"`
	Path           string `json:"path"`
	Change         string `json:"change"` // "added" | "modified" | "removed"
	PreviousSHA256 string `json:"previous_sha256,omitempty"`
	CurrentSHA256  string `json:"current_sha256,omitempty"`
	Severity       string `json:"severity"` // "critical" | "high" | "info"
}

// KnownSSHKey represents a fleet-wide classified SSH public key in ssh_known_keys.
type KnownSSHKey struct {
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	Label             string    `json:"label"`
	Owner             string    `json:"owner,omitempty"`
	Status            string    `json:"status"` // "trusted" | "revoked"
	Notes             string    `json:"notes,omitempty"`
	UpdatedBy         *int64    `json:"updated_by,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// FleetAuthorizedKeyLocation describes one (server, os_user, source_path) placement
// of an SSH public key across the fleet.
type FleetAuthorizedKeyLocation struct {
	ServerID     int64     `json:"server_id"`
	ServerName   string    `json:"server_name"`
	OSUser       string    `json:"os_user"`
	SourcePath   string    `json:"source_path"`
	Comment      string    `json:"comment,omitempty"`
	OptionsFlags string    `json:"options_flags,omitempty"`
	FirstSeenAt  time.Time `json:"first_seen_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
}

// FleetAuthorizedKey aggregates all placements of a unique SSH public key fingerprint.
type FleetAuthorizedKey struct {
	FingerprintSHA256 string                       `json:"fingerprint_sha256"`
	Status            string                       `json:"status"` // "trusted" | "revoked" | "unclassified"
	Label             string                       `json:"label,omitempty"`
	Owner             string                       `json:"owner,omitempty"`
	Notes             string                       `json:"notes,omitempty"`
	KeyType           string                       `json:"key_type"`
	KeyBits           int                          `json:"key_bits"`
	IsWeak            bool                         `json:"is_weak"`
	ServerCount       int                          `json:"server_count"`
	HasRootAccess     bool                         `json:"has_root_access"`
	Locations         []FleetAuthorizedKeyLocation `json:"locations"`
}

// FleetAuthorizedKeysSummary summarizes scoped fleet authorized_keys metrics.
type FleetAuthorizedKeysSummary struct {
	TotalUniqueKeys   int `json:"total_unique_keys"`
	UnclassifiedCount int `json:"unclassified_count"`
	RevokedCount      int `json:"revoked_count"`
	RootAccessCount   int `json:"root_access_count"`
	WeakCount         int `json:"weak_count"`
}

// FleetAuthorizedKeysFilter controls scoping and filtering for ListFleetAuthorizedKeys.
type FleetAuthorizedKeysFilter struct {
	AllowedServerIDs []int64 // nil = all servers, non-nil empty slice = 0 results
	Status           string  // "" | "trusted" | "revoked" | "unclassified"
	RootOnly         bool
	WeakOnly         bool
	Query            string
}

// FleetAuthorizedKeysResponse is the API/store response for the fleet authorized_keys map.
type FleetAuthorizedKeysResponse struct {
	Summary FleetAuthorizedKeysSummary `json:"summary"`
	Keys    []FleetAuthorizedKey       `json:"keys"`
}

// PostureFacts holds canonical, deterministic per-check outcomes used to derive
// PostureHash and detect Posture Drift. Because every field is a struct field
// with no Go maps, JSON marshaling order is strictly fixed.
type PostureFacts struct {
	SSHPermitRootLogin       string   `json:"ssh_permit_root_login"`
	SSHPasswordAuth          string   `json:"ssh_password_auth"`
	SSHEmptyPasswords        string   `json:"ssh_empty_passwords"`
	SSHMaxAuthTries          string   `json:"ssh_max_auth_tries"`
	SSHX11Forwarding         string   `json:"ssh_x11_forwarding"`
	AccountsExtraUIDZero     string   `json:"accounts_extra_uid_zero"`
	AccountsEmptyShadowPass  string   `json:"accounts_empty_shadow_pass"`
	AccountsSudoNoPasswdAll  string   `json:"accounts_sudo_nopasswd_all"`
	FirewallState            string   `json:"firewall_state"`
	KernelTCPSyncookies      string   `json:"kernel_tcp_syncookies"`
	KernelAcceptRedirects    string   `json:"kernel_accept_redirects"`
	KernelDmesgRestrict      string   `json:"kernel_dmesg_restrict"`
	KernelKptrRestrict       string   `json:"kernel_kptr_restrict"`
	MACState                 string   `json:"mac_state"`
	PatchesSecurityUpdates   string   `json:"patches_security_updates"`
	PatchesKernelRebootState string   `json:"patches_kernel_reboot_state"`
	SSHDConfigHash           string   `json:"sshd_config_hash,omitempty"`
	SudoersHash              string   `json:"sudoers_hash,omitempty"`
	LoginUsers               []string `json:"login_users,omitempty"`
	ListeningPorts           []string `json:"listening_ports,omitempty"`
	RootKeyFingerprints      []string `json:"root_key_fingerprints,omitempty"`
	RevokedKeyFingerprints   []string `json:"revoked_key_fingerprints,omitempty"`
}

// ServerSecuritySnapshot mirrors a persisted server_security_snapshots row
// along with active waivers, authorized keys, and drift/persistence state.
type ServerSecuritySnapshot struct {
	ServerID                 int64                   `json:"server_id"`
	Grade                    string                  `json:"grade"`
	Score                    int                     `json:"score"`
	RawScore                 int                     `json:"raw_score"`
	ChecksTotal              int                     `json:"checks_total"`
	ChecksPassed             int                     `json:"checks_passed"`
	ChecksFailed             int                     `json:"checks_failed"`
	ChecksRestricted         int                     `json:"checks_restricted"`
	OpenCritical             int                     `json:"open_critical"`
	OpenHigh                 int                     `json:"open_high"`
	Checks                   []CheckResult           `json:"checks"`
	Findings                 []secposture.Finding    `json:"findings"`
	PatchExposure            PatchExposure           `json:"patch_exposure"`
	PostureHash              string                  `json:"posture_hash"`
	PostureFacts             PostureFacts            `json:"posture_facts"`
	BaselineHash             string                  `json:"baseline_hash"`
	BaselineFacts            PostureFacts            `json:"baseline_facts"`
	DriftDetected            bool                    `json:"drift_detected"`
	DriftSummary             []PostureDriftEntry     `json:"drift_summary"`
	PersistenceItems         []PersistenceItem       `json:"persistence_items"`
	PersistenceBaseline      []PersistenceItem       `json:"persistence_baseline"`
	PersistenceDriftDetected bool                    `json:"persistence_drift_detected"`
	PersistenceDriftSummary  []PersistenceDriftEntry `json:"persistence_drift_summary"`
	PersistenceRestricted    bool                    `json:"persistence_restricted"`
	PersistenceTruncated     bool                    `json:"persistence_truncated,omitempty"`
	AuthorizedKeys           []AuthorizedKeyEntry    `json:"authorized_keys"`
	AuthorizedKeysRestricted bool                    `json:"authorized_keys_restricted"`
	AuthorizedKeysTruncated  bool                    `json:"authorized_keys_truncated,omitempty"`
	Waivers                  []Waiver                `json:"waivers,omitempty"`
	AuditedAt                time.Time               `json:"audited_at"`
	UpdatedAt                time.Time               `json:"updated_at"`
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
	ServersWithSecurityDrift    int            `json:"servers_with_security_drift"`
	ServersWithPersistenceDrift int            `json:"servers_with_persistence_drift"`
	UnclassifiedAuthorizedKeys  int            `json:"unclassified_authorized_keys"`
	RevokedKeysPresent          int            `json:"revoked_keys_present"`
}

// FleetServerSecurityRow projects lightweight security posture columns per server
// without fetching large JSONB snapshot columns.
type FleetServerSecurityRow struct {
	ServerID                 int64      `json:"server_id"`
	ServerName               string     `json:"server_name"`
	Hostname                 string     `json:"hostname"`
	OS                       string     `json:"os,omitempty"`
	SecurityGrade            *string    `json:"security_grade"`
	SecurityScore            *int       `json:"security_score"`
	RawScore                 *int       `json:"raw_score"`
	OpenCritical             int        `json:"security_open_critical"`
	OpenHigh                 int        `json:"security_open_high"`
	RestrictedChecks         int        `json:"security_restricted_checks"`
	SecurityUpdatesPending   int        `json:"security_updates_pending"`
	RebootRequired           bool       `json:"reboot_required"`
	RebootRequiredSince      *time.Time `json:"reboot_required_since"`
	SecurityAuditedAt        *time.Time `json:"security_audited_at"`
	SecurityDriftDetected    bool       `json:"security_drift_detected"`
	SecurityPersistenceDrift bool       `json:"security_persistence_drift"`
	AuthorizedKeysCount      int        `json:"authorized_keys_count"`
}

// FleetSecurityPosture combines fleet summary aggregates and per-server rows.
type FleetSecurityPosture struct {
	Summary FleetSecuritySummary     `json:"summary"`
	Servers []FleetServerSecurityRow `json:"servers"`
}
