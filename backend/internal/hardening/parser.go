package hardening

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"suar/internal/secposture"
)

const (
	// MaxCollectorOutputBytes caps raw collector stdout processed by the parser
	// to prevent memory exhaustion from noisy or misbehaving targets.
	MaxCollectorOutputBytes = 128 * 1024

	collectorBeginMarker = "SUAR_SEC_BEGIN"
	collectorEndMarker   = "SUAR_SEC_END"

	authKeysBeginMarker = "SUAR_SEC_AUTHKEYS_BEGIN"
	authKeysEndMarker   = "SUAR_SEC_AUTHKEYS_END"
	persistBeginMarker  = "SUAR_SEC_PERSIST_BEGIN"
	persistEndMarker    = "SUAR_SEC_PERSIST_END"

	maxObservedBytes = 128
	maxOSPrettyBytes = 128
	maxKernelBytes   = 96
)

// RawTelemetry stores sanitized key/value readings extracted between
// SUAR_SEC_BEGIN and SUAR_SEC_END.
type RawTelemetry struct {
	OSPretty           string
	ProcRestricted     string
	SSHPermitRoot      string
	SSHPasswordAuth    string
	SSHEmptyPasswords  string
	SSHMaxAuthTries    string
	SSHX11Forwarding   string
	ExtraUID0Count     string
	ExtraUID0Users     string
	ShadowEmpty        string
	SudoNoPasswdAll    string
	Firewall           string
	SysctlSyncookies   string
	SysctlRedirects    string
	SysctlDmesg        string
	SysctlKptr         string
	MAC                string
	RunningKernel      string
	LatestKernel       string
	RebootRequired     string
	PkgManager         string
	SecurityUpdates    string
	TotalUpdates       string
	AutoUpdates        string
	BruteforceGuard    string
	SSHDConfigHash     string
	SudoersHash        string
	LoginUsers         string
	AuthKeysLines      []string
	AuthKeysTruncated  string
	AuthKeysRestricted string
	PersistLines       []string
	PersistTruncated   string
	PersistRestricted  string
}

// EvaluateOptions supplies server context, clock, active waivers, known SSH keys,
// listening ports, and optional fallback update/reboot metadata from monitoring snapshots.
type EvaluateOptions struct {
	ServerID                int64
	Now                     time.Time
	Waivers                 []Waiver
	KnownKeys               map[string]KnownSSHKey
	ListeningPorts          []string
	RebootRequiredSince     *time.Time
	FallbackSecurityUpdates *int
	FallbackTotalUpdates    *int
	FallbackRebootRequired  *bool
	FallbackPackageManager  *string
}

// ParseCollectorOutput parses framed collector stdout, ignoring MOTD banners
// before SUAR_SEC_BEGIN and trailing output after SUAR_SEC_END, while capping
// input at MaxCollectorOutputBytes.
func ParseCollectorOutput(raw string) (RawTelemetry, error) {
	if len(raw) > MaxCollectorOutputBytes {
		raw = raw[:MaxCollectorOutputBytes]
	}

	var (
		t          RawTelemetry
		inBlock    bool
		found      bool
		inAuthKeys bool
		inPersist  bool
	)

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		rawLine := strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(rawLine)
		if !inBlock {
			if trimmed == collectorBeginMarker {
				inBlock = true
				found = true
			}
			continue
		}
		if trimmed == collectorEndMarker {
			break
		}
		if inAuthKeys {
			if trimmed == authKeysEndMarker {
				inAuthKeys = false
				continue
			}
			if trimmed != "" && len(t.AuthKeysLines) < MaxAuthorizedKeysPerServer+10 {
				t.AuthKeysLines = append(t.AuthKeysLines, rawLine)
			}
			continue
		}
		if inPersist {
			if trimmed == persistEndMarker {
				inPersist = false
				continue
			}
			if trimmed != "" && len(t.PersistLines) < MaxPersistenceItemsPerServer+10 {
				t.PersistLines = append(t.PersistLines, rawLine)
			}
			continue
		}
		if trimmed == authKeysBeginMarker {
			inAuthKeys = true
			continue
		}
		if trimmed == persistBeginMarker {
			inPersist = true
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := trimmed[eq+1:]

		switch key {
		case "SUAR_SEC_OS_PRETTY":
			t.OSPretty = secposture.SanitizeSingleLine(val, maxOSPrettyBytes)
		case "SUAR_SEC_PROC_RESTRICTED":
			t.ProcRestricted = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SSH_PERMIT_ROOT":
			t.SSHPermitRoot = strings.ToLower(secposture.SanitizeSingleLine(val, 32))
		case "SUAR_SEC_SSH_PASSWORD_AUTH":
			t.SSHPasswordAuth = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SSH_EMPTY_PASSWORDS":
			t.SSHEmptyPasswords = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SSH_MAX_AUTH_TRIES":
			t.SSHMaxAuthTries = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SSH_X11_FORWARDING":
			t.SSHX11Forwarding = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_EXTRA_UID0_COUNT":
			t.ExtraUID0Count = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_EXTRA_UID0_USERS":
			t.ExtraUID0Users = secposture.SanitizeSingleLine(val, maxObservedBytes)
		case "SUAR_SEC_SHADOW_EMPTY":
			t.ShadowEmpty = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SUDO_NOPASSWD_ALL":
			t.SudoNoPasswdAll = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_FIREWALL":
			t.Firewall = strings.ToLower(secposture.SanitizeSingleLine(val, 32))
		case "SUAR_SEC_SYSCTL_SYNCOOKIES":
			t.SysctlSyncookies = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS":
			t.SysctlRedirects = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SYSCTL_DMESG_RESTRICT":
			t.SysctlDmesg = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_SYSCTL_KPTR_RESTRICT":
			t.SysctlKptr = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_MAC":
			t.MAC = strings.ToLower(secposture.SanitizeSingleLine(val, 32))
		case "SUAR_SEC_RUNNING_KERNEL":
			t.RunningKernel = secposture.SanitizeSingleLine(val, maxKernelBytes)
		case "SUAR_SEC_LATEST_KERNEL":
			t.LatestKernel = secposture.SanitizeSingleLine(val, maxKernelBytes)
		case "SUAR_SEC_REBOOT_REQUIRED":
			t.RebootRequired = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_PKG_MANAGER":
			t.PkgManager = strings.ToLower(secposture.SanitizeSingleLine(val, 24))
		case "SUAR_SEC_SECURITY_UPDATES":
			t.SecurityUpdates = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_TOTAL_UPDATES":
			t.TotalUpdates = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_AUTO_UPDATES":
			t.AutoUpdates = strings.ToLower(secposture.SanitizeSingleLine(val, 48))
		case "SUAR_SEC_BRUTEFORCE_GUARD":
			t.BruteforceGuard = strings.ToLower(secposture.SanitizeSingleLine(val, 32))
		case "SUAR_SEC_SSHD_CONFIG_HASH":
			t.SSHDConfigHash = strings.ToLower(secposture.SanitizeSingleLine(val, 64))
		case "SUAR_SEC_SUDOERS_HASH":
			t.SudoersHash = strings.ToLower(secposture.SanitizeSingleLine(val, 64))
		case "SUAR_SEC_LOGIN_USERS":
			t.LoginUsers = secposture.SanitizeSingleLine(val, 2048)
		case "SUAR_SEC_AUTHKEYS_TRUNCATED":
			t.AuthKeysTruncated = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_AUTHKEYS_RESTRICTED":
			t.AuthKeysRestricted = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_PERSIST_TRUNCATED":
			t.PersistTruncated = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		case "SUAR_SEC_PERSIST_RESTRICTED":
			t.PersistRestricted = strings.ToLower(secposture.SanitizeSingleLine(val, 16))
		}
	}

	if !found {
		return RawTelemetry{}, fmt.Errorf("%w: missing %s marker", ErrMalformedCollectorOutput, collectorBeginMarker)
	}
	return t, nil
}

// ActiveWaivedCodeSet returns the set of finding codes covered by non-expired waivers at now.
func ActiveWaivedCodeSet(waivers []Waiver, now time.Time) map[string]struct{} {
	nowUTC := now.UTC()
	out := make(map[string]struct{}, len(waivers))
	for _, w := range waivers {
		if w.ExpiresAt != nil && !w.ExpiresAt.UTC().After(nowUTC) {
			continue
		}
		code := strings.TrimSpace(w.FindingCode)
		if code != "" {
			out[code] = struct{}{}
		}
	}
	return out
}

// CanonicalPostureHash computes the deterministic SHA-256 hex digest of facts.
func CanonicalPostureHash(facts PostureFacts) (string, error) {
	raw, err := json.Marshal(facts)
	if err != nil {
		return "", fmt.Errorf("marshal canonical posture facts: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// EvaluateOutput parses raw collector stdout and evaluates all 16 hardening checks.
func EvaluateOutput(stdout string, opts EvaluateOptions) (ServerSecuritySnapshot, error) {
	raw, err := ParseCollectorOutput(stdout)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}
	return Evaluate(raw, opts)
}

// Evaluate converts parsed RawTelemetry into a scored ServerSecuritySnapshot
// containing all 16 hardening checks, patch exposure, canonical posture hash,
// raw_score (pre-waiver), and effective score/grade (post-waiver).
func Evaluate(t RawTelemetry, opts EvaluateOptions) (ServerSecuritySnapshot, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	checks := make([]CheckResult, 0, 16)
	rawFindings := make([]secposture.Finding, 0)
	var facts PostureFacts

	addFinding := func(f secposture.Finding) {
		f.Status = secposture.FindingStatusOpen
		rawFindings = append(rawFindings, f)
	}

	// 1. ssh.permit_root_login_yes (high)
	switch t.SSHPermitRoot {
	case "", "restricted":
		checks = append(checks, CheckResult{
			Code: CodeSSHPermitRootLoginYes, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH root password login disabled", Observed: "restricted", Expected: "no / prohibit-password",
		})
		facts.SSHPermitRootLogin = CheckStatusRestricted
	case "no", "prohibit-password", "without-password", "forced-commands-only":
		checks = append(checks, CheckResult{
			Code: CodeSSHPermitRootLoginYes, Category: CategorySSH, Status: CheckStatusPass,
			Title: "SSH root password login disabled", Observed: t.SSHPermitRoot, Expected: "no / prohibit-password",
		})
		facts.SSHPermitRootLogin = CheckStatusPass
	case "yes":
		checks = append(checks, CheckResult{
			Code: CodeSSHPermitRootLoginYes, Category: CategorySSH, Status: CheckStatusFail,
			Title: "SSH root password login disabled", Observed: "yes", Expected: "no / prohibit-password",
		})
		facts.SSHPermitRootLogin = CheckStatusFail
		addFinding(secposture.Finding{
			Code:        CodeSSHPermitRootLoginYes,
			Category:    CategorySSH,
			Severity:    secposture.SeverityHigh,
			Title:       "SSH PermitRootLogin is enabled",
			Detail:      "OpenSSH allows direct root login with password authentication (PermitRootLogin yes).",
			Remediation: "Set PermitRootLogin no (or prohibit-password) in /etc/ssh/sshd_config and reload sshd.",
		})
	default:
		checks = append(checks, CheckResult{
			Code: CodeSSHPermitRootLoginYes, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH root password login disabled", Observed: t.SSHPermitRoot, Expected: "no / prohibit-password",
		})
		facts.SSHPermitRootLogin = CheckStatusRestricted
	}

	// 2. ssh.password_auth_enabled (medium)
	switch t.SSHPasswordAuth {
	case "", "restricted":
		checks = append(checks, CheckResult{
			Code: CodeSSHPasswordAuthEnabled, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH password authentication disabled", Observed: "restricted", Expected: "no",
		})
		facts.SSHPasswordAuth = CheckStatusRestricted
	case "no":
		checks = append(checks, CheckResult{
			Code: CodeSSHPasswordAuthEnabled, Category: CategorySSH, Status: CheckStatusPass,
			Title: "SSH password authentication disabled", Observed: "no", Expected: "no",
		})
		facts.SSHPasswordAuth = CheckStatusPass
	case "yes":
		checks = append(checks, CheckResult{
			Code: CodeSSHPasswordAuthEnabled, Category: CategorySSH, Status: CheckStatusFail,
			Title: "SSH password authentication disabled", Observed: "yes", Expected: "no",
		})
		facts.SSHPasswordAuth = CheckStatusFail
		addFinding(secposture.Finding{
			Code:        CodeSSHPasswordAuthEnabled,
			Category:    CategorySSH,
			Severity:    secposture.SeverityMedium,
			Title:       "SSH password authentication enabled",
			Detail:      "OpenSSH accepts password-based logins (PasswordAuthentication yes).",
			Remediation: "Deploy SSH keys for all operators, set PasswordAuthentication no in /etc/ssh/sshd_config, and reload sshd.",
		})
	default:
		checks = append(checks, CheckResult{
			Code: CodeSSHPasswordAuthEnabled, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH password authentication disabled", Observed: t.SSHPasswordAuth, Expected: "no",
		})
		facts.SSHPasswordAuth = CheckStatusRestricted
	}

	// 3. ssh.empty_passwords_allowed (critical)
	switch t.SSHEmptyPasswords {
	case "", "restricted":
		checks = append(checks, CheckResult{
			Code: CodeSSHEmptyPasswordsAllowed, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH empty passwords disallowed", Observed: "restricted", Expected: "no",
		})
		facts.SSHEmptyPasswords = CheckStatusRestricted
	case "no":
		checks = append(checks, CheckResult{
			Code: CodeSSHEmptyPasswordsAllowed, Category: CategorySSH, Status: CheckStatusPass,
			Title: "SSH empty passwords disallowed", Observed: "no", Expected: "no",
		})
		facts.SSHEmptyPasswords = CheckStatusPass
	case "yes":
		checks = append(checks, CheckResult{
			Code: CodeSSHEmptyPasswordsAllowed, Category: CategorySSH, Status: CheckStatusFail,
			Title: "SSH empty passwords disallowed", Observed: "yes", Expected: "no",
		})
		facts.SSHEmptyPasswords = CheckStatusFail
		addFinding(secposture.Finding{
			Code:        CodeSSHEmptyPasswordsAllowed,
			Category:    CategorySSH,
			Severity:    secposture.SeverityCritical,
			Title:       "SSH permits empty passwords",
			Detail:      "OpenSSH has PermitEmptyPasswords yes configured.",
			Remediation: "Set PermitEmptyPasswords no in /etc/ssh/sshd_config and reload sshd immediately.",
		})
	default:
		checks = append(checks, CheckResult{
			Code: CodeSSHEmptyPasswordsAllowed, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH empty passwords disallowed", Observed: t.SSHEmptyPasswords, Expected: "no",
		})
		facts.SSHEmptyPasswords = CheckStatusRestricted
	}

	// 4. ssh.max_auth_tries_high (low)
	if n, ok := parseNonNegInt(t.SSHMaxAuthTries); ok {
		if n <= 6 {
			checks = append(checks, CheckResult{
				Code: CodeSSHMaxAuthTriesHigh, Category: CategorySSH, Status: CheckStatusPass,
				Title: "SSH MaxAuthTries bounded", Observed: strconv.Itoa(n), Expected: "<= 6",
			})
			facts.SSHMaxAuthTries = CheckStatusPass
		} else {
			checks = append(checks, CheckResult{
				Code: CodeSSHMaxAuthTriesHigh, Category: CategorySSH, Status: CheckStatusFail,
				Title: "SSH MaxAuthTries bounded", Observed: strconv.Itoa(n), Expected: "<= 6",
			})
			facts.SSHMaxAuthTries = CheckStatusFail
			addFinding(secposture.Finding{
				Code:        CodeSSHMaxAuthTriesHigh,
				Category:    CategorySSH,
				Severity:    secposture.SeverityLow,
				Title:       "SSH MaxAuthTries is set too high",
				Detail:      fmt.Sprintf("OpenSSH MaxAuthTries is %d (recommended <= 6).", n),
				Remediation: "Set MaxAuthTries 4 (or <= 6) in /etc/ssh/sshd_config and reload sshd.",
			})
		}
	} else {
		checks = append(checks, CheckResult{
			Code: CodeSSHMaxAuthTriesHigh, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH MaxAuthTries bounded", Observed: orDefault(t.SSHMaxAuthTries, "restricted"), Expected: "<= 6",
		})
		facts.SSHMaxAuthTries = CheckStatusRestricted
	}

	// 5. ssh.x11_forwarding_enabled (low)
	switch t.SSHX11Forwarding {
	case "", "restricted":
		checks = append(checks, CheckResult{
			Code: CodeSSHX11ForwardingEnabled, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH X11 forwarding disabled", Observed: "restricted", Expected: "no",
		})
		facts.SSHX11Forwarding = CheckStatusRestricted
	case "no":
		checks = append(checks, CheckResult{
			Code: CodeSSHX11ForwardingEnabled, Category: CategorySSH, Status: CheckStatusPass,
			Title: "SSH X11 forwarding disabled", Observed: "no", Expected: "no",
		})
		facts.SSHX11Forwarding = CheckStatusPass
	case "yes":
		checks = append(checks, CheckResult{
			Code: CodeSSHX11ForwardingEnabled, Category: CategorySSH, Status: CheckStatusFail,
			Title: "SSH X11 forwarding disabled", Observed: "yes", Expected: "no",
		})
		facts.SSHX11Forwarding = CheckStatusFail
		addFinding(secposture.Finding{
			Code:        CodeSSHX11ForwardingEnabled,
			Category:    CategorySSH,
			Severity:    secposture.SeverityLow,
			Title:       "SSH X11 forwarding enabled",
			Detail:      "OpenSSH permits X11Forwarding yes on this server.",
			Remediation: "Set X11Forwarding no in /etc/ssh/sshd_config unless X11 tunneling is explicitly required.",
		})
	default:
		checks = append(checks, CheckResult{
			Code: CodeSSHX11ForwardingEnabled, Category: CategorySSH, Status: CheckStatusRestricted,
			Title: "SSH X11 forwarding disabled", Observed: t.SSHX11Forwarding, Expected: "no",
		})
		facts.SSHX11Forwarding = CheckStatusRestricted
	}

	// 6. accounts.extra_uid_zero (critical)
	if cnt, ok := parseNonNegInt(t.ExtraUID0Count); ok {
		if cnt == 0 {
			checks = append(checks, CheckResult{
				Code: CodeAccountsExtraUIDZero, Category: CategoryAccounts, Status: CheckStatusPass,
				Title: "No non-root UID 0 accounts", Observed: "0", Expected: "0",
			})
			facts.AccountsExtraUIDZero = CheckStatusPass
		} else {
			obs := strconv.Itoa(cnt)
			detail := fmt.Sprintf("Detected %d non-root account(s) with UID 0.", cnt)
			if t.ExtraUID0Users != "" {
				obs = fmt.Sprintf("%d (%s)", cnt, t.ExtraUID0Users)
				detail = fmt.Sprintf("Detected %d non-root account(s) with UID 0: %s.", cnt, t.ExtraUID0Users)
			}
			checks = append(checks, CheckResult{
				Code: CodeAccountsExtraUIDZero, Category: CategoryAccounts, Status: CheckStatusFail,
				Title: "No non-root UID 0 accounts", Observed: secposture.SanitizeSingleLine(obs, maxObservedBytes), Expected: "0",
			})
			facts.AccountsExtraUIDZero = CheckStatusFail
			addFinding(secposture.Finding{
				Code:        CodeAccountsExtraUIDZero,
				Category:    CategoryAccounts,
				Severity:    secposture.SeverityCritical,
				Title:       "Extra UID 0 accounts detected",
				Detail:      secposture.SanitizeSingleLine(detail, 256),
				Remediation: "Audit /etc/passwd and remove or reassign UID 0 from all non-root accounts.",
			})
		}
	} else {
		checks = append(checks, CheckResult{
			Code: CodeAccountsExtraUIDZero, Category: CategoryAccounts, Status: CheckStatusRestricted,
			Title: "No non-root UID 0 accounts", Observed: "restricted", Expected: "0",
		})
		facts.AccountsExtraUIDZero = CheckStatusRestricted
	}

	// 7. accounts.empty_shadow_password (critical; restricted = 0 penalty)
	if cnt, ok := parseNonNegInt(t.ShadowEmpty); ok {
		if cnt == 0 {
			checks = append(checks, CheckResult{
				Code: CodeAccountsEmptyShadowPass, Category: CategoryAccounts, Status: CheckStatusPass,
				Title: "No empty password hashes in /etc/shadow", Observed: "0", Expected: "0",
			})
			facts.AccountsEmptyShadowPass = CheckStatusPass
		} else {
			checks = append(checks, CheckResult{
				Code: CodeAccountsEmptyShadowPass, Category: CategoryAccounts, Status: CheckStatusFail,
				Title: "No empty password hashes in /etc/shadow", Observed: strconv.Itoa(cnt), Expected: "0",
			})
			facts.AccountsEmptyShadowPass = CheckStatusFail
			addFinding(secposture.Finding{
				Code:        CodeAccountsEmptyShadowPass,
				Category:    CategoryAccounts,
				Severity:    secposture.SeverityCritical,
				Title:       "Accounts with empty password in /etc/shadow",
				Detail:      fmt.Sprintf("Found %d account(s) with an empty password field in /etc/shadow.", cnt),
				Remediation: "Lock unused accounts (passwd -l <user>) or assign strong passwords immediately.",
			})
		}
	} else {
		checks = append(checks, CheckResult{
			Code: CodeAccountsEmptyShadowPass, Category: CategoryAccounts, Status: CheckStatusRestricted,
			Title: "No empty password hashes in /etc/shadow", Observed: "restricted", Expected: "0",
		})
		facts.AccountsEmptyShadowPass = CheckStatusRestricted
	}

	// 8. accounts.sudo_nopasswd_all (high; restricted = 0 penalty)
	switch t.SudoNoPasswdAll {
	case "no":
		checks = append(checks, CheckResult{
			Code: CodeAccountsSudoNoPasswdAll, Category: CategoryAccounts, Status: CheckStatusPass,
			Title: "No unrestricted NOPASSWD ALL sudoers rules", Observed: "no", Expected: "no",
		})
		facts.AccountsSudoNoPasswdAll = CheckStatusPass
	case "yes":
		checks = append(checks, CheckResult{
			Code: CodeAccountsSudoNoPasswdAll, Category: CategoryAccounts, Status: CheckStatusFail,
			Title: "No unrestricted NOPASSWD ALL sudoers rules", Observed: "yes", Expected: "no",
		})
		facts.AccountsSudoNoPasswdAll = CheckStatusFail
		addFinding(secposture.Finding{
			Code:        CodeAccountsSudoNoPasswdAll,
			Category:    CategoryAccounts,
			Severity:    secposture.SeverityHigh,
			Title:       "Unrestricted NOPASSWD ALL sudo rule detected",
			Detail:      "Detected an active sudoers rule granting NOPASSWD with ALL commands.",
			Remediation: "Restrict sudoers NOPASSWD rules to explicit read-only binaries or require authentication.",
		})
	default:
		checks = append(checks, CheckResult{
			Code: CodeAccountsSudoNoPasswdAll, Category: CategoryAccounts, Status: CheckStatusRestricted,
			Title: "No unrestricted NOPASSWD ALL sudoers rules", Observed: "restricted", Expected: "no",
		})
		facts.AccountsSudoNoPasswdAll = CheckStatusRestricted
	}

	// 9. firewall.inactive (high; pass on active:ufw/firewalld/nftables/iptables/csf; restricted = 0 penalty)
	switch {
	case strings.HasPrefix(t.Firewall, "active:"):
		checks = append(checks, CheckResult{
			Code: CodeFirewallInactive, Category: CategoryFirewall, Status: CheckStatusPass,
			Title: "Host firewall active", Observed: t.Firewall, Expected: "active",
		})
		facts.FirewallState = t.Firewall
	case t.Firewall == "inactive":
		checks = append(checks, CheckResult{
			Code: CodeFirewallInactive, Category: CategoryFirewall, Status: CheckStatusFail,
			Title: "Host firewall active", Observed: "inactive", Expected: "active",
		})
		facts.FirewallState = "inactive"
		addFinding(secposture.Finding{
			Code:        CodeFirewallInactive,
			Category:    CategoryFirewall,
			Severity:    secposture.SeverityHigh,
			Title:       "Host firewall is inactive",
			Detail:      "No active host firewall (ufw, firewalld, nftables, iptables, or csf) was detected.",
			Remediation: "Enable and configure a host firewall with default-deny inbound rules (e.g. ufw enable or firewalld).",
		})
	default:
		checks = append(checks, CheckResult{
			Code: CodeFirewallInactive, Category: CategoryFirewall, Status: CheckStatusRestricted,
			Title: "Host firewall active", Observed: "restricted", Expected: "active",
		})
		facts.FirewallState = CheckStatusRestricted
	}

	// 10. kernel.tcp_syncookies_disabled (medium)
	checks, facts.KernelTCPSyncookies = evalSysctlCheck(
		checks, &rawFindings,
		CodeKernelTCPSyncookiesOff, secposture.SeverityMedium,
		"TCP SYN cookies enabled", t.SysctlSyncookies, "1",
		func(v string) bool { return v == "1" },
		"TCP SYN cookies disabled",
		"net.ipv4.tcp_syncookies is not set to 1.",
		"Set net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/99-hardening.conf and apply with sysctl --system.",
	)

	// 11. kernel.accept_redirects_enabled (low)
	checks, facts.KernelAcceptRedirects = evalSysctlCheck(
		checks, &rawFindings,
		CodeKernelAcceptRedirectsOn, secposture.SeverityLow,
		"ICMP redirects ignored", t.SysctlRedirects, "0",
		func(v string) bool { return v == "0" },
		"ICMP redirects accepted",
		"net.ipv4.conf.all.accept_redirects is not set to 0.",
		"Set net.ipv4.conf.all.accept_redirects = 0 in /etc/sysctl.d/99-hardening.conf and apply with sysctl --system.",
	)

	// 12. kernel.dmesg_unrestricted (low)
	checks, facts.KernelDmesgRestrict = evalSysctlCheck(
		checks, &rawFindings,
		CodeKernelDmesgUnrestricted, secposture.SeverityLow,
		"Kernel dmesg restricted", t.SysctlDmesg, "1",
		func(v string) bool { return v == "1" },
		"Kernel dmesg readable by unprivileged users",
		"kernel.dmesg_restrict is not set to 1.",
		"Set kernel.dmesg_restrict = 1 in /etc/sysctl.d/99-hardening.conf and apply with sysctl --system.",
	)

	// 13. kernel.kptr_unrestricted (low — fails if value is "0")
	checks, facts.KernelKptrRestrict = evalSysctlCheck(
		checks, &rawFindings,
		CodeKernelKptrUnrestricted, secposture.SeverityLow,
		"Kernel pointers restricted", t.SysctlKptr, ">= 1",
		func(v string) bool { return v != "0" },
		"Kernel pointer addresses exposed",
		"kernel.kptr_restrict is set to 0, exposing kernel symbol addresses.",
		"Set kernel.kptr_restrict = 1 (or 2) in /etc/sysctl.d/99-hardening.conf and apply with sysctl --system.",
	)

	// 14. mac.not_enforcing (info, penalty 0)
	if t.MAC == "selinux:enforcing" || t.MAC == "apparmor:enabled" {
		checks = append(checks, CheckResult{
			Code: CodeMACNotEnforcing, Category: CategoryMAC, Status: CheckStatusPass,
			Title: "Mandatory Access Control enforcing", Observed: t.MAC, Expected: "selinux:enforcing / apparmor:enabled",
		})
		facts.MACState = t.MAC
	} else {
		obs := orDefault(t.MAC, "none")
		checks = append(checks, CheckResult{
			Code: CodeMACNotEnforcing, Category: CategoryMAC, Status: CheckStatusInfo,
			Title: "Mandatory Access Control enforcing", Observed: obs, Expected: "selinux:enforcing / apparmor:enabled",
		})
		facts.MACState = obs
		addFinding(secposture.Finding{
			Code:        CodeMACNotEnforcing,
			Category:    CategoryMAC,
			Severity:    secposture.SeverityInfo,
			Title:       "Mandatory Access Control is not enforcing",
			Detail:      fmt.Sprintf("Neither SELinux (enforcing) nor AppArmor (enabled) is active (observed: %s).", obs),
			Remediation: "Consider enabling AppArmor or SELinux in enforcing mode where supported by your workload.",
		})
	}

	// 15. patches.security_updates_pending (high 1..10, critical > 10)
	secUpdates, secUpdatesKnown := parseNonNegInt(t.SecurityUpdates)
	if !secUpdatesKnown && opts.FallbackSecurityUpdates != nil && *opts.FallbackSecurityUpdates >= 0 {
		secUpdates = *opts.FallbackSecurityUpdates
		secUpdatesKnown = true
	}
	totUpdates, totUpdatesKnown := parseNonNegInt(t.TotalUpdates)
	if !totUpdatesKnown && opts.FallbackTotalUpdates != nil && *opts.FallbackTotalUpdates >= 0 {
		totUpdates = *opts.FallbackTotalUpdates
	}
	if secUpdatesKnown && totUpdates < secUpdates {
		totUpdates = secUpdates
	}

	if !secUpdatesKnown {
		checks = append(checks, CheckResult{
			Code: CodePatchesSecurityUpdates, Category: CategoryPatches, Status: CheckStatusRestricted,
			Title: "No pending security updates", Observed: "unknown", Expected: "0",
		})
		facts.PatchesSecurityUpdates = "unknown"
	} else if secUpdates == 0 {
		checks = append(checks, CheckResult{
			Code: CodePatchesSecurityUpdates, Category: CategoryPatches, Status: CheckStatusPass,
			Title: "No pending security updates", Observed: "0", Expected: "0",
		})
		facts.PatchesSecurityUpdates = "0"
	} else {
		sev := secposture.SeverityHigh
		bucket := "1-10"
		if secUpdates > 10 {
			sev = secposture.SeverityCritical
			bucket = ">10"
		}
		checks = append(checks, CheckResult{
			Code: CodePatchesSecurityUpdates, Category: CategoryPatches, Status: CheckStatusFail,
			Title: "No pending security updates", Observed: strconv.Itoa(secUpdates), Expected: "0",
		})
		facts.PatchesSecurityUpdates = bucket
		addFinding(secposture.Finding{
			Code:        CodePatchesSecurityUpdates,
			Category:    CategoryPatches,
			Severity:    sev,
			Title:       "Pending OS security updates",
			Detail:      fmt.Sprintf("%d security package update(s) are pending installation.", secUpdates),
			Remediation: "Schedule a maintenance window and apply pending OS security updates via your package manager.",
		})
	}

	// 16. patches.kernel_reboot_pending (medium < 7d, high >= 7d)
	kernelMismatch := t.RunningKernel != "" && t.LatestKernel != "" && t.RunningKernel != t.LatestKernel
	rebootReq := t.RebootRequired == "yes" || kernelMismatch
	if !rebootReq && opts.FallbackRebootRequired != nil && *opts.FallbackRebootRequired {
		rebootReq = true
	}

	var rebootSince *time.Time
	rebootDays := 0
	if rebootReq {
		since := now
		if opts.RebootRequiredSince != nil && !opts.RebootRequiredSince.IsZero() {
			since = opts.RebootRequiredSince.UTC()
		}
		rebootSince = &since
		rebootDays = computeRebootPendingDays(since, now)

		sev := secposture.SeverityMedium
		bucket := "pending_<7d"
		if rebootDays >= 7 {
			sev = secposture.SeverityHigh
			bucket = "pending_>=7d"
		}
		obs := fmt.Sprintf("reboot required (%dd)", rebootDays)
		if kernelMismatch {
			obs = fmt.Sprintf("running %s != installed %s (%dd)", t.RunningKernel, t.LatestKernel, rebootDays)
		}
		checks = append(checks, CheckResult{
			Code: CodePatchesKernelRebootPending, Category: CategoryPatches, Status: CheckStatusFail,
			Title: "No pending kernel/security reboot", Observed: secposture.SanitizeSingleLine(obs, maxObservedBytes), Expected: "no reboot required",
		})
		facts.PatchesKernelRebootState = bucket
		addFinding(secposture.Finding{
			Code:        CodePatchesKernelRebootPending,
			Category:    CategoryPatches,
			Severity:    sev,
			Title:       "Server reboot required to activate kernel/security updates",
			Detail:      fmt.Sprintf("Host has required a reboot for %d day(s) (running kernel: %s).", rebootDays, orDefault(t.RunningKernel, "unknown")),
			Remediation: "Reboot the host during an approved maintenance window so updated kernel and system libraries take effect.",
		})
	} else {
		checks = append(checks, CheckResult{
			Code: CodePatchesKernelRebootPending, Category: CategoryPatches, Status: CheckStatusPass,
			Title: "No pending kernel/security reboot", Observed: "no", Expected: "no reboot required",
		})
		facts.PatchesKernelRebootState = "clean"
	}

	// Parse authorized_keys and persistence watch inventories.
	authKeys := ParseAuthorizedKeysLines(t.AuthKeysLines)
	for i := range authKeys {
		authKeys[i].ServerID = opts.ServerID
	}
	rootFPs, revokedFPs := EnrichAuthorizedKeysWithKnown(authKeys, opts.KnownKeys)

	persistItems := ParsePersistenceLines(t.PersistLines)
	hasPreload := false
	for _, pi := range persistItems {
		if pi.Kind == PersistenceKindPreload {
			hasPreload = true
			break
		}
	}

	if len(revokedFPs) > 0 {
		addFinding(buildRevokedKeyFinding(revokedFPs))
	}
	if hasPreload {
		addFinding(buildLDPreloadFinding())
	}

	// Populate v3.4.0 canonical drift facts.
	if t.SSHDConfigHash != "" {
		facts.SSHDConfigHash = t.SSHDConfigHash
	}
	if t.SudoersHash != "" {
		facts.SudoersHash = t.SudoersHash
	}
	facts.LoginUsers = parseNormalizedStringList(t.LoginUsers, MaxLoginUsersTracked)
	facts.ListeningPorts = normalizeStringSlice(opts.ListeningPorts)
	facts.RootKeyFingerprints = rootFPs
	facts.RevokedKeyFingerprints = revokedFPs

	// Compute raw_score (pre-waiver) and effective score/grade (post-waiver).
	secposture.SortFindings(rawFindings)
	rawScore, _ := secposture.ScoreFindings(rawFindings, HighCapCategories)

	activeWaived := ActiveWaivedCodeSet(opts.Waivers, now)
	effectiveFindings := secposture.ApplyWaivers(rawFindings, activeWaived)
	score, grade := secposture.ScoreFindings(effectiveFindings, HighCapCategories)
	openCritical, openHigh := secposture.CountOpenBySeverity(effectiveFindings)

	var passed, failed, restricted int
	for _, chk := range checks {
		switch chk.Status {
		case CheckStatusPass:
			passed++
		case CheckStatusFail:
			failed++
		case CheckStatusRestricted:
			restricted++
		}
	}

	postureHash, err := CanonicalPostureHash(facts)
	if err != nil {
		return ServerSecuritySnapshot{}, err
	}

	pkgMgr := orDefault(t.PkgManager, "unknown")
	if pkgMgr == "unknown" && opts.FallbackPackageManager != nil {
		if fb := strings.ToLower(secposture.SanitizeSingleLine(*opts.FallbackPackageManager, 24)); fb != "" {
			pkgMgr = fb
		}
	}

	patchExp := PatchExposure{
		OSPretty:              t.OSPretty,
		PackageManager:        pkgMgr,
		RunningKernel:         t.RunningKernel,
		LatestInstalledKernel: t.LatestKernel,
		KernelMismatch:        kernelMismatch,
		RebootRequired:        rebootReq,
		RebootRequiredSince:   rebootSince,
		RebootPendingDays:     rebootDays,
		SecurityUpdates:       secUpdates,
		TotalUpdates:          totUpdates,
		AutoUpdates:           orDefault(t.AutoUpdates, "unknown"),
		BruteforceGuard:       orDefault(t.BruteforceGuard, "none"),
		ProcRestricted:        t.ProcRestricted == "yes",
	}

	return ServerSecuritySnapshot{
		ServerID:                 opts.ServerID,
		Grade:                    grade,
		Score:                    score,
		RawScore:                 rawScore,
		ChecksTotal:              len(checks),
		ChecksPassed:             passed,
		ChecksFailed:             failed,
		ChecksRestricted:         restricted,
		OpenCritical:             openCritical,
		OpenHigh:                 openHigh,
		Checks:                   checks,
		Findings:                 effectiveFindings,
		PatchExposure:            patchExp,
		PostureHash:              postureHash,
		PostureFacts:             facts,
		DriftSummary:             []PostureDriftEntry{},
		PersistenceItems:         persistItems,
		PersistenceBaseline:      []PersistenceItem{},
		PersistenceDriftSummary:  []PersistenceDriftEntry{},
		PersistenceRestricted:    t.PersistRestricted == "yes",
		PersistenceTruncated:     t.PersistTruncated == "yes",
		AuthorizedKeys:           authKeys,
		AuthorizedKeysRestricted: t.AuthKeysRestricted == "yes",
		AuthorizedKeysTruncated:  t.AuthKeysTruncated == "yes",
		AuditedAt:                now,
		UpdatedAt:                now,
	}, nil
}

// EnrichAuthorizedKeysWithKnown overlays ssh_known_keys classifications onto
// keys in-place and returns deterministic sorted unique root and revoked
// fingerprint slices.
func EnrichAuthorizedKeysWithKnown(keys []AuthorizedKeyEntry, known map[string]KnownSSHKey) (rootFPs []string, revokedFPs []string) {
	rootSet := make(map[string]struct{})
	revokedSet := make(map[string]struct{})
	for i := range keys {
		if k, ok := known[keys[i].FingerprintSHA256]; ok {
			keys[i].Status = k.Status
			keys[i].Label = k.Label
			keys[i].Owner = k.Owner
			if k.Status == KeyStatusRevoked {
				revokedSet[keys[i].FingerprintSHA256] = struct{}{}
			}
		} else {
			keys[i].Status = KeyStatusUnclassified
			keys[i].Label = ""
			keys[i].Owner = ""
		}
		if strings.EqualFold(keys[i].OSUser, "root") {
			rootSet[keys[i].FingerprintSHA256] = struct{}{}
		}
	}
	if len(rootSet) > 0 {
		rootFPs = make([]string, 0, len(rootSet))
		for fp := range rootSet {
			rootFPs = append(rootFPs, fp)
		}
		sort.Strings(rootFPs)
	}
	if len(revokedSet) > 0 {
		revokedFPs = make([]string, 0, len(revokedSet))
		for fp := range revokedSet {
			revokedFPs = append(revokedFPs, fp)
		}
		sort.Strings(revokedFPs)
	}
	return rootFPs, revokedFPs
}

func buildRevokedKeyFinding(revokedFPs []string) secposture.Finding {
	listed := revokedFPs
	if len(listed) > 3 {
		listed = listed[:3]
	}
	detail := fmt.Sprintf("%d revoked SSH key(s) still present in authorized_keys: %s.", len(revokedFPs), strings.Join(listed, ", "))
	return secposture.Finding{
		Code:        CodeSSHRevokedAuthorizedKey,
		Category:    CategorySSH,
		Severity:    secposture.SeverityCritical,
		Status:      secposture.FindingStatusOpen,
		Title:       "Revoked SSH authorized key still active",
		Detail:      secposture.SanitizeSingleLine(detail, 256),
		Remediation: "Remove the revoked public key entry from every affected authorized_keys file on this host immediately.",
	}
}

func buildLDPreloadFinding() secposture.Finding {
	return secposture.Finding{
		Code:        CodePersistenceLDPreload,
		Category:    CategoryPersistence,
		Severity:    secposture.SeverityCritical,
		Status:      secposture.FindingStatusOpen,
		Title:       "Non-empty /etc/ld.so.preload detected",
		Detail:      "/etc/ld.so.preload contains active shared library entries that preload into every dynamically linked process.",
		Remediation: "Inspect /etc/ld.so.preload immediately for unauthorized userland rootkits or unexpected preloaded libraries and remove unauthorized entries.",
	}
}

func parseNormalizedStringList(csv string, maxItems int) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := secposture.SanitizeSingleLine(p, 64)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
		if maxItems > 0 && len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.ToLower(secposture.SanitizeSingleLine(raw, 48))
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func evalSysctlCheck(
	checks []CheckResult,
	findings *[]secposture.Finding,
	code string,
	severity string,
	checkTitle string,
	observed string,
	expected string,
	isPassing func(string) bool,
	findingTitle string,
	findingDetail string,
	remediation string,
) ([]CheckResult, string) {
	if observed == "" || observed == "restricted" {
		checks = append(checks, CheckResult{
			Code: code, Category: CategoryKernel, Status: CheckStatusRestricted,
			Title: checkTitle, Observed: "restricted", Expected: expected,
		})
		return checks, CheckStatusRestricted
	}
	if isPassing(observed) {
		checks = append(checks, CheckResult{
			Code: code, Category: CategoryKernel, Status: CheckStatusPass,
			Title: checkTitle, Observed: observed, Expected: expected,
		})
		return checks, CheckStatusPass
	}
	checks = append(checks, CheckResult{
		Code: code, Category: CategoryKernel, Status: CheckStatusFail,
		Title: checkTitle, Observed: observed, Expected: expected,
	})
	*findings = append(*findings, secposture.Finding{
		Code:        code,
		Category:    CategoryKernel,
		Severity:    severity,
		Status:      secposture.FindingStatusOpen,
		Title:       findingTitle,
		Detail:      findingDetail,
		Remediation: remediation,
	})
	return checks, CheckStatusFail
}

func parseNonNegInt(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "unknown" || s == "restricted" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func orDefault(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func computeRebootPendingDays(since, now time.Time) int {
	if !now.After(since) {
		return 0
	}
	days := int(math.Floor(now.UTC().Sub(since.UTC()).Hours() / 24))
	if days < 0 {
		return 0
	}
	return days
}
