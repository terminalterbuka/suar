package hardening

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"suar/internal/secposture"
)

const fixtureDebian12Hardened = `
SUAR_SEC_BEGIN
SUAR_SEC_OS_PRETTY=Debian GNU/Linux 12 (bookworm)
SUAR_SEC_PROC_RESTRICTED=no
SUAR_SEC_SSH_PERMIT_ROOT=no
SUAR_SEC_SSH_PASSWORD_AUTH=no
SUAR_SEC_SSH_EMPTY_PASSWORDS=no
SUAR_SEC_SSH_MAX_AUTH_TRIES=4
SUAR_SEC_SSH_X11_FORWARDING=no
SUAR_SEC_EXTRA_UID0_COUNT=0
SUAR_SEC_EXTRA_UID0_USERS=
SUAR_SEC_SHADOW_EMPTY=0
SUAR_SEC_SUDO_NOPASSWD_ALL=no
SUAR_SEC_FIREWALL=active:ufw
SUAR_SEC_SYSCTL_SYNCOOKIES=1
SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=0
SUAR_SEC_SYSCTL_DMESG_RESTRICT=1
SUAR_SEC_SYSCTL_KPTR_RESTRICT=1
SUAR_SEC_MAC=apparmor:enabled
SUAR_SEC_RUNNING_KERNEL=6.1.0-28-amd64
SUAR_SEC_LATEST_KERNEL=6.1.0-28-amd64
SUAR_SEC_REBOOT_REQUIRED=no
SUAR_SEC_PKG_MANAGER=apt
SUAR_SEC_SECURITY_UPDATES=0
SUAR_SEC_TOTAL_UPDATES=0
SUAR_SEC_AUTO_UPDATES=enabled:unattended-upgrades
SUAR_SEC_BRUTEFORCE_GUARD=fail2ban
SUAR_SEC_END
`

const fixtureRHELInsecure = `
SUAR_SEC_BEGIN
SUAR_SEC_OS_PRETTY=AlmaLinux 9.4 (Seafoam Ocelot)
SUAR_SEC_PROC_RESTRICTED=no
SUAR_SEC_SSH_PERMIT_ROOT=yes
SUAR_SEC_SSH_PASSWORD_AUTH=yes
SUAR_SEC_SSH_EMPTY_PASSWORDS=yes
SUAR_SEC_SSH_MAX_AUTH_TRIES=10
SUAR_SEC_SSH_X11_FORWARDING=yes
SUAR_SEC_EXTRA_UID0_COUNT=1
SUAR_SEC_EXTRA_UID0_USERS=backdoor
SUAR_SEC_SHADOW_EMPTY=2
SUAR_SEC_SUDO_NOPASSWD_ALL=yes
SUAR_SEC_FIREWALL=inactive
SUAR_SEC_SYSCTL_SYNCOOKIES=0
SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=1
SUAR_SEC_SYSCTL_DMESG_RESTRICT=0
SUAR_SEC_SYSCTL_KPTR_RESTRICT=0
SUAR_SEC_MAC=selinux:permissive
SUAR_SEC_RUNNING_KERNEL=5.14.0-427.13.1.el9_4.x86_64
SUAR_SEC_LATEST_KERNEL=5.14.0-427.20.1.el9_4.x86_64
SUAR_SEC_REBOOT_REQUIRED=yes
SUAR_SEC_PKG_MANAGER=dnf
SUAR_SEC_SECURITY_UPDATES=12
SUAR_SEC_TOTAL_UPDATES=20
SUAR_SEC_AUTO_UPDATES=disabled
SUAR_SEC_BRUTEFORCE_GUARD=none
SUAR_SEC_END
`

const fixtureWHMCloudLinuxNonRoot = `
SUAR_SEC_BEGIN
SUAR_SEC_OS_PRETTY=CloudLinux 8.10 (Kyrgyzstan)
SUAR_SEC_PROC_RESTRICTED=yes
SUAR_SEC_SSH_PERMIT_ROOT=prohibit-password
SUAR_SEC_SSH_PASSWORD_AUTH=no
SUAR_SEC_SSH_EMPTY_PASSWORDS=no
SUAR_SEC_SSH_MAX_AUTH_TRIES=6
SUAR_SEC_SSH_X11_FORWARDING=no
SUAR_SEC_EXTRA_UID0_COUNT=0
SUAR_SEC_EXTRA_UID0_USERS=
SUAR_SEC_SHADOW_EMPTY=restricted
SUAR_SEC_SUDO_NOPASSWD_ALL=restricted
SUAR_SEC_FIREWALL=active:csf
SUAR_SEC_SYSCTL_SYNCOOKIES=1
SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=0
SUAR_SEC_SYSCTL_DMESG_RESTRICT=1
SUAR_SEC_SYSCTL_KPTR_RESTRICT=2
SUAR_SEC_MAC=selinux:enforcing
SUAR_SEC_RUNNING_KERNEL=4.18.0-553.lve.el8.x86_64
SUAR_SEC_LATEST_KERNEL=4.18.0-553.lve.el8.x86_64
SUAR_SEC_REBOOT_REQUIRED=no
SUAR_SEC_PKG_MANAGER=yum
SUAR_SEC_SECURITY_UPDATES=0
SUAR_SEC_TOTAL_UPDATES=0
SUAR_SEC_AUTO_UPDATES=enabled:dnf-automatic
SUAR_SEC_BRUTEFORCE_GUARD=crowdsec
SUAR_SEC_END
`

const fixtureAlpineWithMOTD = `
Welcome to Alpine Linux 3.20!
=============================================
SUAR_SEC_SSH_PERMIT_ROOT=yes
Notice: Unauthorized access is prohibited.
=============================================
SUAR_SEC_BEGIN
SUAR_SEC_OS_PRETTY=Alpine Linux v3.20
SUAR_SEC_PROC_RESTRICTED=no
SUAR_SEC_SSH_PERMIT_ROOT=no
SUAR_SEC_SSH_PASSWORD_AUTH=no
SUAR_SEC_SSH_EMPTY_PASSWORDS=no
SUAR_SEC_SSH_MAX_AUTH_TRIES=3
SUAR_SEC_SSH_X11_FORWARDING=no
SUAR_SEC_EXTRA_UID0_COUNT=0
SUAR_SEC_EXTRA_UID0_USERS=
SUAR_SEC_SHADOW_EMPTY=restricted
SUAR_SEC_SUDO_NOPASSWD_ALL=restricted
SUAR_SEC_FIREWALL=restricted
SUAR_SEC_SYSCTL_SYNCOOKIES=1
SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=0
SUAR_SEC_SYSCTL_DMESG_RESTRICT=1
SUAR_SEC_SYSCTL_KPTR_RESTRICT=1
SUAR_SEC_MAC=none
SUAR_SEC_RUNNING_KERNEL=6.6.40-0-lts
SUAR_SEC_LATEST_KERNEL=6.6.40-0-lts
SUAR_SEC_REBOOT_REQUIRED=no
SUAR_SEC_PKG_MANAGER=apk
SUAR_SEC_SECURITY_UPDATES=unknown
SUAR_SEC_TOTAL_UPDATES=3
SUAR_SEC_AUTO_UPDATES=unknown
SUAR_SEC_BRUTEFORCE_GUARD=none
SUAR_SEC_END
SUAR_SEC_SSH_EMPTY_PASSWORDS=yes
trailing logout message
`

func TestEvaluateDebian12HardenedGradeA100(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	snap, err := EvaluateOutput(fixtureDebian12Hardened, EvaluateOptions{
		ServerID: 42,
		Now:      now,
	})
	if err != nil {
		t.Fatalf("EvaluateOutput: %v", err)
	}
	if snap.Grade != secposture.GradeA || snap.Score != 100 || snap.RawScore != 100 {
		t.Fatalf("grade=%s score=%d raw=%d, want A/100/100", snap.Grade, snap.Score, snap.RawScore)
	}
	if len(snap.Findings) != 0 {
		t.Fatalf("findings = %+v, want empty", snap.Findings)
	}
	if snap.ChecksTotal != 16 || snap.ChecksPassed != 16 || snap.ChecksFailed != 0 || snap.ChecksRestricted != 0 {
		t.Fatalf("checks total=%d passed=%d failed=%d restricted=%d, want 16/16/0/0",
			snap.ChecksTotal, snap.ChecksPassed, snap.ChecksFailed, snap.ChecksRestricted)
	}
	if snap.PatchExposure.OSPretty != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("OSPretty = %q", snap.PatchExposure.OSPretty)
	}
	if snap.PatchExposure.BruteforceGuard != "fail2ban" || snap.PatchExposure.AutoUpdates != "enabled:unattended-upgrades" {
		t.Fatalf("unexpected context signals: %+v", snap.PatchExposure)
	}
	if len(snap.PostureHash) != 64 {
		t.Fatalf("PostureHash len = %d, want 64 hex chars", len(snap.PostureHash))
	}
}

func TestEvaluateRHELInsecureHardCapFAndAll16Checks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	since := now.Add(-10 * 24 * time.Hour)
	snap, err := EvaluateOutput(fixtureRHELInsecure, EvaluateOptions{
		ServerID:            7,
		Now:                 now,
		RebootRequiredSince: &since,
	})
	if err != nil {
		t.Fatalf("EvaluateOutput: %v", err)
	}
	if snap.Grade != secposture.GradeF || snap.Score > 39 || snap.RawScore > 39 {
		t.Fatalf("grade=%s score=%d raw=%d, want F with score <= 39", snap.Grade, snap.Score, snap.RawScore)
	}
	if snap.ChecksTotal != 16 {
		t.Fatalf("ChecksTotal = %d, want 16", snap.ChecksTotal)
	}
	if snap.ChecksFailed != 15 { // 15 fail + 1 info (mac.not_enforcing)
		t.Fatalf("ChecksFailed = %d, want 15", snap.ChecksFailed)
	}
	if len(snap.Findings) != 16 {
		t.Fatalf("len(Findings) = %d, want 16 (including info finding)", len(snap.Findings))
	}
	if !snap.PatchExposure.KernelMismatch || !snap.PatchExposure.RebootRequired || snap.PatchExposure.RebootPendingDays != 10 {
		t.Fatalf("unexpected patch exposure: %+v", snap.PatchExposure)
	}

	byCode := make(map[string]secposture.Finding, len(snap.Findings))
	for _, f := range snap.Findings {
		byCode[f.Code] = f
	}
	if byCode[CodePatchesSecurityUpdates].Severity != secposture.SeverityCritical {
		t.Fatalf("12 security updates severity = %q, want critical", byCode[CodePatchesSecurityUpdates].Severity)
	}
	if byCode[CodePatchesKernelRebootPending].Severity != secposture.SeverityHigh {
		t.Fatalf("10d reboot severity = %q, want high", byCode[CodePatchesKernelRebootPending].Severity)
	}
	if byCode[CodeMACNotEnforcing].Severity != secposture.SeverityInfo {
		t.Fatalf("mac.not_enforcing severity = %q, want info", byCode[CodeMACNotEnforcing].Severity)
	}
	if !strings.Contains(byCode[CodeAccountsExtraUIDZero].Detail, "backdoor") {
		t.Fatalf("expected extra UID 0 username in detail, got %q", byCode[CodeAccountsExtraUIDZero].Detail)
	}
}

func TestEvaluateWHMCloudLinuxCSFAndRestrictedZeroPenalty(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	snap, err := EvaluateOutput(fixtureWHMCloudLinuxNonRoot, EvaluateOptions{
		ServerID: 99,
		Now:      now,
	})
	if err != nil {
		t.Fatalf("EvaluateOutput: %v", err)
	}
	if snap.Grade != secposture.GradeA || snap.Score != 100 || snap.RawScore != 100 {
		t.Fatalf("grade=%s score=%d raw=%d, want A/100/100 (restricted checks must incur 0 penalty)",
			snap.Grade, snap.Score, snap.RawScore)
	}
	if snap.ChecksRestricted != 2 {
		t.Fatalf("ChecksRestricted = %d, want 2 (/etc/shadow + /etc/sudoers)", snap.ChecksRestricted)
	}
	if snap.ChecksPassed != 14 || snap.ChecksFailed != 0 {
		t.Fatalf("passed=%d failed=%d, want 14/0", snap.ChecksPassed, snap.ChecksFailed)
	}
	if !snap.PatchExposure.ProcRestricted {
		t.Fatal("expected ProcRestricted = true for CageFS/hidepid")
	}
	if snap.PostureFacts.FirewallState != "active:csf" {
		t.Fatalf("FirewallState = %q, want active:csf", snap.PostureFacts.FirewallState)
	}
	for _, chk := range snap.Checks {
		if chk.Code == CodeFirewallInactive && (chk.Status != CheckStatusPass || chk.Observed != "active:csf") {
			t.Fatalf("firewall check = %+v, want pass/active:csf", chk)
		}
		if (chk.Code == CodeAccountsEmptyShadowPass || chk.Code == CodeAccountsSudoNoPasswdAll) && chk.Status != CheckStatusRestricted {
			t.Fatalf("check %s status = %q, want restricted", chk.Code, chk.Status)
		}
	}
}

func TestEvaluateAlpineMOTDIgnoredAndFallbackUpdates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fbSec := 5
	fbTot := 8
	snap, err := EvaluateOutput(fixtureAlpineWithMOTD, EvaluateOptions{
		ServerID:                55,
		Now:                     now,
		FallbackSecurityUpdates: &fbSec,
		FallbackTotalUpdates:    &fbTot,
	})
	if err != nil {
		t.Fatalf("EvaluateOutput: %v", err)
	}
	// MOTD lines SUAR_SEC_SSH_PERMIT_ROOT=yes and trailing SUAR_SEC_SSH_EMPTY_PASSWORDS=yes MUST be ignored.
	for _, f := range snap.Findings {
		if f.Code == CodeSSHPermitRootLoginYes || f.Code == CodeSSHEmptyPasswordsAllowed {
			t.Fatalf("MOTD/trailing marker leaked into finding: %+v", f)
		}
	}
	if snap.ChecksRestricted != 3 { // shadow, sudoers, firewall
		t.Fatalf("ChecksRestricted = %d, want 3", snap.ChecksRestricted)
	}
	if snap.PatchExposure.SecurityUpdates != 5 || snap.PatchExposure.TotalUpdates != 5 {
		t.Fatalf("fallback updates not applied/clamped: %+v", snap.PatchExposure)
	}
	// Verify FallbackTotalUpdates applies when collector reports total_updates=unknown.
	snapBothFB, err := Evaluate(RawTelemetry{
		SecurityUpdates: "unknown",
		TotalUpdates:    "unknown",
	}, EvaluateOptions{
		ServerID:                56,
		Now:                     now,
		FallbackSecurityUpdates: &fbSec,
		FallbackTotalUpdates:    &fbTot,
	})
	if err != nil {
		t.Fatalf("Evaluate both fallbacks: %v", err)
	}
	if snapBothFB.PatchExposure.SecurityUpdates != 5 || snapBothFB.PatchExposure.TotalUpdates != 8 {
		t.Fatalf("expected fallback 5/8, got %+v", snapBothFB.PatchExposure)
	}
	// 5 security updates => high (-20), category patches (NOT in HighCapCategories) => score 80, grade B.
	// mac.not_enforcing => info (0 penalty).
	if snap.Score != 80 || snap.Grade != secposture.GradeB {
		t.Fatalf("score=%d grade=%s, want 80/B", snap.Score, snap.Grade)
	}
}

func TestParseCollectorOutputGuardsSizeAndMalformedAndSanitizes(t *testing.T) {
	// Missing BEGIN marker returns ErrMalformedCollectorOutput.
	if _, err := ParseCollectorOutput("just some random stdout\nno marker here\n"); !errors.Is(err, ErrMalformedCollectorOutput) {
		t.Fatalf("err = %v, want ErrMalformedCollectorOutput", err)
	}

	// Oversized input (> 128 KiB) is safely capped without panic or OOM.
	oversized := "SUAR_SEC_BEGIN\nSUAR_SEC_OS_PRETTY=Debian 12\n" +
		strings.Repeat("SUAR_SEC_NOISE=abcdefghij\n", 6000) +
		"SUAR_SEC_SSH_EMPTY_PASSWORDS=yes\nSUAR_SEC_END\n"
	if len(oversized) <= MaxCollectorOutputBytes {
		t.Fatalf("test fixture not oversized: %d", len(oversized))
	}
	raw, err := ParseCollectorOutput(oversized)
	if err != nil {
		t.Fatalf("ParseCollectorOutput oversized: %v", err)
	}
	if raw.OSPretty != "Debian 12" {
		t.Fatalf("OSPretty = %q, want Debian 12", raw.OSPretty)
	}
	if raw.SSHEmptyPasswords == "yes" {
		t.Fatal("expected lines beyond 64 KiB cap to be ignored")
	}

	// Malicious XSS + CRLF payload in OSPretty and RunningKernel is sanitized of control characters.
	malicious := "SUAR_SEC_BEGIN\n" +
		"SUAR_SEC_OS_PRETTY=<script>alert(1)</script>\r\x00\x1b[31mEvil\n" +
		"SUAR_SEC_RUNNING_KERNEL=6.1.0\x07\t\x7f-evil\n" +
		"SUAR_SEC_END\n"
	parsed, err := ParseCollectorOutput(malicious)
	if err != nil {
		t.Fatalf("ParseCollectorOutput malicious: %v", err)
	}
	for _, s := range []string{parsed.OSPretty, parsed.RunningKernel} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				t.Fatalf("control byte 0x%02x survived sanitization in %q", s[i], s)
			}
		}
	}
	if !strings.Contains(parsed.OSPretty, "<script>alert(1)</script>") {
		t.Fatalf("expected literal printable text preserved for frontend plain-text rendering, got %q", parsed.OSPretty)
	}
}

func TestHardeningCollectorScriptZeroSecretLeakAndStatic(t *testing.T) {
	forbidden := []string{
		"cat /etc/shadow",
		"cat /etc/sudoers",
		"head /etc/shadow",
		"tail /etc/shadow",
		"grep /etc/shadow",
		"sudo ",
		"apt-get update",
		"dnf makecache",
		"mktemp",
		"/tmp/",
	}
	lower := strings.ToLower(HardeningCollectorScript)
	for _, bad := range forbidden {
		if strings.Contains(lower, bad) {
			t.Fatalf("HardeningCollectorScript must not contain %q", bad)
		}
	}
	for _, required := range []string{"SUAR_SEC_BEGIN", "SUAR_SEC_END", "/etc/csf/csf.conf", "/proc/sys/kernel/kptr_restrict"} {
		if !strings.Contains(HardeningCollectorScript, required) {
			t.Fatalf("HardeningCollectorScript missing required token %q", required)
		}
	}
}

func TestWaiversRemoveHardCapAndIgnoreExpired(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(48 * time.Hour)
	past := now.Add(-1 * time.Hour)

	raw := RawTelemetry{
		SSHPermitRoot:     "no",
		SSHPasswordAuth:   "no",
		SSHEmptyPasswords: "yes", // critical -> raw score 39 (F)
		SSHMaxAuthTries:   "4",
		SSHX11Forwarding:  "no",
		ExtraUID0Count:    "0",
		ShadowEmpty:       "0",
		SudoNoPasswdAll:   "no",
		Firewall:          "active:ufw",
		SysctlSyncookies:  "1",
		SysctlRedirects:   "0",
		SysctlDmesg:       "1",
		SysctlKptr:        "1",
		MAC:               "apparmor:enabled",
		RunningKernel:     "6.1.0",
		LatestKernel:      "6.1.0",
		RebootRequired:    "no",
		SecurityUpdates:   "0",
	}

	// Active waiver lifts critical hard cap F while preserving raw_score <= 39.
	snapActive, err := Evaluate(raw, EvaluateOptions{
		ServerID: 1,
		Now:      now,
		Waivers: []Waiver{{
			ServerID:    1,
			FindingCode: CodeSSHEmptyPasswordsAllowed,
			Reason:      "Isolated lab target accepted temporarily",
			ExpiresAt:   &future,
		}},
	})
	if err != nil {
		t.Fatalf("Evaluate active waiver: %v", err)
	}
	if snapActive.RawScore != 39 {
		t.Fatalf("RawScore = %d, want 39 (capped due to critical finding)", snapActive.RawScore)
	}
	if snapActive.Score != 100 || snapActive.Grade != secposture.GradeA {
		t.Fatalf("effective score=%d grade=%s, want 100/A after waiving only finding", snapActive.Score, snapActive.Grade)
	}
	if snapActive.OpenCritical != 0 || len(snapActive.Findings) != 1 || snapActive.Findings[0].Status != secposture.FindingStatusWaived {
		t.Fatalf("unexpected findings state: openCrit=%d findings=%+v", snapActive.OpenCritical, snapActive.Findings)
	}

	// Expired waiver must be ignored automatically.
	snapExpired, err := Evaluate(raw, EvaluateOptions{
		ServerID: 1,
		Now:      now,
		Waivers: []Waiver{{
			ServerID:    1,
			FindingCode: CodeSSHEmptyPasswordsAllowed,
			Reason:      "Old waiver already expired",
			ExpiresAt:   &past,
		}},
	})
	if err != nil {
		t.Fatalf("Evaluate expired waiver: %v", err)
	}
	if snapExpired.Score != 39 || snapExpired.Grade != secposture.GradeF || snapExpired.OpenCritical != 1 {
		t.Fatalf("expired waiver should not apply: score=%d grade=%s openCrit=%d",
			snapExpired.Score, snapExpired.Grade, snapExpired.OpenCritical)
	}
}

func TestRebootEscalationAndPostureHashDeterminism(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	threeDaysAgo := now.Add(-3 * 24 * time.Hour)
	tenDaysAgo := now.Add(-10 * 24 * time.Hour)

	base := RawTelemetry{
		SSHPermitRoot:     "no",
		SSHPasswordAuth:   "no",
		SSHEmptyPasswords: "no",
		SSHMaxAuthTries:   "4",
		SSHX11Forwarding:  "no",
		ExtraUID0Count:    "0",
		ShadowEmpty:       "0",
		SudoNoPasswdAll:   "no",
		Firewall:          "active:ufw",
		SysctlSyncookies:  "1",
		SysctlRedirects:   "0",
		SysctlDmesg:       "1",
		SysctlKptr:        "1",
		MAC:               "apparmor:enabled",
		RunningKernel:     "6.1.0-1",
		LatestKernel:      "6.1.0-1",
		RebootRequired:    "yes",
		SecurityUpdates:   "0",
	}

	s3a, err := Evaluate(base, EvaluateOptions{ServerID: 1, Now: now, RebootRequiredSince: &threeDaysAgo})
	if err != nil {
		t.Fatalf("Evaluate 3d a: %v", err)
	}
	s3b, err := Evaluate(base, EvaluateOptions{ServerID: 1, Now: now, RebootRequiredSince: &threeDaysAgo})
	if err != nil {
		t.Fatalf("Evaluate 3d b: %v", err)
	}
	if s3a.PostureHash != s3b.PostureHash {
		t.Fatalf("PostureHash not deterministic: %q != %q", s3a.PostureHash, s3b.PostureHash)
	}
	if len(s3a.Findings) != 1 || s3a.Findings[0].Severity != secposture.SeverityMedium {
		t.Fatalf("3d reboot finding = %+v, want medium", s3a.Findings)
	}

	s10, err := Evaluate(base, EvaluateOptions{ServerID: 1, Now: now, RebootRequiredSince: &tenDaysAgo})
	if err != nil {
		t.Fatalf("Evaluate 10d: %v", err)
	}
	if len(s10.Findings) != 1 || s10.Findings[0].Severity != secposture.SeverityHigh {
		t.Fatalf("10d reboot finding = %+v, want high", s10.Findings)
	}
	if s10.PostureHash == s3a.PostureHash {
		t.Fatal("PostureHash must change when reboot escalation bucket changes")
	}
}

func TestValidateWaiverInput(t *testing.T) {
	if IsValidFindingCode("not.a.real.code") {
		t.Fatal("expected unknown finding code to be invalid")
	}
	if !IsValidFindingCode(CodeFirewallInactive) {
		t.Fatal("expected firewall.inactive to be valid")
	}

	if _, err := ValidateWaiverInput(Waiver{FindingCode: "unknown.code", Reason: "valid reason"}); !errors.Is(err, ErrInvalidWaiver) {
		t.Fatalf("unknown code err = %v, want ErrInvalidWaiver", err)
	}
	if _, err := ValidateWaiverInput(Waiver{FindingCode: CodeFirewallInactive, Reason: "no"}); !errors.Is(err, ErrInvalidWaiver) {
		t.Fatalf("short reason err = %v, want ErrInvalidWaiver", err)
	}
	if _, err := ValidateWaiverInput(Waiver{FindingCode: CodeFirewallInactive, Reason: strings.Repeat("a", 501)}); !errors.Is(err, ErrInvalidWaiver) {
		t.Fatalf("long reason err = %v, want ErrInvalidWaiver", err)
	}
	clean, err := ValidateWaiverInput(Waiver{FindingCode: "  firewall.inactive ", Reason: "Managed by AWS Security Group\r\n"})
	if err != nil {
		t.Fatalf("ValidateWaiverInput valid: %v", err)
	}
	if clean.FindingCode != CodeFirewallInactive || clean.Reason != "Managed by AWS Security Group" {
		t.Fatalf("unexpected cleaned waiver: %+v", clean)
	}
}

func TestEvaluateRestrictedDefaultsAndFallbackReboot(t *testing.T) {
	fbReboot := true
	snap, err := Evaluate(RawTelemetry{
		SSHPermitRoot:     "unknown-value",
		SSHPasswordAuth:   "unknown-value",
		SSHEmptyPasswords: "unknown-value",
		SSHMaxAuthTries:   "not-a-num",
		SSHX11Forwarding:  "unknown-value",
		ExtraUID0Count:    "restricted",
		ShadowEmpty:       "restricted",
		SudoNoPasswdAll:   "restricted",
		Firewall:          "restricted",
		SysctlSyncookies:  "restricted",
		SysctlRedirects:   "restricted",
		SysctlDmesg:       "restricted",
		SysctlKptr:        "restricted",
		MAC:               "none",
		RebootRequired:    "no",
		SecurityUpdates:   "unknown",
	}, EvaluateOptions{
		ServerID:               2,
		FallbackRebootRequired: &fbReboot,
	})
	if err != nil {
		t.Fatalf("Evaluate fallback reboot: %v", err)
	}
	if !snap.PatchExposure.RebootRequired {
		t.Fatal("expected FallbackRebootRequired to set RebootRequired = true")
	}
	if snap.ChecksRestricted != 14 {
		t.Fatalf("ChecksRestricted = %d, want 14", snap.ChecksRestricted)
	}
}

func TestHardeningAuthorizedKeysNoSubshellTruncatedAndRestricted(t *testing.T) {
	// Verify script uses direct redirection (< /etc/passwd) instead of pipeline subshell.
	if !strings.Contains(HardeningCollectorScript, "done < /etc/passwd") {
		t.Fatal("HardeningCollectorScript must read /etc/passwd via redirection without pipeline subshell")
	}

	tmpDir := t.TempDir()
	home1 := filepath.Join(tmpDir, "alice")
	ssh1 := filepath.Join(home1, ".ssh")
	if err := os.MkdirAll(ssh1, 0o700); err != nil {
		t.Fatal(err)
	}
	var keysBuf strings.Builder
	for i := 0; i < 205; i++ {
		fmt.Fprintf(&keysBuf, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey%04d alice@host\n", i)
	}
	if err := os.WriteFile(filepath.Join(ssh1, "authorized_keys"), []byte(keysBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	home2 := filepath.Join(tmpDir, "bob")
	ssh2 := filepath.Join(home2, ".ssh")
	if err := os.MkdirAll(ssh2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ssh2, "authorized_keys"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBobKey bob@host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ssh2, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ssh2, 0o700) })

	passwdFile := filepath.Join(tmpDir, "passwd")
	passwdContent := fmt.Sprintf("alice:x:1001:1001::%s:/bin/bash\nbob:x:1002:1002::%s:/bin/sh\n", home1, home2)
	if err := os.WriteFile(passwdFile, []byte(passwdContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Extract section 13 directly from HardeningCollectorScript and point /etc/passwd to synthetic passwdFile.
	startIdx := strings.Index(HardeningCollectorScript, "# 13. SSH authorized_keys")
	endIdx := strings.Index(HardeningCollectorScript, "# 14. Persistence Watch")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatal("failed to locate section 13 in HardeningCollectorScript")
	}
	snippet := strings.ReplaceAll(HardeningCollectorScript[startIdx:endIdx], "/etc/passwd", passwdFile)
	// Skip host /root/.ssh & /etc/ssh lookups by isolating only the function + passwd loop.
	snippet = strings.ReplaceAll(snippet, "/root/.ssh", filepath.Join(tmpDir, "no-root-ssh"))
	snippet = strings.ReplaceAll(snippet, "/etc/ssh/authorized_keys*", filepath.Join(tmpDir, "no-etc-ssh*"))

	out, err := exec.Command("sh", "-c", snippet).CombinedOutput()
	if err != nil {
		t.Fatalf("sh execution failed: %v\noutput:\n%s", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "SUAR_SEC_AUTHKEYS_TRUNCATED=yes") {
		t.Fatalf("expected SUAR_SEC_AUTHKEYS_TRUNCATED=yes from 205 keys, got:\n%s", text)
	}
	if os.Geteuid() != 0 && !strings.Contains(text, "SUAR_SEC_AUTHKEYS_RESTRICTED=yes") {
		t.Fatalf("expected SUAR_SEC_AUTHKEYS_RESTRICTED=yes for unreadable .ssh dir, got:\n%s", text)
	}
}
