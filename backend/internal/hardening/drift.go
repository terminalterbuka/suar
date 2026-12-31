package hardening

import (
	"fmt"
	"sort"
	"strings"

	"suar/internal/secposture"
)

// ApplyBaselineAndDrift applies auto-baseline on first audit (or first audit
// post-upgrade where BaselineHash == "") or computes Posture Drift and
// Persistence Drift against the previously accepted baseline.
func ApplyBaselineAndDrift(prev *ServerSecuritySnapshot, current *ServerSecuritySnapshot) {
	if current == nil {
		return
	}
	if prev == nil || strings.TrimSpace(prev.BaselineHash) == "" {
		current.BaselineFacts = clonePostureFacts(current.PostureFacts)
		current.BaselineHash = current.PostureHash
		current.DriftDetected = false
		current.DriftSummary = []PostureDriftEntry{}
		current.PersistenceBaseline = clonePersistenceItems(current.PersistenceItems)
		current.PersistenceDriftDetected = false
		current.PersistenceDriftSummary = []PersistenceDriftEntry{}
		return
	}

	current.BaselineFacts = clonePostureFacts(prev.BaselineFacts)
	current.BaselineHash = prev.BaselineHash
	current.DriftDetected, current.DriftSummary = DetectPostureDrift(
		prev.BaselineFacts,
		current.PostureFacts,
		current.AuthorizedKeysRestricted,
	)

	current.PersistenceBaseline = clonePersistenceItems(prev.PersistenceBaseline)
	current.PersistenceDriftDetected, current.PersistenceDriftSummary = DetectPersistenceDrift(
		prev.PersistenceBaseline,
		current.PersistenceItems,
		current.PersistenceRestricted,
	)
}

// DetectPostureDrift compares current PostureFacts against baseline PostureFacts
// and returns regression-only / critical security drift entries. Pure hardening
// improvements and transitions to "restricted" never trigger false drift.
func DetectPostureDrift(
	baseline PostureFacts,
	current PostureFacts,
	authKeysRestricted bool,
) (bool, []PostureDriftEntry) {
	entries := make([]PostureDriftEntry, 0)

	// 1. Revoked SSH authorized key newly present -> critical
	if addedRevoked := diffAdded(baseline.RevokedKeyFingerprints, current.RevokedKeyFingerprints); len(addedRevoked) > 0 {
		entries = append(entries, PostureDriftEntry{
			Field:    "ssh.revoked_key_present",
			Previous: formatListOrNone(baseline.RevokedKeyFingerprints),
			Current:  formatListOrNone(addedRevoked),
			Severity: secposture.SeverityCritical,
		})
	}

	// 2. Extra UID 0 account regression -> critical
	if isPassToFail(baseline.AccountsExtraUIDZero, current.AccountsExtraUIDZero) {
		entries = append(entries, PostureDriftEntry{
			Field:    "accounts.extra_uid_zero",
			Previous: baseline.AccountsExtraUIDZero,
			Current:  current.AccountsExtraUIDZero,
			Severity: secposture.SeverityCritical,
		})
	}

	// 3. New root authorized_keys fingerprint -> high (skipped when auth_keys restricted)
	if !authKeysRestricted {
		if addedRoot := diffAdded(baseline.RootKeyFingerprints, current.RootKeyFingerprints); len(addedRoot) > 0 {
			entries = append(entries, PostureDriftEntry{
				Field:    "ssh.root_authorized_keys",
				Previous: fmt.Sprintf("%d key(s)", len(baseline.RootKeyFingerprints)),
				Current:  "added: " + formatListOrNone(addedRoot),
				Severity: secposture.SeverityHigh,
			})
		}
	}

	// 4. SSH config regression or unexpected hash change -> high / medium
	sshRegressedHigh := isPassToFail(baseline.SSHPermitRootLogin, current.SSHPermitRootLogin) ||
		isPassToFail(baseline.SSHEmptyPasswords, current.SSHEmptyPasswords)
	sshRegressedMed := isPassToFail(baseline.SSHPasswordAuth, current.SSHPasswordAuth) ||
		isPassToFail(baseline.SSHMaxAuthTries, current.SSHMaxAuthTries) ||
		isPassToFail(baseline.SSHX11Forwarding, current.SSHX11Forwarding)
	sshImproved := isFailToPass(baseline.SSHPermitRootLogin, current.SSHPermitRootLogin) ||
		isFailToPass(baseline.SSHEmptyPasswords, current.SSHEmptyPasswords) ||
		isFailToPass(baseline.SSHPasswordAuth, current.SSHPasswordAuth) ||
		isFailToPass(baseline.SSHMaxAuthTries, current.SSHMaxAuthTries) ||
		isFailToPass(baseline.SSHX11Forwarding, current.SSHX11Forwarding)

	if sshRegressedHigh {
		entries = append(entries, PostureDriftEntry{
			Field:    "ssh.config_changed",
			Previous: "hardened",
			Current:  "root/empty-password regression",
			Severity: secposture.SeverityHigh,
		})
	} else if sshRegressedMed {
		entries = append(entries, PostureDriftEntry{
			Field:    "ssh.config_changed",
			Previous: "hardened",
			Current:  "sshd directive weakened",
			Severity: secposture.SeverityMedium,
		})
	} else if hashChanged(baseline.SSHDConfigHash, current.SSHDConfigHash) && !sshImproved {
		entries = append(entries, PostureDriftEntry{
			Field:    "ssh.config_changed",
			Previous: shortHash(baseline.SSHDConfigHash),
			Current:  shortHash(current.SSHDConfigHash),
			Severity: secposture.SeverityMedium,
		})
	}

	// 5. Sudoers regression or hash change -> high
	sudoRegressed := isPassToFail(baseline.AccountsSudoNoPasswdAll, current.AccountsSudoNoPasswdAll)
	sudoImproved := isFailToPass(baseline.AccountsSudoNoPasswdAll, current.AccountsSudoNoPasswdAll)
	if sudoRegressed {
		entries = append(entries, PostureDriftEntry{
			Field:    "accounts.sudoers_changed",
			Previous: baseline.AccountsSudoNoPasswdAll,
			Current:  "NOPASSWD ALL detected",
			Severity: secposture.SeverityHigh,
		})
	} else if hashChanged(baseline.SudoersHash, current.SudoersHash) && !sudoImproved {
		entries = append(entries, PostureDriftEntry{
			Field:    "accounts.sudoers_changed",
			Previous: shortHash(baseline.SudoersHash),
			Current:  shortHash(current.SudoersHash),
			Severity: secposture.SeverityHigh,
		})
	}

	// 6. New login-shell accounts added -> medium
	if len(baseline.LoginUsers) > 0 {
		if addedUsers := diffAdded(baseline.LoginUsers, current.LoginUsers); len(addedUsers) > 0 {
			entries = append(entries, PostureDriftEntry{
				Field:    "accounts.login_users_added",
				Previous: fmt.Sprintf("%d account(s)", len(baseline.LoginUsers)),
				Current:  "added: " + formatListOrNone(addedUsers),
				Severity: secposture.SeverityMedium,
			})
		}
	}

	// 7. Firewall active:* -> inactive (never on restricted) -> high
	if strings.HasPrefix(baseline.FirewallState, "active:") && current.FirewallState == "inactive" {
		entries = append(entries, PostureDriftEntry{
			Field:    "firewall.status",
			Previous: baseline.FirewallState,
			Current:  "inactive",
			Severity: secposture.SeverityHigh,
		})
	}

	// 8. Kernel sysctl regressions -> medium
	var sysctlRegressed []string
	if isPassToFail(baseline.KernelTCPSyncookies, current.KernelTCPSyncookies) {
		sysctlRegressed = append(sysctlRegressed, "tcp_syncookies")
	}
	if isPassToFail(baseline.KernelAcceptRedirects, current.KernelAcceptRedirects) {
		sysctlRegressed = append(sysctlRegressed, "accept_redirects")
	}
	if isPassToFail(baseline.KernelDmesgRestrict, current.KernelDmesgRestrict) {
		sysctlRegressed = append(sysctlRegressed, "dmesg_restrict")
	}
	if isPassToFail(baseline.KernelKptrRestrict, current.KernelKptrRestrict) {
		sysctlRegressed = append(sysctlRegressed, "kptr_restrict")
	}
	if len(sysctlRegressed) > 0 {
		entries = append(entries, PostureDriftEntry{
			Field:    "kernel.sysctl",
			Previous: "hardened",
			Current:  "weakened: " + strings.Join(sysctlRegressed, ", "),
			Severity: secposture.SeverityMedium,
		})
	}

	// 9. New listening ports added -> high (only when both sides have valid port data)
	if len(baseline.ListeningPorts) > 0 && len(current.ListeningPorts) > 0 {
		if addedPorts := diffAdded(baseline.ListeningPorts, current.ListeningPorts); len(addedPorts) > 0 {
			entries = append(entries, PostureDriftEntry{
				Field:    "network.listening_ports_added",
				Previous: fmt.Sprintf("%d port(s)", len(baseline.ListeningPorts)),
				Current:  "added: " + formatListOrNone(addedPorts),
				Severity: secposture.SeverityHigh,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		ri := secposture.SeverityRank(entries[i].Severity)
		rj := secposture.SeverityRank(entries[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return entries[i].Field < entries[j].Field
	})

	return len(entries) > 0, entries
}

// DetectPersistenceDrift compares current persistence items against baseline
// keyed by (Kind, Path). Added/modified items are critical (preload) or high
// (cron/systemd/startup) and set driftDetected=true; clean removals are logged
// as info without triggering driftDetected alone.
func DetectPersistenceDrift(
	baseline []PersistenceItem,
	current []PersistenceItem,
	restricted bool,
) (bool, []PersistenceDriftEntry) {
	baseMap := make(map[string]PersistenceItem, len(baseline))
	for _, b := range baseline {
		baseMap[b.Kind+"\x00"+b.Path] = b
	}
	currMap := make(map[string]PersistenceItem, len(current))
	for _, c := range current {
		currMap[c.Kind+"\x00"+c.Path] = c
	}

	entries := make([]PersistenceDriftEntry, 0)
	driftDetected := false

	for key, cur := range currMap {
		prev, existed := baseMap[key]
		if !existed {
			sev := persistenceChangeSeverity(cur.Kind)
			entries = append(entries, PersistenceDriftEntry{
				Kind:          cur.Kind,
				Path:          cur.Path,
				Change:        DriftChangeAdded,
				CurrentSHA256: cur.SHA256,
				Severity:      sev,
			})
			driftDetected = true
			continue
		}
		if prev.SHA256 != cur.SHA256 {
			sev := persistenceChangeSeverity(cur.Kind)
			entries = append(entries, PersistenceDriftEntry{
				Kind:           cur.Kind,
				Path:           cur.Path,
				Change:         DriftChangeModified,
				PreviousSHA256: prev.SHA256,
				CurrentSHA256:  cur.SHA256,
				Severity:       sev,
			})
			driftDetected = true
		}
	}

	for key, prev := range baseMap {
		if _, stillPresent := currMap[key]; stillPresent {
			continue
		}
		if restricted && isPrivilegedPersistencePath(prev.Path) {
			continue
		}
		entries = append(entries, PersistenceDriftEntry{
			Kind:           prev.Kind,
			Path:           prev.Path,
			Change:         DriftChangeRemoved,
			PreviousSHA256: prev.SHA256,
			Severity:       secposture.SeverityInfo,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		ri := secposture.SeverityRank(entries[i].Severity)
		rj := secposture.SeverityRank(entries[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if entries[i].Kind != entries[j].Kind {
			return entries[i].Kind < entries[j].Kind
		}
		return entries[i].Path < entries[j].Path
	})

	return driftDetected, entries
}

func persistenceChangeSeverity(kind string) string {
	if kind == PersistenceKindPreload {
		return secposture.SeverityCritical
	}
	return secposture.SeverityHigh
}

func isPrivilegedPersistencePath(path string) bool {
	return strings.HasPrefix(path, "/var/spool/cron") ||
		path == "/etc/ld.so.preload"
}

func isPassToFail(prev, cur string) bool {
	return prev == CheckStatusPass && cur == CheckStatusFail
}

func isFailToPass(prev, cur string) bool {
	return prev == CheckStatusFail && cur == CheckStatusPass
}

func hashChanged(prev, cur string) bool {
	if prev == "" || prev == CheckStatusRestricted || prev == "unknown" {
		return false
	}
	if cur == "" || cur == CheckStatusRestricted || cur == "unknown" {
		return false
	}
	return prev != cur
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func diffAdded(base, cur []string) []string {
	if len(cur) == 0 {
		return nil
	}
	baseSet := make(map[string]struct{}, len(base))
	for _, b := range base {
		baseSet[b] = struct{}{}
	}
	var added []string
	for _, c := range cur {
		if _, ok := baseSet[c]; !ok {
			added = append(added, c)
		}
	}
	sort.Strings(added)
	return added
}

func formatListOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	if len(items) > 3 {
		return fmt.Sprintf("%s (+%d more)", strings.Join(items[:3], ", "), len(items)-3)
	}
	return strings.Join(items, ", ")
}

func clonePostureFacts(f PostureFacts) PostureFacts {
	out := f
	if f.LoginUsers != nil {
		out.LoginUsers = append([]string(nil), f.LoginUsers...)
	}
	if f.ListeningPorts != nil {
		out.ListeningPorts = append([]string(nil), f.ListeningPorts...)
	}
	if f.RootKeyFingerprints != nil {
		out.RootKeyFingerprints = append([]string(nil), f.RootKeyFingerprints...)
	}
	if f.RevokedKeyFingerprints != nil {
		out.RevokedKeyFingerprints = append([]string(nil), f.RevokedKeyFingerprints...)
	}
	return out
}

func clonePersistenceItems(items []PersistenceItem) []PersistenceItem {
	if len(items) == 0 {
		return []PersistenceItem{}
	}
	out := make([]PersistenceItem, len(items))
	copy(out, items)
	return out
}
