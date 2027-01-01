package authwatch

import (
	"fmt"
	"net/netip"
	"sort"

	"suar/internal/secposture"
)

// EvaluateAnomalies evaluates authentication & login anomalies on current
// relative to the previous snapshot, per-server known login IPs, and fleet
// trusted CIDRs.
//
// On the first scan (prev == nil || !prev.BaselineInitialized), it performs
// a silent auto-baseline (zero alert storm on upgrade) and returns the unique
// source IPs to seed into server_known_login_ips.
func EvaluateAnomalies(
	prev *ServerAuthSnapshot,
	current *ServerAuthSnapshot,
	knownIPs []KnownLoginIP,
	trustedCIDRs []TrustedCIDR,
) (seedIPs []string) {
	if current == nil {
		return nil
	}

	prefixes := parseTrustedPrefixes(trustedCIDRs)
	knownSet := buildKnownIPSet(knownIPs)

	// First scan: auto-baseline silently.
	if prev == nil || !prev.BaselineInitialized {
		current.BaselineInitialized = true
		current.AnomalyDetected = false
		current.Anomalies = []AuthAnomaly{}
		current.NewUsersDetected = []NewLinuxUser{}

		seenIPs := make(map[string]struct{})
		for i := range current.RecentLogins {
			ip := current.RecentLogins[i].SourceIP
			current.RecentLogins[i].IsNewIP = false
			current.RecentLogins[i].IsTrusted = matchesAnyPrefix(ip, prefixes)
			if _, normIP, ok := ParseNormalizedIP(ip); ok {
				seenIPs[normIP] = struct{}{}
			}
		}
		seedIPs = make([]string, 0, len(seenIPs))
		for ip := range seenIPs {
			seedIPs = append(seedIPs, ip)
		}
		sort.Strings(seedIPs)
		return seedIPs
	}

	current.BaselineInitialized = true
	anomalies := make([]AuthAnomaly, 0)

	// 1. Detect logins from unknown, untrusted source IPs.
	anomalies = append(anomalies, evaluateLoginIPAnomalies(current.RecentLogins, knownSet, prefixes)...)

	// 2. Detect newly created or newly observed Linux user accounts.
	prevUsers := make(map[string]PasswdUserFact, len(prev.KnownPasswdUsers))
	for _, u := range prev.KnownPasswdUsers {
		prevUsers[u.Username] = u
	}

	newUsersByName := make(map[string]NewLinuxUser)
	if len(prevUsers) > 0 {
		for _, u := range current.KnownPasswdUsers {
			if _, existed := prevUsers[u.Username]; !existed {
				newUsersByName[u.Username] = NewLinuxUser{
					Username: u.Username,
					UID:      u.UID,
					Shell:    u.Shell,
					Source:   "passwd_diff",
				}
			}
		}
		for _, u := range current.NewUsersDetected {
			if _, existed := prevUsers[u.Username]; existed {
				continue
			}
			if _, already := newUsersByName[u.Username]; !already {
				newUsersByName[u.Username] = u
			}
		}
		// Keep baseline KnownPasswdUsers unchanged until explicit Acknowledge so
		// unacknowledged new users remain visible across subsequent 15m scans.
		current.KnownPasswdUsers = append([]PasswdUserFact(nil), prev.KnownPasswdUsers...)
	}

	newUsers := make([]NewLinuxUser, 0, len(newUsersByName))
	for _, u := range newUsersByName {
		newUsers = append(newUsers, u)
	}
	sort.Slice(newUsers, func(i, j int) bool {
		if (newUsers[i].UID == 0) != (newUsers[j].UID == 0) {
			return newUsers[i].UID == 0
		}
		return newUsers[i].Username < newUsers[j].Username
	})
	current.NewUsersDetected = newUsers

	for _, u := range newUsers {
		sev := secposture.SeverityHigh
		title := fmt.Sprintf("New Linux user account detected: %s", u.Username)
		if u.UID == 0 {
			sev = secposture.SeverityCritical
			title = fmt.Sprintf("New UID 0 (root-equivalent) account detected: %s", u.Username)
		}
		detail := fmt.Sprintf("Account %s (UID %d, source: %s) was not present in the accepted /etc/passwd baseline.", u.Username, u.UID, u.Source)
		if u.Shell != "" {
			detail = fmt.Sprintf("Account %s (UID %d, shell: %s, source: %s) was not present in the accepted /etc/passwd baseline.", u.Username, u.UID, u.Shell, u.Source)
		}
		anomalies = append(anomalies, AuthAnomaly{
			Code:        AnomalyNewLinuxUser,
			Severity:    sev,
			Title:       title,
			Detail:      detail,
			Subject:     u.Username,
			Remediation: "Verify that this account creation was authorized. Remove unexpected accounts immediately or acknowledge the baseline.",
		})
	}

	// 3. Detect brute-force guard degradation (active -> inactive while not restricted).
	if prev.GuardStatus.Active &&
		prev.GuardStatus.Engine != "" &&
		prev.GuardStatus.Engine != GuardEngineNone &&
		!current.GuardStatus.Active &&
		!current.GuardStatus.Restricted {
		anomalies = append(anomalies, AuthAnomaly{
			Code:        AnomalyGuardDegraded,
			Severity:    secposture.SeverityHigh,
			Title:       fmt.Sprintf("Brute-force guard %s is no longer active", prev.GuardStatus.Engine),
			Detail:      fmt.Sprintf("Previously active protection daemon (%s) now reports inactive (engine: %s).", prev.GuardStatus.Engine, current.GuardStatus.Engine),
			Subject:     prev.GuardStatus.Engine,
			Remediation: fmt.Sprintf("Inspect and restart the %s service on the server to restore automated brute-force protection.", prev.GuardStatus.Engine),
		})
	}

	sortAnomalies(anomalies)
	current.Anomalies = anomalies
	current.AnomalyDetected = len(anomalies) > 0
	return nil
}

// ReevaluateLoginIPAnomalies re-evaluates only auth.new_login_ip anomalies on
// an existing snapshot (used when a new fleet Trusted CIDR is added), preserving
// non-IP anomalies such as auth.new_linux_user and auth.guard_degraded.
func ReevaluateLoginIPAnomalies(
	snap *ServerAuthSnapshot,
	knownIPs []KnownLoginIP,
	trustedCIDRs []TrustedCIDR,
) bool {
	if snap == nil || !snap.BaselineInitialized {
		return false
	}
	prefixes := parseTrustedPrefixes(trustedCIDRs)
	knownSet := buildKnownIPSet(knownIPs)

	kept := make([]AuthAnomaly, 0, len(snap.Anomalies))
	oldIPAnomalyCount := 0
	for _, a := range snap.Anomalies {
		if a.Code == AnomalyNewLoginIP {
			oldIPAnomalyCount++
			continue
		}
		kept = append(kept, a)
	}

	oldFlags := make([]bool, len(snap.RecentLogins))
	oldTrusted := make([]bool, len(snap.RecentLogins))
	for i, l := range snap.RecentLogins {
		oldFlags[i] = l.IsNewIP
		oldTrusted[i] = l.IsTrusted
	}

	newIPAnomalies := evaluateLoginIPAnomalies(snap.RecentLogins, knownSet, prefixes)
	changed := len(newIPAnomalies) != oldIPAnomalyCount
	if !changed {
		for i, l := range snap.RecentLogins {
			if l.IsNewIP != oldFlags[i] || l.IsTrusted != oldTrusted[i] {
				changed = true
				break
			}
		}
	}

	if !changed {
		return false
	}

	combined := append(kept, newIPAnomalies...)
	sortAnomalies(combined)
	snap.Anomalies = combined
	snap.AnomalyDetected = len(combined) > 0
	return true
}

func evaluateLoginIPAnomalies(
	logins []AcceptedLogin,
	knownSet map[string]struct{},
	prefixes []netip.Prefix,
) []AuthAnomaly {
	var anomalies []AuthAnomaly
	seenPair := make(map[string]struct{})

	for i := range logins {
		ip := logins[i].SourceIP
		trusted := matchesAnyPrefix(ip, prefixes)
		logins[i].IsTrusted = trusted
		_, known := knownSet[ip]
		if known || trusted {
			logins[i].IsNewIP = false
			continue
		}
		logins[i].IsNewIP = true

		pairKey := logins[i].OSUser + "\x00" + ip
		if _, dup := seenPair[pairKey]; dup {
			continue
		}
		seenPair[pairKey] = struct{}{}

		sev := secposture.SeverityHigh
		title := fmt.Sprintf("Login from new IP %s as %s", ip, logins[i].OSUser)
		if logins[i].OSUser == "root" {
			sev = secposture.SeverityCritical
			title = fmt.Sprintf("Root login from new IP %s", ip)
		}
		method := logins[i].AuthMethod
		if method == "" {
			method = "ssh"
		}
		anomalies = append(anomalies, AuthAnomaly{
			Code:        AnomalyNewLoginIP,
			Severity:    sev,
			Title:       title,
			Detail:      fmt.Sprintf("Successful %s login for user %s from previously unseen source IP %s (not in known login IPs or trusted CIDRs).", method, logins[i].OSUser, ip),
			Subject:     ip,
			Remediation: "Confirm this login is legitimate. If expected, acknowledge the baseline or add the network range to Trusted CIDRs; otherwise rotate credentials and block the IP.",
		})
	}
	return anomalies
}

func parseTrustedPrefixes(cidrs []TrustedCIDR) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c.CIDR)
		if err != nil || !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out
}

func buildKnownIPSet(knownIPs []KnownLoginIP) map[string]struct{} {
	set := make(map[string]struct{}, len(knownIPs))
	for _, k := range knownIPs {
		if _, norm, ok := ParseNormalizedIP(k.SourceIP); ok {
			set[norm] = struct{}{}
		}
	}
	return set
}

func matchesAnyPrefix(ip string, prefixes []netip.Prefix) bool {
	addr, _, ok := ParseNormalizedIP(ip)
	if !ok {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func sortAnomalies(anomalies []AuthAnomaly) {
	sort.SliceStable(anomalies, func(i, j int) bool {
		ri := secposture.SeverityRank(anomalies[i].Severity)
		rj := secposture.SeverityRank(anomalies[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if anomalies[i].Code != anomalies[j].Code {
			return anomalies[i].Code < anomalies[j].Code
		}
		if anomalies[i].Subject != anomalies[j].Subject {
			return anomalies[i].Subject < anomalies[j].Subject
		}
		return anomalies[i].Title < anomalies[j].Title
	})
}
