package authwatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestZeroMistypedPasswordLeakInScriptAndParser(t *testing.T) {
	const secretPwd = "S3cr3tMistypedP@ssw0rd!"

	// 1. Static check: AuthWatchCollectorScript must never echo $0 or failed username on SUAR_AUTH_FAIL.
	if strings.Contains(AuthWatchCollectorScript, "sudo ") {
		t.Fatal("collector script must never invoke sudo")
	}
	if !strings.Contains(AuthWatchCollectorScript, `printf "SUAR_AUTH_FAIL\t%s\t%s\t%s\n", bucket, kind, ip`) {
		t.Fatal("collector script must emit only bucket, kind, and ip for SUAR_AUTH_FAIL")
	}

	// 2. Execute the actual awk extractor from AuthWatchCollectorScript via POSIX sh against
	// realistic sshd failed-login lines where a user accidentally typed a password at the username prompt.
	if shPath, err := exec.LookPath("sh"); err == nil {
		now := time.Now().UTC().Unix()
		sampleJournal := strings.Join([]string{
			fmt.Sprintf("%d.123456 host sshd[101]: Invalid user %s from 198.51.100.42 port 55112", now-120, secretPwd),
			fmt.Sprintf("%d.234567 host sshd[102]: Failed password for invalid user %s from 198.51.100.42 port 55112 ssh2", now-119, secretPwd),
			fmt.Sprintf("%d.345678 host sshd[103]: error: maximum authentication attempts exceeded for invalid user %s from 203.0.113.77 port 44123 ssh2 [preauth]", now-60, secretPwd),
			fmt.Sprintf("%d.456789 host sshd[104]: Accepted publickey for deploy from 100.64.0.10 port 50222 ssh2", now-30),
		}, "\n") + "\n"

		// Extract suar_auth_awk_unix function definition from AuthWatchCollectorScript and invoke it.
		fnStart := strings.Index(AuthWatchCollectorScript, "suar_auth_awk_unix()")
		fnEnd := strings.Index(AuthWatchCollectorScript, "suar_auth_awk_syslog()")
		if fnStart < 0 || fnEnd <= fnStart {
			t.Fatal("unable to locate suar_auth_awk_unix in collector script")
		}
		harness := AuthWatchCollectorScript[fnStart:fnEnd] + fmt.Sprintf("\nsuar_auth_awk_unix %d\n", now)
		cmd := exec.Command(shPath, "-c", harness)
		cmd.Stdin = strings.NewReader(sampleJournal)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh awk harness failed: %v\noutput: %s", err, string(out))
		}
		outStr := string(out)
		if strings.Contains(outStr, secretPwd) {
			t.Fatalf("mistyped password leaked in collector awk output:\n%s", outStr)
		}
		if strings.Contains(outStr, "Failed password") || strings.Contains(outStr, "Invalid user") {
			t.Fatalf("raw sshd log text leaked in collector awk output:\n%s", outStr)
		}
		if !strings.Contains(outStr, "SUAR_AUTH_FAIL\t1h\tinvalid_user\t198.51.100.42") {
			t.Fatalf("expected sanitized SUAR_AUTH_FAIL line, got:\n%s", outStr)
		}
		if !strings.Contains(outStr, "SUAR_AUTH_ACC\t") || !strings.Contains(outStr, "\tdeploy\tpublickey\t100.64.0.10") {
			t.Fatalf("expected SUAR_AUTH_ACC line, got:\n%s", outStr)
		}
	}

	// 3. Parser + JSON serialization check: even if untrusted extra columns carry secret bait,
	// parser ignores them and never emits them in JSON.
	raw := fmt.Sprintf(`SUAR_AUTH_BEGIN
SUAR_AUTH_LOG_SOURCE=journalctl
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	1h	invalid_user	198.51.100.42	%s
SUAR_AUTH_FAIL	24h	failed	203.0.113.77	%s
SUAR_AUTH_ACC	1767225000	deploy	publickey	100.64.0.10
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
deploy	1000	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=fail2ban
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=no
SUAR_AUTH_GUARD_BANNED=4
SUAR_AUTH_GUARD_JAILS=sshd
SUAR_AUTH_END
`, secretPwd, secretPwd)

	snap, err := ParseCollectorOutput([]byte(raw), time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseCollectorOutput: %v", err)
	}
	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if bytes.Contains(encoded, []byte(secretPwd)) {
		t.Fatalf("mistyped password leaked in serialized snapshot JSON: %s", string(encoded))
	}
}

func TestParseCollectorOutputMultiDistroFixtures(t *testing.T) {
	now := time.Now().UTC()

	t.Run("debian journalctl + fail2ban active", func(t *testing.T) {
		raw := `SUAR_AUTH_BEGIN
SUAR_AUTH_NOW_EPOCH=1767225600
SUAR_AUTH_LOG_SOURCE=journalctl
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	1h	failed	198.51.100.10
SUAR_AUTH_FAIL	1h	invalid_user	198.51.100.10
SUAR_AUTH_FAIL	24h	failed	198.51.100.10
SUAR_AUTH_FAIL	24h	failed	::ffff:203.0.113.5
SUAR_AUTH_ACC	1767225000	deploy	publickey	100.64.0.5
SUAR_AUTH_ACC	1767225300	root	password	198.51.100.99
SUAR_AUTH_WTMP	deploy	100.64.0.5	2026-12-31T08:00:00Z
SUAR_AUTH_WTMP	ops	100.64.0.8	2026-12-31T07:00:00Z
SUAR_AUTH_PASSWD_BEGIN
deploy	1000	/bin/bash
root	0	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=fail2ban
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=no
SUAR_AUTH_GUARD_BANNED=12
SUAR_AUTH_GUARD_JAILS=sshd, nginx-http-auth, sshd
SUAR_AUTH_GUARD_NOTE=
SUAR_AUTH_END`

		snap, err := ParseCollectorOutput([]byte(raw), now)
		if err != nil {
			t.Fatalf("ParseCollectorOutput: %v", err)
		}
		if snap.LogSource != LogSourceJournalctl || snap.LogSourceRestricted {
			t.Fatalf("log source = %q restricted=%v", snap.LogSource, snap.LogSourceRestricted)
		}
		if snap.FailedLogins1h != 2 || snap.FailedLogins24h != 4 {
			t.Fatalf("failed 1h=%d 24h=%d, want 2/4", snap.FailedLogins1h, snap.FailedLogins24h)
		}
		if snap.AcceptedLogins24h != 2 {
			t.Fatalf("accepted 24h = %d, want 2", snap.AcceptedLogins24h)
		}
		if len(snap.TopFailedIPs) != 2 || snap.TopFailedIPs[0].IP != "198.51.100.10" || snap.TopFailedIPs[1].IP != "203.0.113.5" {
			t.Fatalf("unexpected TopFailedIPs: %+v", snap.TopFailedIPs)
		}
		// Newest accepted login first, deduplicating wtmp deploy+100.64.0.5 while keeping ops+100.64.0.8.
		if len(snap.RecentLogins) != 3 {
			t.Fatalf("RecentLogins len = %d, want 3: %+v", len(snap.RecentLogins), snap.RecentLogins)
		}
		if snap.RecentLogins[0].OSUser != "root" || snap.RecentLogins[0].AuthMethod != "password" {
			t.Fatalf("expected newest accepted login first, got %+v", snap.RecentLogins[0])
		}
		if snap.RecentLogins[2].OSUser != "ops" || snap.RecentLogins[2].AuthMethod != "wtmp" {
			t.Fatalf("expected wtmp fallback entry, got %+v", snap.RecentLogins[2])
		}
		if snap.GuardStatus.Engine != GuardEngineFail2ban || !snap.GuardStatus.Active || snap.GuardStatus.BannedCount != 12 {
			t.Fatalf("unexpected guard status: %+v", snap.GuardStatus)
		}
		if len(snap.GuardStatus.Jails) != 2 || snap.GuardStatus.Jails[0] != "nginx-http-auth" || snap.GuardStatus.Jails[1] != "sshd" {
			t.Fatalf("unexpected sorted dedup jails: %+v", snap.GuardStatus.Jails)
		}
		if len(snap.KnownPasswdUsers) != 2 || snap.KnownPasswdUsers[0].Username != "deploy" || snap.KnownPasswdUsers[1].Username != "root" {
			t.Fatalf("expected sorted passwd users, got %+v", snap.KnownPasswdUsers)
		}
	})

	t.Run("rhel secure + crowdsec + useradd", func(t *testing.T) {
		raw := `SUAR_AUTH_BEGIN
SUAR_AUTH_LOG_SOURCE=secure
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	1h	failed	192.0.2.50
SUAR_AUTH_USERADD	backdoor	1005
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
backdoor	1005	/bin/sh
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=crowdsec
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=no
SUAR_AUTH_GUARD_BANNED=7
SUAR_AUTH_END`

		snap, err := ParseCollectorOutput([]byte(raw), now)
		if err != nil {
			t.Fatalf("ParseCollectorOutput: %v", err)
		}
		if snap.LogSource != LogSourceSecure || snap.GuardStatus.Engine != GuardEngineCrowdSec || snap.GuardStatus.BannedCount != 7 {
			t.Fatalf("unexpected rhel/crowdsec parse: %+v", snap)
		}
		if len(snap.NewUsersDetected) != 1 || snap.NewUsersDetected[0].Username != "backdoor" || snap.NewUsersDetected[0].Shell != "/bin/sh" {
			t.Fatalf("expected useradd event enriched with shell, got %+v", snap.NewUsersDetected)
		}
	})

	t.Run("whm csf lfd active with restricted csf.deny", func(t *testing.T) {
		raw := `SUAR_AUTH_BEGIN
SUAR_AUTH_LOG_SOURCE=secure
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=lfd
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=yes
SUAR_AUTH_GUARD_BANNED=0
SUAR_AUTH_GUARD_NOTE=/etc/csf/csf.deny requires elevated permissions
SUAR_AUTH_END`

		snap, err := ParseCollectorOutput([]byte(raw), now)
		if err != nil {
			t.Fatalf("ParseCollectorOutput: %v", err)
		}
		if snap.GuardStatus.Engine != GuardEngineLFD || !snap.GuardStatus.Active || !snap.GuardStatus.Restricted {
			t.Fatalf("unexpected LFD guard status: %+v", snap.GuardStatus)
		}
		if !strings.Contains(snap.GuardStatus.Note, "csf.deny") {
			t.Fatalf("expected LFD note, got %q", snap.GuardStatus.Note)
		}
	})

	t.Run("alpine messages + noisy MOTD banner", func(t *testing.T) {
		raw := `Welcome to Alpine Linux 3.21!
*** Authorized users only ***
SUAR_AUTH_BEGIN
SUAR_AUTH_LOG_SOURCE=messages
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	24h	failed	2001:db8::42
SUAR_AUTH_ACC	Dec 31 10:00:00	alpine	publickey	[2001:db8::1]
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/ash
alpine	1000	/bin/ash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=none
SUAR_AUTH_GUARD_ACTIVE=no
SUAR_AUTH_END
Trailing SSH logout message`

		snap, err := ParseCollectorOutput([]byte(raw), now)
		if err != nil {
			t.Fatalf("ParseCollectorOutput: %v", err)
		}
		if snap.LogSource != LogSourceMessages || snap.FailedLogins24h != 1 || snap.TopFailedIPs[0].IP != "2001:db8::42" {
			t.Fatalf("unexpected alpine parse: %+v", snap)
		}
		if len(snap.RecentLogins) != 1 || snap.RecentLogins[0].SourceIP != "2001:db8::1" {
			t.Fatalf("unexpected IPv6 login: %+v", snap.RecentLogins)
		}
	})

	t.Run("non-root wtmp_only restricted log source", func(t *testing.T) {
		raw := `SUAR_AUTH_BEGIN
SUAR_AUTH_LOG_SOURCE=wtmp_only
SUAR_AUTH_LOG_RESTRICTED=yes
SUAR_AUTH_FAIL	1h	failed	198.51.100.1
SUAR_AUTH_WTMP	ops	100.64.0.2	2026-12-31T09:00:00Z
SUAR_AUTH_WTMP	reboot	0.0.0.0	2026-12-31T08:00:00Z
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
ops	1000	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=none
SUAR_AUTH_GUARD_ACTIVE=no
SUAR_AUTH_END`

		snap, err := ParseCollectorOutput([]byte(raw), now)
		if err != nil {
			t.Fatalf("ParseCollectorOutput: %v", err)
		}
		if !snap.LogSourceRestricted || snap.FailedLogins1h != 0 || snap.FailedLogins24h != 0 || len(snap.TopFailedIPs) != 0 {
			t.Fatalf("restricted log source must zero failed metrics: %+v", snap)
		}
		if len(snap.RecentLogins) != 1 || snap.RecentLogins[0].OSUser != "ops" || snap.AcceptedLogins24h != 1 {
			t.Fatalf("wtmp logins should still parse under restricted logs: %+v", snap.RecentLogins)
		}
		if len(snap.KnownPasswdUsers) != 2 {
			t.Fatalf("passwd users should still parse: %+v", snap.KnownPasswdUsers)
		}
	})
}

func TestParseCollectorOutputSafetyBoundsAndTop10Sorting(t *testing.T) {
	now := time.Now().UTC()

	// Missing BEGIN/END -> ErrInvalidOutput.
	if _, err := ParseCollectorOutput([]byte("ssh: connection refused"), now); !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("missing markers err = %v, want ErrInvalidOutput", err)
	}
	if _, err := ParseCollectorOutput([]byte("SUAR_AUTH_BEGIN\nSUAR_AUTH_LOG_SOURCE=auth.log\n"), now); !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("missing END err = %v, want ErrInvalidOutput", err)
	}

	// Output > 64 KiB safely truncated without panic -> missing END returns ErrInvalidOutput.
	oversized := "SUAR_AUTH_BEGIN\n" + strings.Repeat("SUAR_AUTH_FAIL\t1h\tfailed\t198.51.100.1\n", 3000) + "SUAR_AUTH_END\n"
	if len(oversized) <= MaxAuthWatchOutputBytes {
		t.Fatalf("expected oversized fixture > 64 KiB, got %d", len(oversized))
	}
	if _, err := ParseCollectorOutput([]byte(oversized), now); !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("truncated >64KiB without END err = %v, want ErrInvalidOutput", err)
	}

	// Top 10 deterministic sorting + invalid/unspecified IP filtering + XSS/CRLF sanitization.
	var sb strings.Builder
	sb.WriteString("SUAR_AUTH_BEGIN\nSUAR_AUTH_LOG_SOURCE=auth.log\nSUAR_AUTH_LOG_RESTRICTED=no\n")
	// Malformed IPs that must be silently dropped.
	for _, bad := range []string{"-", "0.0.0.0", "::", "not-an-ip", "<script>alert(1)</script>"} {
		sb.WriteString("SUAR_AUTH_FAIL\t1h\tfailed\t" + bad + "\n")
	}
	// 12 valid distinct IPs with varying 1h & 24h counts.
	for i := 1; i <= 12; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		for k := 0; k < i; k++ {
			sb.WriteString("SUAR_AUTH_FAIL\t1h\tfailed\t" + ip + "\n")
		}
		sb.WriteString("SUAR_AUTH_FAIL\t24h\tfailed\t" + ip + "\n")
	}
	sb.WriteString("SUAR_AUTH_GUARD_ENGINE=fail2ban\nSUAR_AUTH_GUARD_ACTIVE=yes\nSUAR_AUTH_GUARD_NOTE=line1\x00\x07line2\nSUAR_AUTH_END\n")

	snap, err := ParseCollectorOutput([]byte(sb.String()), now)
	if err != nil {
		t.Fatalf("ParseCollectorOutput: %v", err)
	}
	if len(snap.TopFailedIPs) != MaxTopFailedIPs {
		t.Fatalf("TopFailedIPs len = %d, want %d", len(snap.TopFailedIPs), MaxTopFailedIPs)
	}
	if snap.TopFailedIPs[0].IP != "198.51.100.12" || snap.TopFailedIPs[0].Count1h != 12 || snap.TopFailedIPs[0].Count24h != 13 {
		t.Fatalf("unexpected #1 TopFailedIP: %+v", snap.TopFailedIPs[0])
	}
	if snap.TopFailedIPs[9].IP != "198.51.100.3" {
		t.Fatalf("unexpected #10 TopFailedIP: %+v", snap.TopFailedIPs[9])
	}
	if strings.ContainsAny(snap.GuardStatus.Note, "\x00\x07\r\n") {
		t.Fatalf("guard note not sanitized: %q", snap.GuardStatus.Note)
	}
}

func TestValidateTrustedCIDRAndIPNormalization(t *testing.T) {
	cidr, label, err := ValidateTrustedCIDRInput("100.64.1.5/10", "  NetBird Mesh  ")
	if err != nil {
		t.Fatalf("ValidateTrustedCIDRInput: %v", err)
	}
	if cidr != "100.64.0.0/10" || label != "NetBird Mesh" {
		t.Fatalf("got (%q, %q), want (100.64.0.0/10, NetBird Mesh)", cidr, label)
	}

	cidr, _, err = ValidateTrustedCIDRInput("::ffff:203.0.113.5/128", "Single IPv4-mapped")
	if err != nil || cidr != "203.0.113.5/32" {
		t.Fatalf("IPv4-mapped CIDR = (%q, %v), want 203.0.113.5/32", cidr, err)
	}

	for _, bad := range []struct {
		cidr, label string
	}{
		{"", "Office"},
		{"100.64.0.1", "Missing prefix"},
		{"not-a-cidr/24", "Bad"},
		{"100.64.0.0/10", "   "},
		{"100.64.0.0/10", strings.Repeat("a", 121)},
	} {
		if _, _, err := ValidateTrustedCIDRInput(bad.cidr, bad.label); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for (%q, %q), got %v", bad.cidr, bad.label, err)
		}
	}

	if _, ip, ok := ParseNormalizedIP("[2001:db8::1]"); !ok || ip != "2001:db8::1" {
		t.Fatalf("bracketed IPv6 = (%q, %v)", ip, ok)
	}
	if _, ip, ok := ParseNormalizedIP("fe80::1%eth0"); !ok || ip != "fe80::1" {
		t.Fatalf("zoned IPv6 = (%q, %v)", ip, ok)
	}
	if _, _, ok := ParseNormalizedIP("0.0.0.0"); ok {
		t.Fatal("unspecified 0.0.0.0 must be rejected")
	}
}

func TestEvaluateAnomaliesEngine(t *testing.T) {
	now := time.Now().UTC()
	trusted := []TrustedCIDR{
		{ID: 1, CIDR: "100.64.0.0/10", Label: "NetBird"},
	}

	// 1. First scan auto-baseline -> zero anomalies, returns seedIPs.
	first := ServerAuthSnapshot{
		RecentLogins: []AcceptedLogin{
			{OSUser: "deploy", SourceIP: "100.64.0.10", AuthMethod: "publickey"},
			{OSUser: "ops", SourceIP: "198.51.100.20", AuthMethod: "publickey"},
		},
		KnownPasswdUsers: []PasswdUserFact{
			{Username: "deploy", UID: 1000, Shell: "/bin/bash"},
			{Username: "root", UID: 0, Shell: "/bin/bash"},
		},
		NewUsersDetected: []NewLinuxUser{
			{Username: "deploy", UID: 1000, Source: "useradd_log"},
		},
		GuardStatus: GuardStatus{Engine: GuardEngineFail2ban, Active: true},
	}
	seedIPs := EvaluateAnomalies(nil, &first, nil, trusted)
	if !first.BaselineInitialized || first.AnomalyDetected || len(first.Anomalies) != 0 || len(first.NewUsersDetected) != 0 {
		t.Fatalf("first scan must auto-baseline silently: %+v", first)
	}
	if len(seedIPs) != 2 || seedIPs[0] != "100.64.0.10" || seedIPs[1] != "198.51.100.20" {
		t.Fatalf("unexpected seedIPs: %v", seedIPs)
	}
	if !first.RecentLogins[0].IsTrusted || first.RecentLogins[1].IsTrusted {
		t.Fatalf("unexpected trusted flags on first scan: %+v", first.RecentLogins)
	}

	knownIPs := []KnownLoginIP{
		{ServerID: 1, SourceIP: "198.51.100.20", FirstSeenAt: now, LastSeenAt: now},
	}

	// 2. Subsequent scan:
	// - New IP inside NetBird trusted CIDR (100.64.5.9) -> NO anomaly.
	// - New non-root IP (203.0.113.88) -> high.
	// - New root IP (203.0.113.99) -> critical.
	// - New non-root user (dev) -> high; new UID 0 user (shadowroot) -> critical.
	// - Guard fail2ban active -> inactive -> high.
	second := ServerAuthSnapshot{
		RecentLogins: []AcceptedLogin{
			{OSUser: "deploy", SourceIP: "100.64.5.9", AuthMethod: "publickey"},
			{OSUser: "deploy", SourceIP: "203.0.113.88", AuthMethod: "publickey"},
			{OSUser: "root", SourceIP: "203.0.113.99", AuthMethod: "password"},
		},
		KnownPasswdUsers: []PasswdUserFact{
			{Username: "deploy", UID: 1000, Shell: "/bin/bash"},
			{Username: "dev", UID: 1001, Shell: "/bin/bash"},
			{Username: "root", UID: 0, Shell: "/bin/bash"},
			{Username: "shadowroot", UID: 0, Shell: "/bin/sh"},
		},
		GuardStatus: GuardStatus{Engine: GuardEngineNone, Active: false},
	}
	EvaluateAnomalies(&first, &second, knownIPs, trusted)
	if !second.AnomalyDetected {
		t.Fatal("expected anomalies on second scan")
	}
	// Expected 5 anomalies: 2 critical (root IP, UID 0 user) + 3 high (deploy IP, dev user, guard_degraded).
	if len(second.Anomalies) != 5 {
		t.Fatalf("anomalies count = %d, want 5: %+v", len(second.Anomalies), second.Anomalies)
	}
	if second.Anomalies[0].Severity != "critical" || second.Anomalies[1].Severity != "critical" {
		t.Fatalf("expected critical anomalies sorted first: %+v", second.Anomalies)
	}
	if !second.RecentLogins[0].IsTrusted || second.RecentLogins[0].IsNewIP {
		t.Fatalf("NetBird IP should be trusted and not new: %+v", second.RecentLogins[0])
	}
	if !second.RecentLogins[1].IsNewIP || !second.RecentLogins[2].IsNewIP {
		t.Fatalf("unknown IPs must have IsNewIP=true: %+v", second.RecentLogins)
	}
	// KnownPasswdUsers must retain previous baseline (2 users) until Acknowledge.
	if len(second.KnownPasswdUsers) != 2 {
		t.Fatalf("KnownPasswdUsers should preserve baseline until ack, got %d", len(second.KnownPasswdUsers))
	}

	// 3. ReevaluateLoginIPAnomalies when adding 203.0.113.0/24 clears both IP anomalies
	// while preserving auth.new_linux_user and auth.guard_degraded!
	expandedTrusted := append(trusted, TrustedCIDR{ID: 2, CIDR: "203.0.113.0/24", Label: "Office"})
	if !ReevaluateLoginIPAnomalies(&second, knownIPs, expandedTrusted) {
		t.Fatal("expected ReevaluateLoginIPAnomalies to report change")
	}
	if len(second.Anomalies) != 3 {
		t.Fatalf("expected 3 remaining non-IP anomalies, got %d: %+v", len(second.Anomalies), second.Anomalies)
	}
	for _, a := range second.Anomalies {
		if a.Code == AnomalyNewLoginIP {
			t.Fatalf("unexpected remaining IP anomaly after trusting CIDR: %+v", a)
		}
	}

	// 4. Guard none -> none and active -> restricted must NOT trigger auth.guard_degraded.
	noneBase := ServerAuthSnapshot{
		BaselineInitialized: true,
		KnownPasswdUsers:    first.KnownPasswdUsers,
		GuardStatus:         GuardStatus{Engine: GuardEngineNone, Active: false},
	}
	noneNext := ServerAuthSnapshot{
		KnownPasswdUsers: first.KnownPasswdUsers,
		GuardStatus:      GuardStatus{Engine: GuardEngineNone, Active: false},
	}
	EvaluateAnomalies(&noneBase, &noneNext, knownIPs, trusted)
	if noneNext.AnomalyDetected {
		t.Fatalf("none -> none must not trigger guard_degraded: %+v", noneNext.Anomalies)
	}

	restrictedNext := ServerAuthSnapshot{
		KnownPasswdUsers: first.KnownPasswdUsers,
		GuardStatus:      GuardStatus{Engine: GuardEngineFail2ban, Active: false, Restricted: true},
	}
	EvaluateAnomalies(&first, &restrictedNext, knownIPs, trusted)
	if restrictedNext.AnomalyDetected {
		t.Fatalf("active -> restricted must not trigger guard_degraded: %+v", restrictedNext.Anomalies)
	}

	// 5. Nil guards, no-op CIDR re-evaluation, useradd_log-only user, and IPv4-mapped trusted prefix.
	if EvaluateAnomalies(nil, nil, nil, nil) != nil {
		t.Fatal("nil current should return nil")
	}
	if ReevaluateLoginIPAnomalies(nil, nil, nil) {
		t.Fatal("nil snapshot should return false")
	}
	if ReevaluateLoginIPAnomalies(&ServerAuthSnapshot{BaselineInitialized: false}, nil, nil) {
		t.Fatal("uninitialized snapshot should return false")
	}
	if ReevaluateLoginIPAnomalies(&second, knownIPs, expandedTrusted) {
		t.Fatal("second re-evaluation with identical CIDRs should report unchanged")
	}

	useraddOnly := ServerAuthSnapshot{
		KnownPasswdUsers: first.KnownPasswdUsers,
		NewUsersDetected: []NewLinuxUser{{Username: "ghost", UID: 1099, Source: "useradd_log"}},
		RecentLogins: []AcceptedLogin{
			{OSUser: "ops", SourceIP: "203.0.113.5", AuthMethod: "other"},
			{OSUser: "ops", SourceIP: "198.51.100.80", AuthMethod: "keyboard-interactive"},
			{OSUser: "ops", SourceIP: "198.51.100.81", AuthMethod: "keyboard-interactive"},
		},
		GuardStatus: GuardStatus{Engine: GuardEngineFail2ban, Active: true},
	}
	mappedTrusted := []TrustedCIDR{
		{CIDR: "invalid-cidr"},
		{CIDR: "::ffff:203.0.113.0/120"},
	}
	EvaluateAnomalies(&first, &useraddOnly, knownIPs, mappedTrusted)
	if !useraddOnly.AnomalyDetected || len(useraddOnly.Anomalies) != 3 {
		t.Fatalf("expected 3 anomalies (2 new IPs + 1 useradd_log user), got %+v", useraddOnly.Anomalies)
	}
}

func TestParseCollectorOutputEdgeCasesAndCaps(t *testing.T) {
	// Zero now defaults to UTC; malformed lines are skipped cleanly; >30 logins & >32 jails capped.
	var sb strings.Builder
	sb.WriteString("SUAR_AUTH_BEGIN\n")
	sb.WriteString("SUAR_AUTH_LOG_SOURCE=unknown_src\n")
	sb.WriteString("SUAR_AUTH_LOG_RESTRICTED=no\n")
	sb.WriteString("SUAR_AUTH_FAIL\t1h\n")
	sb.WriteString("SUAR_AUTH_ACC\tshort\n")
	sb.WriteString("SUAR_AUTH_ACC\t1767225000\tbad user\tpublickey\t198.51.100.1\n")
	sb.WriteString("SUAR_AUTH_ACC\t1767225000\tops\tkeyboard-interactive\tbad-ip\n")
	sb.WriteString("SUAR_AUTH_ACC\t\tops\tunknown-method\t198.51.100.2\n")
	for i := 1; i <= 35; i++ {
		sb.WriteString(fmt.Sprintf("SUAR_AUTH_ACC\t2026-12-31T10:%02d:00Z\tuser%d\tkeyboard-interactive\t198.51.100.%d\n", i%60, i, i))
	}
	sb.WriteString("SUAR_AUTH_WTMP\tshort\n")
	sb.WriteString("SUAR_AUTH_WTMP\tbad user\t198.51.100.9\t2026-12-31T10:00:00Z\n")
	sb.WriteString("SUAR_AUTH_WTMP\tops\tnot-an-ip\t2026-12-31T10:00:00Z\n")
	sb.WriteString("SUAR_AUTH_USERADD\tshort\n")
	sb.WriteString("SUAR_AUTH_USERADD\tbad user\t1000\n")
	sb.WriteString("SUAR_AUTH_USERADD\ttest\t-5\n")
	sb.WriteString("SUAR_AUTH_PASSWD_BEGIN\n")
	sb.WriteString("malformed-line\n")
	sb.WriteString("bad user\t1000\t/bin/sh\n")
	sb.WriteString("neg\t-1\t/bin/sh\n")
	sb.WriteString("root\t0\t/bin/bash\n")
	sb.WriteString("SUAR_AUTH_PASSWD_END\n")
	jails := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		jails = append(jails, fmt.Sprintf("jail-%02d", i))
	}
	sb.WriteString("SUAR_AUTH_GUARD_ENGINE=fail2ban\n")
	sb.WriteString("SUAR_AUTH_GUARD_ACTIVE=yes\n")
	sb.WriteString("SUAR_AUTH_GUARD_JAILS=" + strings.Join(jails, ",") + "\n")
	sb.WriteString("SUAR_AUTH_END\n")

	snap, err := ParseCollectorOutput([]byte(sb.String()), time.Time{})
	if err != nil {
		t.Fatalf("ParseCollectorOutput: %v", err)
	}
	if snap.AuditedAt.IsZero() || snap.LogSource != LogSourceWtmpOnly {
		t.Fatalf("unexpected defaults: auditedAt=%v logSource=%q", snap.AuditedAt, snap.LogSource)
	}
	if len(snap.RecentLogins) != MaxRecentLogins {
		t.Fatalf("RecentLogins len = %d, want cap %d", len(snap.RecentLogins), MaxRecentLogins)
	}
	if len(snap.GuardStatus.Jails) != 32 {
		t.Fatalf("Jails len = %d, want cap 32", len(snap.GuardStatus.Jails))
	}
	if len(snap.KnownPasswdUsers) != 1 || snap.KnownPasswdUsers[0].Username != "root" {
		t.Fatalf("expected only valid root passwd entry, got %+v", snap.KnownPasswdUsers)
	}
}
