package hardening

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"

	"suar/internal/database"
	"suar/internal/secposture"
)

func mustGenerateEd25519AuthorizedKey(t *testing.T, comment string) (line string, fp string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey ed25519: %v", err)
	}
	raw := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		raw += " " + comment
	}
	return raw, ssh.FingerprintSHA256(sshPub)
}

func mustGenerateRSAAuthorizedKey(t *testing.T, bits int, comment string) (line string, fp string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa-%d: %v", bits, err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey rsa-%d: %v", bits, err)
	}
	raw := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		raw += " " + comment
	}
	return raw, ssh.FingerprintSHA256(sshPub)
}

func mustGenerateECDSAAuthorizedKey(t *testing.T, comment string) (line string, fp string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa-p256: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey ecdsa: %v", err)
	}
	raw := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		raw += " " + comment
	}
	return raw, ssh.FingerprintSHA256(sshPub)
}

// mustMakeSyntheticDSAAuthorizedKey builds a syntactically valid RFC 4253 ssh-dss
// public key wire blob (1024-bit prime p) without importing deprecated crypto/dsa.
func mustMakeSyntheticDSAAuthorizedKey(t *testing.T, comment string) (line string, fp string) {
	t.Helper()
	writeStr := func(buf *[]byte, s []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(s)))
		*buf = append(*buf, hdr[:]...)
		*buf = append(*buf, s...)
	}
	writeMPInt := func(buf *[]byte, n *big.Int) {
		b := n.Bytes()
		if len(b) > 0 && b[0]&0x80 != 0 {
			b = append([]byte{0x00}, b...)
		}
		writeStr(buf, b)
	}
	p := new(big.Int).Lsh(big.NewInt(1), 1023)
	p.Add(p, big.NewInt(12345))
	q := new(big.Int).Lsh(big.NewInt(1), 159)
	q.Add(q, big.NewInt(17))
	g := big.NewInt(2)
	y := big.NewInt(42)

	var wire []byte
	writeStr(&wire, []byte("ssh-dss"))
	writeMPInt(&wire, p)
	writeMPInt(&wire, q)
	writeMPInt(&wire, g)
	writeMPInt(&wire, y)

	sum := sha256.Sum256(wire)
	fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	raw := fmt.Sprintf("ssh-dss %s %s", base64.StdEncoding.EncodeToString(wire), comment)
	return raw, fp
}

func TestCollectorScriptZeroSecretAndPrivateKeyLeak(t *testing.T) {
	forbidden := []string{
		"id_rsa",
		"id_ed25519",
		"id_ecdsa",
		"id_dsa",
		"*.pem",
		"*.key",
		"cat /etc/shadow",
		"cat /etc/sudoers",
		"sudo ",
		"/tmp/",
		"mktemp",
	}
	lower := strings.ToLower(HardeningCollectorScript)
	for _, bad := range forbidden {
		if strings.Contains(lower, bad) {
			t.Fatalf("HardeningCollectorScript must not reference %q", bad)
		}
	}
	for _, req := range []string{
		"SUAR_SEC_SSHD_CONFIG_HASH=",
		"SUAR_SEC_SUDOERS_HASH=",
		"SUAR_SEC_LOGIN_USERS=",
		"SUAR_SEC_AUTHKEYS_BEGIN",
		"SUAR_SEC_AUTHKEYS_END",
		"SUAR_SEC_PERSIST_BEGIN",
		"SUAR_SEC_PERSIST_END",
		"/etc/ld.so.preload",
	} {
		if !strings.Contains(HardeningCollectorScript, req) {
			t.Fatalf("HardeningCollectorScript missing required token %q", req)
		}
	}
}

func TestAuthorizedKeysParserAllKeyTypesOptionsSanitizationAndCaps(t *testing.T) {
	edLine, edFP := mustGenerateEd25519AuthorizedKey(t, "alice@corp\r\n<script>alert(1)</script>")
	rsa4096Line, rsa4096FP := mustGenerateRSAAuthorizedKey(t, 4096, "ops-strong")
	rsa1024Line, rsa1024FP := mustGenerateRSAAuthorizedKey(t, 1024, "legacy-weak")
	ecdsaLine, ecdsaFP := mustGenerateECDSAAuthorizedKey(t, "ci-runner")
	dsaLine, dsaFP := mustMakeSyntheticDSAAuthorizedKey(t, "ancient-dsa")

	// Key line with options carrying embedded secrets inside command="" and environment="".
	secretOptLine := `command="/usr/local/bin/deploy --token=SUPER_SECRET_TOKEN",environment="API_KEY=SECRET_123",no-pty,restrict ` + edLine

	rawLines := []string{
		"root\t/root/.ssh/authorized_keys\t" + secretOptLine,
		"root\t/root/.ssh/authorized_keys\t" + secretOptLine, // duplicate -> deduplicated
		"deploy\t/home/deploy/.ssh/authorized_keys\t" + rsa4096Line,
		"deploy\t/home/deploy/.ssh/authorized_keys\t" + rsa1024Line,
		"ci\t/home/ci/.ssh/authorized_keys\t" + ecdsaLine,
		"legacy\t/home/legacy/.ssh/authorized_keys\t" + dsaLine,
		"broken\t/home/broken/.ssh/authorized_keys\tnot-a-valid-ssh-key-line",
		"malformed-no-tabs",
	}

	parsed := ParseAuthorizedKeysLines(rawLines)
	if len(parsed) != 5 {
		t.Fatalf("parsed count = %d, want 5 (dedup + malformed skipped): %+v", len(parsed), parsed)
	}

	byFP := make(map[string]AuthorizedKeyEntry, len(parsed))
	for _, k := range parsed {
		byFP[k.FingerprintSHA256] = k
	}

	edEntry := byFP[edFP]
	if edEntry.KeyType != ssh.KeyAlgoED25519 || edEntry.KeyBits != 256 || edEntry.IsWeak {
		t.Fatalf("unexpected ed25519 entry: %+v", edEntry)
	}
	if strings.Contains(edEntry.OptionsFlags, "SUPER_SECRET_TOKEN") || strings.Contains(edEntry.OptionsFlags, "SECRET_123") {
		t.Fatalf("secret leaked into OptionsFlags: %q", edEntry.OptionsFlags)
	}
	if edEntry.OptionsFlags != "command,environment,no-pty,restrict" {
		t.Fatalf("OptionsFlags = %q, want command,environment,no-pty,restrict", edEntry.OptionsFlags)
	}
	if strings.ContainsAny(edEntry.Comment, "\r\n") {
		t.Fatalf("CRLF survived in comment: %q", edEntry.Comment)
	}

	if r4 := byFP[rsa4096FP]; r4.KeyBits != 4096 || r4.IsWeak {
		t.Fatalf("rsa-4096 should be strong: %+v", r4)
	}
	if r1 := byFP[rsa1024FP]; r1.KeyBits != 1024 || !r1.IsWeak {
		t.Fatalf("rsa-1024 should be weak: %+v", r1)
	}
	if ec := byFP[ecdsaFP]; ec.KeyBits != 256 || ec.IsWeak {
		t.Fatalf("ecdsa-p256 should be strong: %+v", ec)
	}
	if ds := byFP[dsaFP]; ds.KeyType != "ssh-dss" || ds.KeyBits != 1024 || !ds.IsWeak {
		t.Fatalf("ssh-dss should be weak 1024-bit: %+v", ds)
	}

	// Verify MaxAuthorizedKeysPerServer (200) cap.
	many := make([]string, 0, 210)
	for i := 0; i < 210; i++ {
		many = append(many, fmt.Sprintf("u%03d\t/home/u%03d/.ssh/authorized_keys\t%s", i, i, edLine))
	}
	capped := ParseAuthorizedKeysLines(many)
	if len(capped) != MaxAuthorizedKeysPerServer {
		t.Fatalf("capped keys = %d, want %d", len(capped), MaxAuthorizedKeysPerServer)
	}
}

func TestPersistenceParserLDPreloadCriticalAndDriftRules(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// Non-empty /etc/ld.so.preload triggers critical finding persistence.ld_so_preload_present -> F / <=39.
	stdout := strings.TrimSpace(strings.Replace(fixtureDebian12Hardened, "SUAR_SEC_END", `
SUAR_SEC_SSHD_CONFIG_HASH=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
SUAR_SEC_SUDOERS_HASH=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
SUAR_SEC_LOGIN_USERS=root,suar
SUAR_SEC_AUTHKEYS_BEGIN
SUAR_SEC_AUTHKEYS_END
SUAR_SEC_AUTHKEYS_TRUNCATED=no
SUAR_SEC_AUTHKEYS_RESTRICTED=yes
SUAR_SEC_PERSIST_BEGIN
preload	/etc/ld.so.preload	root	1111111111111111111111111111111111111111111111111111111111111111	ld.so.preload
systemd	/etc/systemd/system/custom.service	root	2222222222222222222222222222222222222222222222222222222222222222	-/usr/local/bin/agent --secret=LEAK
SUAR_SEC_PERSIST_END
SUAR_SEC_PERSIST_TRUNCATED=no
SUAR_SEC_PERSIST_RESTRICTED=yes
SUAR_SEC_END`, 1))

	snap, err := EvaluateOutput(stdout, EvaluateOptions{ServerID: 1, Now: now})
	if err != nil {
		t.Fatalf("EvaluateOutput: %v", err)
	}
	if snap.Grade != secposture.GradeF || snap.Score > 39 {
		t.Fatalf("ld.so.preload must cap grade F <= 39, got %s/%d", snap.Grade, snap.Score)
	}
	if !snap.AuthorizedKeysRestricted || !snap.PersistenceRestricted {
		t.Fatalf("expected restricted flags true: auth=%v persist=%v", snap.AuthorizedKeysRestricted, snap.PersistenceRestricted)
	}
	foundPreload := false
	for _, f := range snap.Findings {
		if f.Code == CodePersistenceLDPreload && f.Severity == secposture.SeverityCritical {
			foundPreload = true
		}
	}
	if !foundPreload {
		t.Fatalf("missing critical %s finding: %+v", CodePersistenceLDPreload, snap.Findings)
	}
	for _, p := range snap.PersistenceItems {
		if p.Kind == PersistenceKindSystemd && (strings.Contains(p.ExecSummary, "LEAK") || p.ExecSummary != "/usr/local/bin/agent") {
			t.Fatalf("systemd ExecSummary leaked args or wrong token: %q", p.ExecSummary)
		}
	}

	// Persistence Drift rules:
	base := []PersistenceItem{
		{Kind: PersistenceKindCron, Path: "/etc/cron.d/backup", SHA256: "aaa"},
		{Kind: PersistenceKindCron, Path: "/var/spool/cron/crontabs/root", SHA256: "bbb"},
		{Kind: PersistenceKindSystemd, Path: "/etc/systemd/system/app.service", SHA256: "ccc"},
	}

	// 1. Clean removal ONLY -> info entry, persistence_drift_detected = false!
	cleanRemoved := []PersistenceItem{
		{Kind: PersistenceKindCron, Path: "/var/spool/cron/crontabs/root", SHA256: "bbb"},
		{Kind: PersistenceKindSystemd, Path: "/etc/systemd/system/app.service", SHA256: "ccc"},
	}
	drifted, entries := DetectPersistenceDrift(base, cleanRemoved, false)
	if drifted || len(entries) != 1 || entries[0].Change != DriftChangeRemoved || entries[0].Severity != secposture.SeverityInfo {
		t.Fatalf("clean removal should be info with drift=false: drifted=%v entries=%+v", drifted, entries)
	}

	// 2. Non-root restricted hides missing /var/spool/cron/crontabs/root without false drift.
	restrictedView := []PersistenceItem{
		{Kind: PersistenceKindCron, Path: "/etc/cron.d/backup", SHA256: "aaa"},
		{Kind: PersistenceKindSystemd, Path: "/etc/systemd/system/app.service", SHA256: "ccc"},
	}
	drifted, entries = DetectPersistenceDrift(base, restrictedView, true)
	if drifted || len(entries) != 0 {
		t.Fatalf("restricted spool cron disappearance must not emit drift: drifted=%v entries=%+v", drifted, entries)
	}

	// 3. Added cron + modified systemd + added preload -> drift=true with critical first, then high.
	compromised := []PersistenceItem{
		{Kind: PersistenceKindPreload, Path: "/etc/ld.so.preload", SHA256: "evil"},
		{Kind: PersistenceKindCron, Path: "/etc/cron.d/backup", SHA256: "aaa"},
		{Kind: PersistenceKindCron, Path: "/etc/cron.d/miner", SHA256: "ddd"},
		{Kind: PersistenceKindCron, Path: "/var/spool/cron/crontabs/root", SHA256: "bbb"},
		{Kind: PersistenceKindSystemd, Path: "/etc/systemd/system/app.service", SHA256: "modified-sha"},
	}
	drifted, entries = DetectPersistenceDrift(base, compromised, false)
	if !drifted || len(entries) != 3 {
		t.Fatalf("expected 3 persistence drift entries, got drifted=%v entries=%+v", drifted, entries)
	}
	if entries[0].Kind != PersistenceKindPreload || entries[0].Severity != secposture.SeverityCritical {
		t.Fatalf("first entry should be critical preload, got %+v", entries[0])
	}
}

func TestPostureDriftRegressionsImprovementsAndRestricted(t *testing.T) {
	base := PostureFacts{
		SSHPermitRootLogin:      CheckStatusPass,
		SSHPasswordAuth:         CheckStatusPass,
		SSHEmptyPasswords:       CheckStatusPass,
		SSHMaxAuthTries:         CheckStatusPass,
		SSHX11Forwarding:        CheckStatusPass,
		AccountsExtraUIDZero:    CheckStatusPass,
		AccountsSudoNoPasswdAll: CheckStatusPass,
		FirewallState:           "active:ufw",
		KernelTCPSyncookies:     CheckStatusPass,
		KernelAcceptRedirects:   CheckStatusPass,
		KernelDmesgRestrict:     CheckStatusPass,
		KernelKptrRestrict:      CheckStatusPass,
		SSHDConfigHash:          "1111111111111111",
		SudoersHash:             "2222222222222222",
		LoginUsers:              []string{"root", "suar"},
		ListeningPorts:          []string{"tcp/22", "tcp/443"},
		RootKeyFingerprints:     []string{"SHA256:rootkey1"},
	}

	// 1. Multiple regressions trigger accurate drift severities.
	regressed := base
	regressed.RevokedKeyFingerprints = []string{"SHA256:revoked1"}
	regressed.AccountsExtraUIDZero = CheckStatusFail
	regressed.RootKeyFingerprints = []string{"SHA256:rootkey1", "SHA256:rootkey2"}
	regressed.SSHPermitRootLogin = CheckStatusFail
	regressed.SudoersHash = "3333333333333333"
	regressed.LoginUsers = []string{"backdoor", "root", "suar"}
	regressed.FirewallState = "inactive"
	regressed.KernelKptrRestrict = CheckStatusFail
	regressed.ListeningPorts = []string{"tcp/22", "tcp/3306", "tcp/443"}

	drifted, summary := DetectPostureDrift(base, regressed, false)
	if !drifted {
		t.Fatal("expected posture drift on regressions")
	}
	seenFields := make(map[string]string, len(summary))
	for _, e := range summary {
		seenFields[e.Field] = e.Severity
	}
	wantFields := map[string]string{
		"ssh.revoked_key_present":       secposture.SeverityCritical,
		"accounts.extra_uid_zero":       secposture.SeverityCritical,
		"ssh.root_authorized_keys":      secposture.SeverityHigh,
		"ssh.config_changed":            secposture.SeverityHigh,
		"accounts.sudoers_changed":      secposture.SeverityHigh,
		"firewall.status":               secposture.SeverityHigh,
		"network.listening_ports_added": secposture.SeverityHigh,
		"accounts.login_users_added":    secposture.SeverityMedium,
		"kernel.sysctl":                 secposture.SeverityMedium,
	}
	for f, wantSev := range wantFields {
		if got := seenFields[f]; got != wantSev {
			t.Fatalf("field %s severity = %q, want %q (all=%+v)", f, got, wantSev, summary)
		}
	}

	// 2. Pure hardening improvement (fail -> pass, port closed, user removed) MUST NOT trigger drift.
	weakBase := base
	weakBase.SSHPasswordAuth = CheckStatusFail
	weakBase.AccountsSudoNoPasswdAll = CheckStatusFail
	weakBase.ListeningPorts = []string{"tcp/22", "tcp/3306", "tcp/443"}
	weakBase.LoginUsers = []string{"olduser", "root", "suar"}

	improved := weakBase
	improved.SSHPasswordAuth = CheckStatusPass
	improved.SSHDConfigHash = "9999999999999999"
	improved.AccountsSudoNoPasswdAll = CheckStatusPass
	improved.SudoersHash = "8888888888888888"
	improved.ListeningPorts = []string{"tcp/22", "tcp/443"}
	improved.LoginUsers = []string{"root", "suar"}

	drifted, summary = DetectPostureDrift(weakBase, improved, false)
	if drifted || len(summary) != 0 {
		t.Fatalf("hardening improvements must not trigger drift: drifted=%v summary=%+v", drifted, summary)
	}

	// 3. Transitions to "restricted" MUST NOT trigger false drift.
	restricted := base
	restricted.SSHPermitRootLogin = CheckStatusRestricted
	restricted.SSHDConfigHash = CheckStatusRestricted
	restricted.AccountsSudoNoPasswdAll = CheckStatusRestricted
	restricted.SudoersHash = CheckStatusRestricted
	restricted.FirewallState = CheckStatusRestricted
	restricted.KernelKptrRestrict = CheckStatusRestricted
	restricted.RootKeyFingerprints = []string{"SHA256:rootkey1", "SHA256:unverified"}

	drifted, summary = DetectPostureDrift(base, restricted, true)
	if drifted || len(summary) != 0 {
		t.Fatalf("transition to restricted must not trigger drift: drifted=%v summary=%+v", drifted, summary)
	}
}

func TestMigration0042AndDriftKeysStoreLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Part A: Upgrade migration 0041 -> 0042 defaults, idempotency, and CHECK constraints.
	bareDB := database.OpenBareTestDB(t)
	allMigs := database.Migrations()
	entries, err := fs.ReadDir(allMigs, ".")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	upTo41 := fstest.MapFS{}
	upTo42 := fstest.MapFS{}
	var m42SQL string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := fs.ReadFile(allMigs, entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		if strings.HasPrefix(entry.Name(), "0042_") {
			m42SQL = string(data)
			upTo42[entry.Name()] = &fstest.MapFile{Data: data}
			continue
		}
		if entry.Name() > "0042_" {
			continue
		}
		upTo41[entry.Name()] = &fstest.MapFile{Data: data}
		upTo42[entry.Name()] = &fstest.MapFile{Data: data}
	}
	if m42SQL == "" {
		t.Fatal("migration 0042 not found")
	}
	if _, err := database.Migrate(ctx, bareDB, upTo41); err != nil {
		t.Fatalf("migrate to 41: %v", err)
	}
	preSrvID := seedTestServer(t, bareDB, "pre42-srv", "10.42.0.1", "Debian 12")
	applied, err := database.Migrate(ctx, bareDB, upTo42)
	if err != nil || len(applied) != 1 || applied[0] != 42 {
		t.Fatalf("apply migration 42: applied=%v err=%v", applied, err)
	}
	// Idempotent re-execution.
	if _, err := bareDB.ExecContext(ctx, m42SQL); err != nil {
		t.Fatalf("migration 0042 not idempotent: %v", err)
	}
	var driftFlag, persistFlag bool
	var keysCount int
	if err := bareDB.QueryRowContext(ctx, `
		SELECT security_drift_detected, security_persistence_drift, authorized_keys_count
		FROM servers WHERE id = $1`, preSrvID).Scan(&driftFlag, &persistFlag, &keysCount); err != nil {
		t.Fatalf("query pre42 defaults: %v", err)
	}
	if driftFlag || persistFlag || keysCount != 0 {
		t.Fatalf("unexpected defaults: drift=%v persist=%v keys=%d", driftFlag, persistFlag, keysCount)
	}
	// CHECK constraints.
	if _, err := bareDB.ExecContext(ctx, `UPDATE servers SET authorized_keys_count = -1 WHERE id = $1`, preSrvID); err == nil {
		t.Fatal("expected CHECK violation for negative authorized_keys_count")
	}
	if _, err := bareDB.ExecContext(ctx, `
		INSERT INTO ssh_known_keys (fingerprint_sha256, label, status)
		VALUES ('SHA256:badstatus1234567890', 'Bad', 'unknown')`); err == nil {
		t.Fatal("expected CHECK violation for invalid ssh_known_keys.status")
	}
	if _, err := bareDB.ExecContext(ctx, `
		INSERT INTO ssh_known_keys (fingerprint_sha256, label, status)
		VALUES ('SHA256:blanklabel1234567890', '   ', 'trusted')`); err == nil {
		t.Fatal("expected CHECK violation for blank ssh_known_keys.label")
	}

	// Part B: Full Store lifecycle on OpenTestDB.
	db := database.OpenTestDB(t)
	store := NewStore(db)
	t0 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	t1 := t0.Add(2 * time.Hour)
	store.now = func() time.Time { return t1 }

	adminID := seedTestUser(t, db, "v340-admin", "admin")
	srv1 := seedTestServer(t, db, "alpha-01", "10.60.0.1", "Debian 12")
	srv2 := seedTestServer(t, db, "beta-02", "10.60.0.2", "Ubuntu 24.04")

	edLine1, fp1 := mustGenerateEd25519AuthorizedKey(t, "alice@ops")
	rsaWeakLine, fpWeak := mustGenerateRSAAuthorizedKey(t, 1024, "old-root-key")

	// 1. Initial audit on srv1 (auto-baseline) with 2 authorized keys + 1 cron item.
	snap1T0, err := Evaluate(RawTelemetry{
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
		RunningKernel:     "6.1.0",
		LatestKernel:      "6.1.0",
		RebootRequired:    "no",
		SecurityUpdates:   "0",
		SSHDConfigHash:    "aaaa1111aaaa1111",
		SudoersHash:       "bbbb2222bbbb2222",
		LoginUsers:        "root,suar",
		AuthKeysLines: []string{
			"suar\t/home/suar/.ssh/authorized_keys\t" + edLine1,
			"root\t/root/.ssh/authorized_keys\t" + rsaWeakLine,
		},
		PersistLines: []string{
			"cron\t/etc/cron.d/daily-backup\troot\t1111\t",
		},
	}, EvaluateOptions{ServerID: srv1, Now: t0, ListeningPorts: []string{"tcp/22", "tcp/443"}})
	if err != nil {
		t.Fatalf("Evaluate srv1 t0: %v", err)
	}
	savedT0, err := store.UpsertServerSecuritySnapshot(ctx, snap1T0)
	if err != nil {
		t.Fatalf("Upsert srv1 t0: %v", err)
	}
	if savedT0.DriftDetected || savedT0.PersistenceDriftDetected || savedT0.BaselineHash == "" {
		t.Fatalf("first audit must auto-baseline cleanly: drift=%v pdrift=%v bhash=%q",
			savedT0.DriftDetected, savedT0.PersistenceDriftDetected, savedT0.BaselineHash)
	}
	if len(savedT0.AuthorizedKeys) != 2 {
		t.Fatalf("expected 2 authorized keys, got %d", len(savedT0.AuthorizedKeys))
	}

	// Also audit srv2 with only fp1 so fleet scoping can be tested.
	snap2T0, err := Evaluate(RawTelemetry{
		SSHPermitRoot: "no", SSHPasswordAuth: "no", SSHEmptyPasswords: "no",
		SSHMaxAuthTries: "4", SSHX11Forwarding: "no", ExtraUID0Count: "0",
		ShadowEmpty: "0", SudoNoPasswdAll: "no", Firewall: "active:ufw",
		SysctlSyncookies: "1", SysctlRedirects: "0", SysctlDmesg: "1", SysctlKptr: "1",
		MAC: "apparmor:enabled", RunningKernel: "6.1.0", LatestKernel: "6.1.0",
		RebootRequired: "no", SecurityUpdates: "0",
		AuthKeysLines: []string{"suar\t/home/suar/.ssh/authorized_keys\t" + edLine1},
	}, EvaluateOptions{ServerID: srv2, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertServerSecuritySnapshot(ctx, snap2T0); err != nil {
		t.Fatal(err)
	}

	// 2. Second audit on srv1 at t1:
	//    - preserves first_seen_at == t0 for fp1 while updating last_seen_at == t1
	//    - introduces SSH regression + new cron persistence -> sets BOTH drift flags!
	snap1T1, err := Evaluate(RawTelemetry{
		SSHPermitRoot:     "yes", // regression!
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
		RunningKernel:     "6.1.0",
		LatestKernel:      "6.1.0",
		RebootRequired:    "no",
		SecurityUpdates:   "0",
		SSHDConfigHash:    "cccc3333cccc3333",
		SudoersHash:       "bbbb2222bbbb2222",
		LoginUsers:        "root,suar",
		AuthKeysLines: []string{
			"suar\t/home/suar/.ssh/authorized_keys\t" + edLine1,
			"root\t/root/.ssh/authorized_keys\t" + rsaWeakLine,
		},
		PersistLines: []string{
			"cron\t/etc/cron.d/daily-backup\troot\t1111\t",
			"cron\t/etc/cron.d/rogue\troot\t9999\t",
		},
	}, EvaluateOptions{ServerID: srv1, Now: t1, ListeningPorts: []string{"tcp/22", "tcp/443"}})
	if err != nil {
		t.Fatal(err)
	}
	savedT1, err := store.UpsertServerSecuritySnapshot(ctx, snap1T1)
	if err != nil {
		t.Fatalf("Upsert srv1 t1: %v", err)
	}
	if !savedT1.DriftDetected || !savedT1.PersistenceDriftDetected {
		t.Fatalf("expected both posture and persistence drift: drift=%v pdrift=%v", savedT1.DriftDetected, savedT1.PersistenceDriftDetected)
	}
	for _, k := range savedT1.AuthorizedKeys {
		if k.FingerprintSHA256 == fp1 {
			if k.FirstSeenAt == nil || !k.FirstSeenAt.Equal(t0) || k.LastSeenAt == nil || !k.LastSeenAt.Equal(t1) {
				t.Fatalf("first_seen_at not preserved on upsert: first=%v (want %v) last=%v (want %v)", k.FirstSeenAt, t0, k.LastSeenAt, t1)
			}
		}
	}

	// 3. AcceptServerSecurityBaseline: invalid scope -> error; posture -> clears posture only; persistence -> clears persistence.
	if _, err := store.AcceptServerSecurityBaseline(ctx, srv1, "invalid"); !errors.Is(err, ErrInvalidBaselineScope) {
		t.Fatalf("invalid scope err = %v, want ErrInvalidBaselineScope", err)
	}
	afterPostureAccept, err := store.AcceptServerSecurityBaseline(ctx, srv1, BaselineScopePosture)
	if err != nil {
		t.Fatalf("AcceptServerSecurityBaseline posture: %v", err)
	}
	if afterPostureAccept.DriftDetected || !afterPostureAccept.PersistenceDriftDetected {
		t.Fatalf("posture accept should leave persistence drift active: drift=%v pdrift=%v",
			afterPostureAccept.DriftDetected, afterPostureAccept.PersistenceDriftDetected)
	}
	afterPersistAccept, err := store.AcceptServerSecurityBaseline(ctx, srv1, BaselineScopePersistence)
	if err != nil {
		t.Fatalf("AcceptServerSecurityBaseline persistence: %v", err)
	}
	if afterPersistAccept.PersistenceDriftDetected {
		t.Fatal("persistence accept must clear persistence_drift_detected")
	}

	// 4. UpsertKnownSSHKey(revoked) on fp1 -> atomically recomputes BOTH srv1 and srv2!
	//    srv2 drops from Grade A (100) to Grade F (<=39) with drift_detected = true!
	savedKey, affectedIDs, err := store.UpsertKnownSSHKey(ctx, KnownSSHKey{
		FingerprintSHA256: fp1,
		Label:             "Alice Former Laptop",
		Owner:             "alice",
		Status:            KeyStatusRevoked,
		Notes:             "Offboarded employee",
		UpdatedBy:         &adminID,
	})
	if err != nil {
		t.Fatalf("UpsertKnownSSHKey revoked: %v", err)
	}
	if savedKey.Status != KeyStatusRevoked || len(affectedIDs) != 2 {
		t.Fatalf("savedKey=%+v affected=%v, want revoked affecting 2 servers", savedKey, affectedIDs)
	}
	srv2AfterRevoke, err := store.GetServerSecuritySnapshot(ctx, srv2)
	if err != nil {
		t.Fatalf("GetServerSecuritySnapshot srv2 after revoke: %v", err)
	}
	if srv2AfterRevoke.Grade != secposture.GradeF || srv2AfterRevoke.Score > 39 || !srv2AfterRevoke.DriftDetected {
		t.Fatalf("srv2 must drop to F with drift after key revoked: grade=%s score=%d drift=%v",
			srv2AfterRevoke.Grade, srv2AfterRevoke.Score, srv2AfterRevoke.DriftDetected)
	}

	// 5. ListFleetAuthorizedKeys scoping and filters.
	emptyKeys, err := store.ListFleetAuthorizedKeys(ctx, FleetAuthorizedKeysFilter{AllowedServerIDs: []int64{}})
	if err != nil || emptyKeys.Summary.TotalUniqueKeys != 0 || len(emptyKeys.Keys) != 0 {
		t.Fatalf("empty scope must return 0 keys: %+v err=%v", emptyKeys, err)
	}

	allKeys, err := store.ListFleetAuthorizedKeys(ctx, FleetAuthorizedKeysFilter{AllowedServerIDs: nil})
	if err != nil {
		t.Fatalf("ListFleetAuthorizedKeys all: %v", err)
	}
	if allKeys.Summary.TotalUniqueKeys != 2 || allKeys.Summary.RevokedCount != 1 ||
		allKeys.Summary.UnclassifiedCount != 1 || allKeys.Summary.RootAccessCount != 1 || allKeys.Summary.WeakCount != 1 {
		t.Fatalf("unexpected fleet keys summary: %+v", allKeys.Summary)
	}
	// Revoked key sorts first and spans 2 servers.
	if allKeys.Keys[0].FingerprintSHA256 != fp1 || allKeys.Keys[0].ServerCount != 2 {
		t.Fatalf("unexpected first key: %+v", allKeys.Keys[0])
	}

	// Scoped to srv2 only -> only fp1 visible (not fpWeak on srv1).
	scopedKeys, err := store.ListFleetAuthorizedKeys(ctx, FleetAuthorizedKeysFilter{AllowedServerIDs: []int64{srv2}})
	if err != nil || len(scopedKeys.Keys) != 1 || scopedKeys.Keys[0].FingerprintSHA256 != fp1 {
		t.Fatalf("scoped keys leaked srv1: %+v err=%v", scopedKeys, err)
	}

	// Filters: RootOnly + WeakOnly + Query.
	weakRootKeys, err := store.ListFleetAuthorizedKeys(ctx, FleetAuthorizedKeysFilter{
		RootOnly: true, WeakOnly: true, Query: "old-root",
	})
	if err != nil || len(weakRootKeys.Keys) != 1 || weakRootKeys.Keys[0].FingerprintSHA256 != fpWeak {
		t.Fatalf("weak+root+query filter failed: %+v err=%v", weakRootKeys, err)
	}

	// Verify ListFleetSecurityPosture reports v3.4.0 aggregates.
	fleetPosture, err := store.ListFleetSecurityPosture(ctx, nil)
	if err != nil {
		t.Fatalf("ListFleetSecurityPosture: %v", err)
	}
	if fleetPosture.Summary.RevokedKeysPresent != 1 || fleetPosture.Summary.UnclassifiedAuthorizedKeys != 1 || fleetPosture.Summary.ServersWithSecurityDrift < 1 {
		t.Fatalf("unexpected v3.4.0 fleet posture summary: %+v", fleetPosture.Summary)
	}

	// 6. DeleteKnownSSHKey -> removes revoked classification and restores srv2 back to Grade A (100), drift=false!
	delAffected, err := store.DeleteKnownSSHKey(ctx, fp1)
	if err != nil || len(delAffected) != 2 {
		t.Fatalf("DeleteKnownSSHKey: affected=%v err=%v", delAffected, err)
	}
	srv2Restored, err := store.GetServerSecuritySnapshot(ctx, srv2)
	if err != nil {
		t.Fatal(err)
	}
	if srv2Restored.Grade != secposture.GradeA || srv2Restored.Score != 100 || srv2Restored.DriftDetected {
		t.Fatalf("srv2 should restore to A/100 drift=false after DeleteKnownSSHKey: grade=%s score=%d drift=%v",
			srv2Restored.Grade, srv2Restored.Score, srv2Restored.DriftDetected)
	}
	if _, err := store.DeleteKnownSSHKey(ctx, fp1); !errors.Is(err, ErrKnownKeyNotFound) {
		t.Fatalf("repeat DeleteKnownSSHKey err = %v, want ErrKnownKeyNotFound", err)
	}

	// 7. ON DELETE CASCADE removes server_authorized_keys when server is deleted.
	if _, err := db.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, srv1); err != nil {
		t.Fatal(err)
	}
	var leftoverKeys int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_authorized_keys WHERE server_id = $1`, srv1).Scan(&leftoverKeys); err != nil {
		t.Fatal(err)
	}
	if leftoverKeys != 0 {
		t.Fatalf("ON DELETE CASCADE left %d rows in server_authorized_keys", leftoverKeys)
	}

	// 8. Additional store edge cases: unaudited/missing baseline accept, 0-key sync, trusted filter, and LIKE escaping.
	if _, err := store.AcceptServerSecurityBaseline(ctx, 999999, BaselineScopeAll); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("AcceptServerSecurityBaseline missing server = %v, want ErrServerNotFound", err)
	}
	unauditedSrv := seedTestServer(t, db, "unaudited-42", "10.60.0.99", "Debian 12")
	if _, err := store.AcceptServerSecurityBaseline(ctx, unauditedSrv, ""); !errors.Is(err, ErrServerSecuritySnapshotNotFound) {
		t.Fatalf("AcceptServerSecurityBaseline unaudited = %v, want ErrServerSecuritySnapshotNotFound", err)
	}
	if _, err := store.AcceptServerSecurityBaseline(ctx, srv2, BaselineScopeAll); err != nil {
		t.Fatalf("AcceptServerSecurityBaseline all: %v", err)
	}
	// Mark fp1 trusted and filter by status=trusted and LIKE metacharacters.
	if _, _, err := store.UpsertKnownSSHKey(ctx, KnownSSHKey{
		FingerprintSHA256: fp1,
		Label:             "Trusted Ops 100%_Key",
		Owner:             "ops",
		Status:            KeyStatusTrusted,
	}); err != nil {
		t.Fatalf("UpsertKnownSSHKey trusted: %v", err)
	}
	trustedRes, err := store.ListFleetAuthorizedKeys(ctx, FleetAuthorizedKeysFilter{
		Status: KeyStatusTrusted,
		Query:  "100%_Key",
	})
	if err != nil || len(trustedRes.Keys) != 1 || trustedRes.Keys[0].FingerprintSHA256 != fp1 {
		t.Fatalf("trusted+escaped LIKE filter failed: %+v err=%v", trustedRes, err)
	}
	// Syncing 0 authorized keys removes all rows for srv2.
	snap2Zero, err := EvaluateOutput(fixtureDebian12Hardened, EvaluateOptions{ServerID: srv2, Now: t1.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertServerSecuritySnapshot(ctx, snap2Zero); err != nil {
		t.Fatalf("UpsertServerSecuritySnapshot 0 keys: %v", err)
	}
	if res, err := store.ListFleetAuthorizedKeys(ctx, FleetAuthorizedKeysFilter{AllowedServerIDs: []int64{srv2}}); err != nil || len(res.Keys) != 0 {
		t.Fatalf("expected 0 keys after empty sync, got %+v err=%v", res, err)
	}
}

func TestValidationDSAOptionsPersistenceAndDriftEdgeCases(t *testing.T) {
	// ValidateBaselineScope
	if s, err := ValidateBaselineScope(""); err != nil || s != BaselineScopeAll {
		t.Fatalf("empty scope = %q, %v", s, err)
	}
	// ValidateKnownSSHKeyInput rejections
	badKeys := []KnownSSHKey{
		{FingerprintSHA256: "MD5:bad", Label: "x", Status: KeyStatusTrusted},
		{FingerprintSHA256: "SHA256:abcdefghijklmnop", Label: "  ", Status: KeyStatusTrusted},
		{FingerprintSHA256: "SHA256:abcdefghijklmnop", Label: "ok", Owner: strings.Repeat("o", 121), Status: KeyStatusTrusted},
		{FingerprintSHA256: "SHA256:abcdefghijklmnop", Label: "ok", Status: "invalid"},
		{FingerprintSHA256: "SHA256:abcdefghijklmnop", Label: "ok", Status: KeyStatusTrusted, Notes: strings.Repeat("n", 501)},
	}
	for i, bk := range badKeys {
		if _, err := ValidateKnownSSHKeyInput(bk); !errors.Is(err, ErrInvalidKnownKey) {
			t.Fatalf("badKey[%d] err = %v, want ErrInvalidKnownKey", i, err)
		}
	}

	// Legacy DSA with quoted options & escaped quotes + malformed lines.
	dsaLine, dsaFP := mustMakeSyntheticDSAAuthorizedKey(t, "legacy-opt")
	withOpts := `command="echo \"hi,there\"",no-pty,restrict ` + dsaLine
	parsed := ParseAuthorizedKeysLines([]string{
		"root\t/root/.ssh/authorized_keys\t" + withOpts,
		"root\t/root/.ssh/authorized_keys\tssh-dss !!!notbase64!!!",
		"root\t/root/.ssh/authorized_keys\tno-pty ssh-dss ",
	})
	if len(parsed) != 1 || parsed[0].FingerprintSHA256 != dsaFP || parsed[0].OptionsFlags != "command,no-pty,restrict" {
		t.Fatalf("unexpected DSA options parse: %+v", parsed)
	}

	// ParsePersistenceLines dedup, invalid kind, and 150-item cap.
	var persistLines []string
	persistLines = append(persistLines,
		"badkind\t/etc/foo\troot\taaa\t",
		"cron\t\troot\taaa\t",
		"cron\t/etc/cron.d/dup\troot\taaa\t",
		"cron\t/etc/cron.d/dup\troot\taaa\t",
	)
	for i := 0; i < 160; i++ {
		persistLines = append(persistLines, fmt.Sprintf("cron\t/etc/cron.d/job-%03d\troot\taaa\t", i))
	}
	if pItems := ParsePersistenceLines(persistLines); len(pItems) != MaxPersistenceItemsPerServer {
		t.Fatalf("capped persistence items = %d, want %d", len(pItems), MaxPersistenceItemsPerServer)
	}

	// Posture drift: medium SSH regression, pure sshd_config hash drift, and >3 items formatting.
	base := PostureFacts{
		SSHPermitRootLogin: CheckStatusPass,
		SSHPasswordAuth:    CheckStatusPass,
		SSHDConfigHash:     "1111111111111111",
		LoginUsers:         []string{"root"},
	}
	med := base
	med.SSHPasswordAuth = CheckStatusFail
	med.LoginUsers = []string{"a", "b", "c", "d", "root"}
	drifted, entries := DetectPostureDrift(base, med, false)
	if !drifted || len(entries) != 2 {
		t.Fatalf("expected 2 medium drift entries, got drifted=%v entries=%+v", drifted, entries)
	}
	hashOnly := base
	hashOnly.SSHDConfigHash = "2222222222222222"
	drifted, entries = DetectPostureDrift(base, hashOnly, false)
	if !drifted || len(entries) != 1 || entries[0].Field != "ssh.config_changed" {
		t.Fatalf("expected ssh.config_changed on hash change, got drifted=%v entries=%+v", drifted, entries)
	}
	ApplyBaselineAndDrift(nil, nil) // safe no-op
}
