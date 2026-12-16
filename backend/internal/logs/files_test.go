package logs

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"suar/internal/audit"
)

func TestValidateAllowedLogFile(t *testing.T) {
	if len(DefaultAllowedLogFiles) != 30 {
		t.Fatalf("DefaultAllowedLogFiles len = %d, want 30", len(DefaultAllowedLogFiles))
	}
	for _, p := range DefaultAllowedLogFiles {
		if err := ValidateAllowedLogFile(p, nil); err != nil {
			t.Fatalf("allowlisted path %q rejected: %v", p, err)
		}
	}

	if err := ValidateAllowedLogFile("/var/log/custom.log", []string{"/var/log/custom.log"}); err != nil {
		t.Fatalf("custom allowlist path rejected: %v", err)
	}

	bad := []string{
		"",
		"syslog",
		"var/log/syslog",
		"/var/log/syslog/",
		"/var/log/../etc/passwd",
		"/var/log/..",
		"//var/log/syslog",
		"/var/log/./syslog",
		`/var/log/syslog\`,
		"/var/log/syslog;id",
		"/var/log/syslog$(id)",
		"/var/log/syslog`id`",
		"/var/log/syslog\n",
		"/var/log/syslog ",
		"/etc/passwd",
		"/var/log/other.log",
	}
	for _, p := range bad {
		if err := ValidateAllowedLogFile(p, nil); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("bad log file %q accepted, err=%v", p, err)
		}
	}
}

func TestValidateArchiveFilename(t *testing.T) {
	valid := []struct {
		base   string
		arch   string
		isGzip bool
	}{
		{"/var/log/syslog", "syslog", false},
		{"/var/log/httpd/access_log", "access_log", false},
		{"/var/log/syslog", "syslog.1", false},
		{"/var/log/syslog", "syslog.12", false},
		{"/var/log/syslog", "syslog.1.gz", true},
		{"/var/log/syslog", "syslog-20261210", false},
		{"/var/log/syslog", "syslog-20261210.gz", true},
		{"/var/log/syslog", "syslog.2026-12-10", false},
		{"/var/log/syslog", "syslog-2026-12-10", false},
		{"/var/log/syslog", "syslog.2026-12-10.gz", true},
		{"/var/log/syslog", "syslog-2026-12-10.gz", true},
		{"/var/log/syslog", "syslog.old", false},
		{"/var/log/syslog", "syslog.old.gz", true},
		{"/var/log/syslog", "syslog.gz", true},
	}
	for _, tc := range valid {
		gz, err := ValidateArchiveFilename(tc.base, tc.arch)
		if err != nil || gz != tc.isGzip {
			t.Fatalf("ValidateArchiveFilename(%q, %q) = (%v, %v), want (%v, nil)", tc.base, tc.arch, gz, err, tc.isGzip)
		}
	}

	invalid := []string{
		"",
		"..",
		"../syslog",
		"sub/syslog.1",
		`syslog\1`,
		"auth.log.1",
		"syslog.1.xz",
		"syslog.1.bz2",
		"syslog.1.zst",
		"syslog.tar",
		"syslog.tar.gz",
		"syslog.1.bak",
		"syslog.1;id",
		"syslog.1$(id)",
		"syslog.1`id`",
		"syslog.1 ",
		"syslog.1\n",
		"syslog.1.2",
		"syslog.gz.1",
	}
	for _, arch := range invalid {
		if _, err := ValidateArchiveFilename("/var/log/syslog", arch); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("invalid archive %q accepted, err=%v", arch, err)
		}
	}
}

func TestValidateFilter(t *testing.T) {
	for _, ok := range []string{"", "error", "user 'alice'", "-flag", strings.Repeat("a", 256)} {
		if err := ValidateFilter(ok); err != nil {
			t.Fatalf("valid filter %q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{strings.Repeat("a", 257), "a\nb", "a\rb", "a\x00b", "a\x1bb", string([]byte{0xff, 0xfe})} {
		if err := ValidateFilter(bad); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("invalid filter %q accepted, err=%v", bad, err)
		}
	}
}

func TestBuildFileCommands(t *testing.T) {
	listCmd := BuildListFileTargetsCommand(nil)
	if !strings.Contains(listCmd, "'/var/log/syslog'") || !strings.Contains(listCmd, "test -f") || !strings.Contains(listCmd, "stat -c '%Y'") {
		t.Fatalf("unexpected list targets cmd: %s", listCmd)
	}

	archCmd, err := BuildListArchivesCommand("/var/log/syslog")
	if err != nil {
		t.Fatalf("BuildListArchivesCommand: %v", err)
	}
	if !strings.Contains(archCmd, "cd -P") || !strings.Contains(archCmd, "pwd -P") || !strings.Contains(archCmd, "readlink") {
		t.Fatalf("archive cmd missing canonicalization: %s", archCmd)
	}
	if _, err := BuildListArchivesCommand("/etc/passwd"); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("non-allowlisted archive list accepted: %v", err)
	}

	plainCmd, err := BuildReadFileArchiveCommand("/var/log/syslog", "", "", 100, 1<<20)
	if err != nil {
		t.Fatalf("plain read cmd: %v", err)
	}
	if !strings.Contains(plainCmd, `tail -n 100 -- "$real"`) || !strings.Contains(plainCmd, "exit 44") || !strings.Contains(plainCmd, "exit 45") {
		t.Fatalf("unexpected plain read cmd: %s", plainCmd)
	}

	plainFiltered, err := BuildReadFileArchiveCommand("/var/log/syslog", "syslog.1", "err'or;id", 50, 1<<20)
	if err != nil {
		t.Fatalf("plain filtered cmd: %v", err)
	}
	if !strings.Contains(plainFiltered, `cat -- "$real"`) ||
		!strings.Contains(plainFiltered, `grep -F -- 'err'\''or;id'`) ||
		!strings.Contains(plainFiltered, `tail -n 50`) {
		t.Fatalf("unexpected plain filtered cmd: %s", plainFiltered)
	}

	gzCmd, err := BuildReadFileArchiveCommand("/var/log/syslog", "syslog.1.gz", "", 25, 1<<20)
	if err != nil {
		t.Fatalf("gz read cmd: %v", err)
	}
	if !strings.Contains(gzCmd, `(gzip -dc -- "$real" 2>/dev/null || zcat -- "$real")`) || !strings.Contains(gzCmd, `tail -n 25`) {
		t.Fatalf("unexpected gz read cmd: %s", gzCmd)
	}

	gzFiltered, err := BuildReadFileArchiveCommand("/var/log/nginx/access.log", "access.log-20261210.gz", "-502", 75, 1<<20)
	if err != nil {
		t.Fatalf("gz filtered cmd: %v", err)
	}
	if !strings.Contains(gzFiltered, `(gzip -dc -- "$real" 2>/dev/null || zcat -- "$real")`) ||
		!strings.Contains(gzFiltered, `grep -F -- '-502'`) ||
		!strings.Contains(gzFiltered, `tail -n 75`) {
		t.Fatalf("unexpected gz filtered cmd: %s", gzFiltered)
	}

	if _, err := BuildReadFileArchiveCommand("/var/log/syslog", "syslog.1.xz", "", 10, 1<<20); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("unsupported .xz archive accepted: %v", err)
	}
	if _, err := BuildReadFileArchiveCommand("/var/log/syslog", "", "bad\nline", 10, 1<<20); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("newline in filter accepted: %v", err)
	}
}

func TestParseFileTargetsAndArchives(t *testing.T) {
	tgtOut := strings.Join([]string{
		"/var/log/syslog\t2048\t1700000100",
		"/etc/passwd\t999\t1700000200",
		"/var/log/syslog\t2048\t1700000100",
		"/var/log/nginx/access.log\t1024\t1700000050",
	}, "\n")
	targets, trunc := ParseFileTargets([]byte(tgtOut), 10)
	if trunc || len(targets) != 2 {
		t.Fatalf("targets = %+v, trunc=%v", targets, trunc)
	}
	if targets[0].ID != "/var/log/syslog" || targets[1].ID != "/var/log/nginx/access.log" {
		t.Fatalf("unexpected targets: %+v", targets)
	}
	_, truncCap := ParseFileTargets([]byte(tgtOut), 1)
	if !truncCap {
		t.Fatal("expected truncation when maxTargets=1")
	}

	// Spoofed/smuggled entries must be dropped; IsGzip and IsActive must be computed from validated filename.
	archOut := strings.Join([]string{
		"syslog.1.gz\t512\t1700000100\t0\t1",
		"syslog.1.xz\t999\t1700000900\t0\t0",
		"../etc/passwd\t999\t1700000900\t0\t0",
		"syslog.2.gz\t256\t1700000200\t1\t0",
		"syslog\t1024\t1700000050\t1\t0",
	}, "\n")
	archives, archTrunc := ParseFileArchives("/var/log/syslog", []byte(archOut), 10)
	if archTrunc || len(archives) != 3 {
		t.Fatalf("archives = %+v, trunc=%v", archives, archTrunc)
	}
	// Active file must come first, then newest ModifiedAt (syslog.2.gz before syslog.1.gz).
	if archives[0].Name != "syslog" || !archives[0].IsActive || archives[0].IsGzip {
		t.Fatalf("archives[0] = %+v", archives[0])
	}
	if archives[1].Name != "syslog.2.gz" || !archives[1].IsGzip || archives[1].IsActive {
		t.Fatalf("archives[1] = %+v", archives[1])
	}
	if archives[2].Name != "syslog.1.gz" || !archives[2].IsGzip || archives[2].IsActive {
		t.Fatalf("archives[2] = %+v", archives[2])
	}

	capped, truncArch := ParseFileArchives("/var/log/syslog", []byte(archOut), 2)
	if !truncArch || len(capped) != 2 || capped[0].Name != "syslog" {
		t.Fatalf("capped = %+v, trunc=%v", capped, truncArch)
	}
}

func TestServiceListArchivesAndFileSnapshot(t *testing.T) {
	auditStore := &memAuditStore{}
	runner := &fakeCommandRunner{
		res: CommandResult{
			Stdout: []byte("syslog\t120\t1700000200\t0\t1\nsyslog.1.gz\t80\t1700000100\t1\t0\n"),
		},
	}
	svc := NewService(ServiceOptions{
		Resolver: &fakeDialResolver{},
		Runner:   runner,
		Audit:    auditStore,
	})

	archRes, err := svc.ListArchives(context.Background(), 3, 9, ArchivesRequest{Target: "/var/log/syslog"})
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	if !archRes.Available || len(archRes.Archives) != 2 || archRes.Archives[0].Name != "syslog" {
		t.Fatalf("archRes = %+v", archRes)
	}
	events := auditStore.all()
	if len(events) != 1 || events[0].Action != actionLogsArchivesList || events[0].Outcome != audit.OutcomeSuccess {
		t.Fatalf("audit events = %+v", events)
	}

	// File snapshot with archive & filter sets Archive and audits without leaking filter/log lines.
	runner.res = CommandResult{
		Stdout: []byte("2026-12-10T02:15:01Z SECRET_FILTERED_LINE\n"),
	}
	snap, err := svc.GetSnapshot(context.Background(), 3, 9, SnapshotRequest{
		Source:  SourceFile,
		Target:  "/var/log/syslog",
		Archive: "syslog.1.gz",
		Filter:  "SECRET_FILTER",
		Lines:   50,
	})
	if err != nil {
		t.Fatalf("GetSnapshot file: %v", err)
	}
	if !snap.Available || snap.Archive != "syslog.1.gz" || len(snap.Lines) != 1 {
		t.Fatalf("snap = %+v", snap)
	}
	events = auditStore.all()
	if len(events) != 2 || events[1].Metadata["archive"] != "syslog.1.gz" {
		t.Fatalf("snapshot audit = %+v", events)
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "SECRET_FILTERED_LINE") || strings.Contains(string(raw), "SECRET_FILTER") {
		t.Fatalf("audit leaked log/filter content: %s", raw)
	}

	// Exit 44 -> permission_denied in SnapshotResult + failed audit.
	runner.res = CommandResult{ExitCode: 44}
	deniedSnap, err := svc.GetSnapshot(context.Background(), 3, 9, SnapshotRequest{
		Source: SourceFile,
		Target: "/var/log/syslog",
		Lines:  20,
	})
	if err != nil || deniedSnap.Available || deniedSnap.UnavailableReason != ReasonPermissionDenied {
		t.Fatalf("exit 44 snap = %+v, err=%v", deniedSnap, err)
	}

	// Exit 45 missing -> ErrTargetNotFound.
	runner.res = CommandResult{ExitCode: 45}
	if _, err := svc.GetSnapshot(context.Background(), 3, 9, SnapshotRequest{
		Source:  SourceFile,
		Target:  "/var/log/syslog",
		Archive: "syslog.99.gz",
		Lines:   20,
	}); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("exit 45 err = %v, want ErrTargetNotFound", err)
	}

	// Exit 45 with permission denied stderr -> ReasonPermissionDenied.
	runner.res = CommandResult{ExitCode: 45, StderrTail: "permission denied"}
	unreadableSnap, err := svc.GetSnapshot(context.Background(), 3, 9, SnapshotRequest{
		Source: SourceFile,
		Target: "/var/log/auth.log",
		Lines:  20,
	})
	if err != nil || unreadableSnap.Available || unreadableSnap.UnavailableReason != ReasonPermissionDenied {
		t.Fatalf("exit 45 permission denied = %+v, err=%v", unreadableSnap, err)
	}

	// Fail-closed audit on ListArchives.
	auditStore.err = errors.New("audit down")
	runner.res = CommandResult{Stdout: []byte("syslog\t10\t1700000000\t0\t1\n")}
	if _, err := svc.ListArchives(context.Background(), 3, 9, ArchivesRequest{Target: "/var/log/syslog"}); err == nil {
		t.Fatal("expected fail-closed error when audit insert fails")
	}
}
