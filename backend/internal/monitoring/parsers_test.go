package monitoring

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestParsersValid(t *testing.T) {
	if uptime, err := parseUptime([]byte("123.45 60.00\n")); err != nil || uptime != 123 {
		t.Fatalf("uptime = %d, %v", uptime, err)
	}
	l1, l5, l15, err := parseLoad([]byte("0.10 0.20 0.30 1/100 123\n"))
	if err != nil || l1 != 0.10 || l5 != 0.20 || l15 != 0.30 {
		t.Fatalf("load = %v %v %v, %v", l1, l5, l15, err)
	}
	total, available, used, err := parseMeminfo([]byte("MemTotal: 1000 kB\nMemAvailable: 250 kB\n"))
	if err != nil || total != 1000*1024 || available != 250*1024 || used != 75 {
		t.Fatalf("mem = %d %d %v, %v", total, available, used, err)
	}
	a, err := parseStat([]byte("cpu 10 0 5 85 0 0 0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseStat([]byte("cpu 20 0 10 170 0 0 0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	pct, err := cpuPercent(a, b)
	if err != nil || pct != 15 {
		t.Fatalf("cpu = %v, %v", pct, err)
	}
	disk, err := parseDisk([]byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/root ext4 1000 600 400 60% /\n"))
	if err != nil || disk.Root.TotalBytes != 1024000 || disk.Root.MountPoint != "/" || disk.Root.UsedPercent != 60 || disk.Root.Type != "ext4" || len(disk.Filesystems) != 1 {
		t.Fatalf("disk = %+v, %v", disk, err)
	}
	kernel, arch, err := parseUname([]byte("Linux 6.1.0 x86_64\n"))
	if err != nil || kernel != "6.1.0" || arch != "x86_64" {
		t.Fatalf("uname = %q %q, %v", kernel, arch, err)
	}
	if got := osReleaseValue([]byte("ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04\"\n"), "ID"); got != "ubuntu" {
		t.Fatalf("os ID = %q", got)
	}
	version, err := parseVersion([]byte("Docker version 27.3.1, build abcdef\n"))
	if err != nil || version == "" {
		t.Fatalf("version = %q, %v", version, err)
	}
}

func TestParsersMalformedAndEmpty(t *testing.T) {
	cases := []struct {
		name string
		fn   func([]byte) error
		in   []byte
	}{
		{"uptime-empty", func(b []byte) error { _, e := parseUptime(b); return e }, nil},
		{"uptime-bad", func(b []byte) error { _, e := parseUptime(b); return e }, []byte("not-a-number")},
		{"load-empty", func(b []byte) error { _, _, _, e := parseLoad(b); return e }, nil},
		{"stat-empty", func(b []byte) error { _, e := parseStat(b); return e }, nil},
		{"stat-bad", func(b []byte) error { _, e := parseStat(b); return e }, []byte("cpu garbage\n")},
		{"meminfo-negative", func(b []byte) error { _, _, _, e := parseMeminfo(b); return e }, []byte("MemTotal: 10 kB\nMemAvailable: 20 kB\n")},
		{"disk-empty", func(b []byte) error { _, e := parseDisk(b); return e }, nil},
		{"disk-short", func(b []byte) error { _, e := parseDisk(b); return e }, []byte("garbage")},
		{"uname-empty", func(b []byte) error { _, _, e := parseUname(b); return e }, nil},
		{"version-empty", func(b []byte) error { _, e := parseVersion(b); return e }, []byte("no version here")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(tc.in); !errors.Is(err, ErrParse) {
				t.Fatalf("err = %v, want ErrParse", err)
			}
		})
	}
}

func TestParseStatLogicalCPUCount(t *testing.T) {
	in := []byte("cpu 10 0 5 85 0 0 0 0 0 0\ncpu0 5 0 2 40 0 0 0 0 0 0\ncpu1 5 0 3 45 0 0 0 0 0 0\nintr 10\n")
	s, err := parseStat(in)
	if err != nil || s.cpus != 2 {
		t.Fatalf("stat = %+v, %v; want 2 logical cpus", s, err)
	}
	aggregateOnly, err := parseStat([]byte("cpu 10 0 5 85 0 0 0 0 0 0\n"))
	if err != nil || aggregateOnly.cpus != 0 {
		t.Fatalf("aggregate-only cpus = %d, %v; want 0 (unavailable)", aggregateOnly.cpus, err)
	}
}

func TestCPUDeltaInvalid(t *testing.T) {
	a := statSample{total: 100, idle: 80}
	if _, err := cpuPercent(a, statSample{total: 100, idle: 80}); !errors.Is(err, ErrParse) {
		t.Fatalf("zero delta = %v", err)
	}
	if _, err := cpuPercent(a, statSample{total: 50, idle: 40}); !errors.Is(err, ErrParse) {
		t.Fatalf("negative delta = %v", err)
	}
	if _, err := cpuPercent(a, statSample{total: 200, idle: 300}); !errors.Is(err, ErrParse) {
		t.Fatalf("idle > total = %v", err)
	}
}

func TestParsersRejectOversizedLineCount(t *testing.T) {
	large := []byte(strings.Repeat("x\n", maxParsedLines+10))
	_, _, _, err := parseLoad(large)
	if !errors.Is(err, ErrParse) {
		t.Fatalf("oversized input = %v", err)
	}
}

func TestParseDiskPseudoFilesystemsAndMountSpaces(t *testing.T) {
	dfOut := strings.Join([]string{
		"Filesystem Type 1024-blocks Used Available Capacity Mounted on",
		"/dev/loop0 squashfs 1000 1000 0 100% /snap/core/1",
		"/dev/sr0 iso9660 2000 2000 0 100% /media/cdrom",
		"devpts devpts 0 0 0 - /dev/pts",
		"sunrpc rpc_pipefs 0 0 0 - /var/lib/nfs/rpc_pipefs",
		"/dev/sda1 ext4 10000 4000 6000 40% /",
		"/dev/sdb1 ext4 20000 5000 15000 25% /mnt/my drive\r",
	}, "\n") + "\n"

	disk, err := parseDisk([]byte(dfOut))
	if err != nil {
		t.Fatalf("parseDisk: %v", err)
	}
	if len(disk.Filesystems) != 2 {
		t.Fatalf("filesystems = %+v, want 2 entries", disk.Filesystems)
	}
	if disk.Filesystems[0].MountPoint != "/" || disk.Filesystems[1].MountPoint != "/mnt/my drive" {
		t.Fatalf("mount points = %q, %q; want \"/\", \"/mnt/my drive\"",
			disk.Filesystems[0].MountPoint, disk.Filesystems[1].MountPoint)
	}
	if disk.Primary == nil || disk.Primary.MountPoint != "/mnt/my drive" {
		t.Fatalf("primary = %+v, want /mnt/my drive", disk.Primary)
	}
}

func TestParseHostname(t *testing.T) {
	valid := []struct {
		name string
		in   []byte
		want string
	}{
		{"simple", []byte("web-01\n"), "web-01"},
		{"trim-whitespace-and-leading-blank", []byte("\n  \t web-01.example.com \r\nignored-second-line\n"), "web-01.example.com"},
		{"max-length-253", []byte(strings.Repeat("a", 253) + "\n"), strings.Repeat("a", 253)},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseHostname(tc.in)
			if err != nil || got != tc.want {
				t.Fatalf("parseHostname = %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	invalid := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"empty", []byte("")},
		{"whitespace-only", []byte("   \r\n\t\n")},
		{"internal-space", []byte("bad host\n")},
		{"internal-tab", []byte("bad\thost\n")},
		{"control-char", []byte("bad\x00host\n")},
		{"oversized-254", []byte(strings.Repeat("a", 254) + "\n")},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parseHostname(tc.in); !errors.Is(err, ErrParse) || got != "" {
				t.Fatalf("parseHostname(%q) = %q, %v; want ErrParse", tc.in, got, err)
			}
		})
	}
}

func TestParseOSUpdates(t *testing.T) {
	// apt-get -s upgrade with mixed normal & security updates
	aptSimOut := []byte(strings.Join([]string{
		"Reading package lists...",
		"Building dependency tree...",
		"Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])",
		"Inst curl [8.5.0-2ubuntu10.4] (8.5.0-2ubuntu10.5 Ubuntu:24.04/noble-updates [amd64])",
		"Inst ca-certificates [20240203] (20240203ubuntu0.24.04.1 Ubuntu:24.04/noble-security [all])",
		"3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.",
	}, "\n"))
	if pending, sec, ok := parseAptUpdates(aptSimOut); !ok || pending != 3 || sec != 2 {
		t.Fatalf("parseAptUpdates sim = (%d, %d, %v), want (3, 2, true)", pending, sec, ok)
	}

	// apt-get -s upgrade with 0 updates
	aptClean := []byte("Reading package lists...\nBuilding dependency tree...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	if pending, sec, ok := parseAptUpdates(aptClean); !ok || pending != 0 || sec != 0 {
		t.Fatalf("parseAptUpdates clean = (%d, %d, %v), want (0, 0, true)", pending, sec, ok)
	}

	// apt list --upgradable
	aptListOut := []byte(strings.Join([]string{
		"Listing... Done",
		"libssl3t64/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]",
		"vim/noble-updates 2:9.1.0016-1ubuntu7.5 amd64 [upgradable from: 2:9.1.0016-1ubuntu7.4]",
	}, "\n"))
	if pending, sec, ok := parseAptUpdates(aptListOut); !ok || pending != 2 || sec != 1 {
		t.Fatalf("parseAptUpdates list = (%d, %d, %v), want (2, 1, true)", pending, sec, ok)
	}

	// Empty or garbage apt output fails safely
	if _, _, ok := parseAptUpdates(nil); ok {
		t.Fatal("parseAptUpdates(nil) ok = true, want false")
	}
	if _, _, ok := parseAptUpdates([]byte("permission denied\n")); ok {
		t.Fatal("parseAptUpdates(garbage) ok = true, want false")
	}

	// dnf check-update --cacheonly exit 100
	dnfOut := []byte(strings.Join([]string{
		"Last metadata expiration check: 1:12:00 ago on Sun Dec 13 10:00:00 2026.",
		"",
		"openssl.x86_64                    1:3.0.7-28.el9_4            baseos",
		"tzdata.noarch                     2024b-1.el9                 baseos",
		"",
		"Obsoleting Packages",
		"legacy-pkg.x86_64                 1.0-1.el9                   appstream",
	}, "\n"))
	if pending, ok := parseDnfUpdates(dnfOut, 100); !ok || pending != 2 {
		t.Fatalf("parseDnfUpdates(100) = (%d, %v), want (2, true)", pending, ok)
	}
	if pending, ok := parseDnfUpdates(nil, 0); !ok || pending != 0 {
		t.Fatalf("parseDnfUpdates(0) = (%d, %v), want (0, true)", pending, ok)
	}
	if _, ok := parseDnfUpdates([]byte("Error: Cache-only enabled"), 1); ok {
		t.Fatal("parseDnfUpdates(1) ok = true, want false")
	}

	// apk version -l '<'
	apkOut := []byte(strings.Join([]string{
		"Installed:                                Available:",
		"busybox-1.36.1-r29                        < 1.36.1-r31",
		"openssl-3.1.4-r1                          < 3.1.4-r2",
	}, "\n"))
	if pending, ok := parseApkUpdates(apkOut, 0); !ok || pending != 2 {
		t.Fatalf("parseApkUpdates = (%d, %v), want (2, true)", pending, ok)
	}
	if pending, ok := parseApkUpdates([]byte("Installed:                                Available:\n"), 0); !ok || pending != 0 {
		t.Fatalf("parseApkUpdates clean = (%d, %v), want (0, true)", pending, ok)
	}
	if pending, ok := parseApkUpdates(nil, 0); !ok || pending != 0 {
		t.Fatalf("parseApkUpdates empty exit 0 = (%d, %v), want (0, true)", pending, ok)
	}
	if _, ok := parseApkUpdates([]byte("ERROR: permission denied"), 1); ok {
		t.Fatal("parseApkUpdates exit 1 ok = true, want false")
	}
}

func TestParseDiskDebian8AndLegacyFormats(t *testing.T) {
	// Real Debian 8 (jessie) df -PTk with rootfs alias, udev, tmpfs, and wrapped LVM line.
	debian8Out := []byte(strings.Join([]string{
		"Filesystem                  Type     1024-blocks     Used Available Capacity Mounted on",
		"rootfs                      rootfs      20511312  4123456  15339280      22% /",
		"udev                        devtmpfs       10240        0     10240       0% /dev",
		"tmpfs                       tmpfs         409600    12040    397560       3% /run",
		"/dev/mapper/debian--vg-root",
		"                            ext4        20511312  4123456  15339280      22% /",
		"/dev/vda2                   ext2          241965    45120    184349      20% /boot",
	}, "\n"))
	d, err := parseDisk(debian8Out)
	if err != nil {
		t.Fatalf("parseDisk debian8: %v", err)
	}
	if d.Root == nil || d.Root.Filesystem != "/dev/mapper/debian--vg-root" || d.Root.MountPoint != "/" {
		t.Fatalf("root = %+v, want wrapped /dev/mapper/debian--vg-root preferred over rootfs", d.Root)
	}
	if len(d.Filesystems) != 2 {
		t.Fatalf("filesystems = %+v, want 2 (/ and /boot)", d.Filesystems)
	}
	if d.Primary == nil || d.Primary.Filesystem != "/dev/mapper/debian--vg-root" {
		t.Fatalf("primary = %+v", d.Primary)
	}

	// Standard POSIX df -Pk / on Debian 8 OpenVZ (simfs) and spaced percentage + negative Available.
	openvzOut := []byte(strings.Join([]string{
		"Filesystem         1024-blocks      Used Available Capacity Mounted on",
		"/dev/simfs            52428800   5242880  -102400    100 % /",
	}, "\n"))
	d2, err := parseDisk(openvzOut)
	if err != nil {
		t.Fatalf("parseDisk openvz df -Pk: %v", err)
	}
	if d2.Root == nil || d2.Root.Filesystem != "/dev/simfs" || d2.Root.AvailableBytes != 0 || d2.Root.MountPoint != "/" {
		t.Fatalf("openvz root = %+v", d2.Root)
	}

	// Host where only rootfs reports "/" still keeps it.
	rootfsOnly := []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\nrootfs 10000 3000 7000 30% /\n")
	d3, err := parseDisk(rootfsOnly)
	if err != nil || d3.Root == nil || d3.Root.Filesystem != "rootfs" || d3.Root.UsedPercent != 30 {
		t.Fatalf("rootfsOnly = %+v (%v)", d3, err)
	}
}

func TestParseLoadDetailAndCPUBreakdown(t *testing.T) {
	l1, l5, l15, rq, pt, err := parseLoadDetail([]byte("0.42 0.35 0.28 2/184 9912\n"))
	if err != nil || l1 != 0.42 || l5 != 0.35 || l15 != 0.28 {
		t.Fatalf("parseLoadDetail = (%v,%v,%v) err=%v", l1, l5, l15, err)
	}
	if rq == nil || *rq != 2 || pt == nil || *pt != 184 {
		t.Fatalf("runq/procs = %v/%v, want 2/184", rq, pt)
	}

	// 3-column minimal loadavg keeps pointers nil without failing.
	_, _, _, rqNil, ptNil, err := parseLoadDetail([]byte("0.10 0.20 0.30\n"))
	if err != nil || rqNil != nil || ptNil != nil {
		t.Fatalf("minimal loadavg = (%v,%v) err=%v", rqNil, ptNil, err)
	}

	// Standard /proc/stat with nice, iowait, irq, softirq, steal, and procs_blocked.
	s1, err := parseStat([]byte("cpu 100 10 20 800 30 5 5 30 0 0\ncpu0 50 5 10 400 15 2 3 15 0 0\nprocs_blocked 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := parseStat([]byte("cpu 150 20 40 1600 50 10 10 80 0 0\ncpu0 75 10 20 800 25 5 5 40 0 0\nprocs_blocked 3\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s2.procsBlocked == nil || *s2.procsBlocked != 3 {
		t.Fatalf("procsBlocked = %v, want 3", s2.procsBlocked)
	}
	bd, err := cpuBreakdown(s1, s2)
	if err != nil {
		t.Fatal(err)
	}
	// Deltas: user=50+10=60, sys=20, idle=800, iowait=20, irq=5+5=10, other=50 (steal), total=960? Wait:
	// s1 total = 1000, s2 total = 1960? Wait: 150+20+40+1600+50+10+10+80 = 1960, delta = 960? No: 150+20=170, +40=210, +1600=1810, +50=1860, +10=1870, +10=1880, +80=1960.
	// Wait: let's check exact percentages: user 60/960=6.25, sys 20/960=2.0833, idle 800/960=83.3333, iowait 20/960=2.0833, irq 10/960=1.0417, other 50/960=5.2083.
	sum := bd.UserPct + bd.SystemPct + bd.IowaitPct + bd.IRQPct + bd.OtherPct + bd.IdlePct
	if math.Abs(sum-100.0) > 0.01 {
		t.Fatalf("breakdown sum = %v, bd = %+v", sum, bd)
	}
	if math.Abs(bd.UserPct-6.25) > 0.01 || math.Abs(bd.OtherPct-(50.0/960.0*100)) > 0.01 {
		t.Fatalf("unexpected breakdown: %+v", bd)
	}

	// Legacy kernel /proc/stat with only 5 columns (user, nice, system, idle)
	// and 7 columns (through irq, no softirq).
	old1, err := parseStat([]byte("cpu 100 0 20 80\n"))
	if err != nil {
		t.Fatal(err)
	}
	old2, err := parseStat([]byte("cpu 120 0 30 150\n"))
	if err != nil {
		t.Fatal(err)
	}
	oldBD, err := cpuBreakdown(old1, old2)
	if err != nil {
		t.Fatal(err)
	}
	if oldBD.UserPct != 20 || oldBD.SystemPct != 10 || oldBD.IdlePct != 70 || oldBD.IowaitPct != 0 || oldBD.IRQPct != 0 || oldBD.OtherPct != 0 {
		t.Fatalf("old kernel breakdown = %+v", oldBD)
	}

	seven1, err := parseStat([]byte("cpu 100 0 20 70 5 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	seven2, err := parseStat([]byte("cpu 120 0 30 130 10 10\n"))
	if err != nil {
		t.Fatal(err)
	}
	sevenBD, err := cpuBreakdown(seven1, seven2)
	if err != nil || sevenBD.IRQPct != 5 || sevenBD.IowaitPct != 5 {
		t.Fatalf("7-col breakdown = %+v, err=%v", sevenBD, err)
	}
}
