package monitoring

import (
	"errors"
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
