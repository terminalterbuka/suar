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
	if err != nil || total != 1000 || available != 250 || used != 75 {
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
	disk, err := parseDisk([]byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/root 1000 600 400 60% /\n"))
	if err != nil || disk.Root.TotalBytes != 1024000 || disk.Root.MountPoint != "/" || disk.Root.UsedPercent != 60 {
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
