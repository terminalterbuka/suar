package monitoring

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestParseMeminfoBytesAndPercent(t *testing.T) {
	// Realistic Fedora CoreOS host from the test VPS: values are in kB (KiB).
	in := []byte(strings.Join([]string{
		"MemTotal:        8069012 kB",
		"MemFree:          694796 kB",
		"MemAvailable:    6041184 kB",
		"Buffers:             652 kB",
		"Cached:          5309500 kB",
		"SReclaimable:     347300 kB",
		"",
	}, "\n"))
	total, available, pct, err := parseMeminfo(in)
	if err != nil {
		t.Fatal(err)
	}
	if total != 8069012*1024 || available != 6041184*1024 {
		t.Fatalf("bytes = %d/%d, want KiB converted to bytes", total, available)
	}
	if pct <= 0 || pct >= 100 {
		t.Fatalf("used percent = %v, want a plausible value", pct)
	}
	if math.Abs(pct-(float64(8069012-6041184)/float64(8069012)*100)) > 0.01 {
		t.Fatalf("used percent = %v, computed from raw bytes mismatch", pct)
	}
}

func TestParseMeminfoSmallAndZeroAvailable(t *testing.T) {
	total, available, pct, err := parseMeminfo([]byte("MemTotal: 512000 kB\nMemAvailable: 0 kB\n"))
	if err != nil || total != 512000*1024 || available != 0 || pct != 100 {
		t.Fatalf("mem = %d %d %v, %v", total, available, pct, err)
	}
}

func TestParseMeminfoVeryLarge(t *testing.T) {
	maxKiB := int64(math.MaxInt64 / 1024)
	total, _, _, err := parseMeminfo([]byte("MemTotal: " + itoa(maxKiB) + " kB\nMemAvailable: 1 kB\n"))
	if err != nil || total != maxKiB*1024 {
		t.Fatalf("max total = %d, %v", total, err)
	}
	if _, _, _, err := parseMeminfo([]byte("MemTotal: " + itoa(maxKiB+1) + " kB\nMemAvailable: 1 kB\n")); !errors.Is(err, ErrParse) {
		t.Fatalf("overflow error = %v, want ErrParse", err)
	}
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}

func TestParseMeminfoRejectsMissingOrMisleadingData(t *testing.T) {
	cases := map[string]string{
		"missing-available":  "MemTotal: 1000 kB\nMemFree: 100 kB\n",
		"wrong-unit":         "MemTotal: 1000 MB\nMemAvailable: 500 MB\n",
		"available-gt-total": "MemTotal: 1000 kB\nMemAvailable: 2000 kB\n",
		"no-meminfo":         "cpu 1 2 3\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := parseMeminfo([]byte(in)); !errors.Is(err, ErrParse) {
				t.Fatalf("err = %v, want ErrParse", err)
			}
		})
	}
}

func TestParseDiskMultipleFilesystemsAndFiltering(t *testing.T) {
	in := []byte(strings.Join([]string{
		"Filesystem Type 1024-blocks Used Available Capacity Mounted on",
		"composefs overlay 8500 8500 0 100% /",
		"/dev/sda4 xfs 83265670 37827688 45437982 46% /etc",
		"devtmpfs devtmpfs 3972700 0 3972700 0% /dev",
		"tmpfs tmpfs 4034500 168 4034332 1% /dev/shm",
		"none tmpfs 1024 0 1024 0% /run/credentials/systemd-journald.service",
		"/dev/sda3 ext4 358270 274876 61032 83% /boot",
		"",
	}, "\n"))
	d, err := parseDisk(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystems) != 3 {
		t.Fatalf("filesystems = %d, want 3 (composefs root, xfs /var, ext4 /boot): %+v", len(d.Filesystems), d.Filesystems)
	}
	if d.Root == nil || d.Root.Filesystem != "composefs" || d.Root.MountPoint != "/" || d.Root.TotalBytes != 8500*1024 {
		t.Fatalf("root = %+v, want the filesystem mounted at /", d.Root)
	}
	if d.Primary == nil || d.Primary.Filesystem != "/dev/sda4" || d.Primary.Type != "xfs" || d.Primary.TotalBytes != 83265670*1024 {
		t.Fatalf("primary = %+v, want the 80GB xfs volume", d.Primary)
	}
	if d.Primary.UsedPercent >= 99 {
		t.Fatalf("primary used percent = %v, tiny composefs root must not drive it", d.Primary.UsedPercent)
	}
	// The immutable root is retained as its own record.
	found := false
	for _, e := range d.Filesystems {
		if e.Filesystem == "composefs" && e.MountPoint == "/" && e.UsedPercent == 100 {
			found = true
		}
	}
	if !found {
		t.Fatalf("composefs root record missing: %+v", d.Filesystems)
	}
}

func TestParseDiskDockerStorageAndZeroSize(t *testing.T) {
	in := []byte(strings.Join([]string{
		"Filesystem Type 1024-blocks Used Available Capacity Mounted on",
		"composefs overlay 8500 8500 0 100% /",
		"/dev/sda4 xfs 83265670 37827688 45437982 46% /var/lib/containers/storage/overlay",
		"/dev/zero xfs 0 0 0 0% /mnt/empty",
		"tmpfs tmpfs 1024 0 1024 0% /tmp",
		"",
	}, "\n"))
	d, err := parseDisk(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystems) != 2 || d.Root == nil || d.Root.MountPoint != "/" || d.Primary == nil || d.Primary.Filesystem != "/dev/sda4" {
		t.Fatalf("disk = %+v", d)
	}
	if _, err := parseDisk([]byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/zero xfs 0 0 0 0% /mnt\n")); !errors.Is(err, ErrParse) {
		t.Fatalf("only zero-sized filesystem must fail, got %v", err)
	}
}

func TestParseDiskInvalidAndEmpty(t *testing.T) {
	for name, in := range map[string]string{
		"empty":    "",
		"header":   "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n",
		"garbage":  "garbage\n",
		"oversize": "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 xfs 999999999999999 1 1 1% /\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDisk([]byte(in)); !errors.Is(err, ErrParse) {
				t.Fatalf("err = %v, want ErrParse", err)
			}
		})
	}
}

func TestParseDiskRootLargerThanPersistent(t *testing.T) {
	in := []byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n" +
		"/dev/sda1 ext4 200000 100000 100000 50% /\n" +
		"/dev/sdb1 xfs 100000 20000 80000 20% /var\n")
	d, err := parseDisk(in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Root == nil || d.Root.Filesystem != "/dev/sda1" || d.Root.MountPoint != "/" {
		t.Fatalf("root = %+v, want the / mount", d.Root)
	}
	if d.Primary == nil || d.Primary.Filesystem != "/dev/sda1" {
		t.Fatalf("primary = %+v, want the larger filesystem by documented rule", d.Primary)
	}
}

func TestParseDiskSameDeviceMultipleMounts(t *testing.T) {
	in := []byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n" +
		"composefs overlay 8500 8500 0 100% /\n" +
		"/dev/sda4 xfs 83265670 37827688 45437982 46% /etc\n" +
		"/dev/sda4 xfs 83265670 37827688 45437982 46% /var\n")
	d, err := parseDisk(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystems) != 3 {
		t.Fatalf("filesystems = %d, want all mount points retained", len(d.Filesystems))
	}
	if d.Primary == nil || d.Primary.Filesystem != "/dev/sda4" || d.Primary.MountPoint != "/var" {
		t.Fatalf("primary = %+v, want one representative preferring /var", d.Primary)
	}
}

func TestParseDiskRootUnavailable(t *testing.T) {
	in := []byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n" +
		"/dev/sda4 xfs 83265670 37827688 45437982 46% /var\n" +
		"tmpfs tmpfs 1024 0 1024 0% /run\n")
	d, err := parseDisk(in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Root != nil {
		t.Fatalf("root = %+v, want null when / is not reported", d.Root)
	}
	if d.Primary == nil || d.Primary.MountPoint != "/var" {
		t.Fatalf("primary = %+v, must still be selected", d.Primary)
	}
}

func TestParseDiskPercentFromBytes(t *testing.T) {
	in := []byte("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 xfs 1000 400 600 99% /data\n")
	d, err := parseDisk(in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Primary == nil || d.Primary.UsedPercent != 40 {
		t.Fatalf("used percent = %+v, want 40 computed from bytes", d.Primary)
	}
}
