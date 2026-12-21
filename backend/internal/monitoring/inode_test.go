package monitoring

import (
	"testing"

	"suar/internal/server"
)

func TestParseDiskInodesModernAndWrappedAndPseudoAndVfat(t *testing.T) {
	out := []byte(`Filesystem      Inodes   IUsed   IFree IUse% Mounted on
/dev/sda1      1000000  860000  140000   86% /
tmpfs           500000       1  499999    1% /run
devtmpfs        500000     500  499500    1% /dev
overlay        1000000   50000  950000    5% /var/lib/docker/overlay2/abc
/dev/sda2
                200000   10000  190000    5% /var
/dev/sda3            0       0       0     - /boot/efi
`)
	stats := parseDiskInodes(out)
	if len(stats) == 0 {
		t.Fatal("expected parsed inode stats")
	}

	if _, ok := stats["/run"]; ok {
		t.Fatal("expected tmpfs /run to be ignored")
	}
	if _, ok := stats["/dev"]; ok {
		t.Fatal("expected devtmpfs /dev to be ignored")
	}
	if _, ok := stats["/var/lib/docker/overlay2/abc"]; ok {
		t.Fatal("expected overlay to be ignored")
	}

	root, ok := stats["/"]
	if !ok || root.Percent == nil || *root.Percent != 86 {
		t.Fatalf("unexpected root stats: %+v", root)
	}
	varMount, ok := stats["/var"]
	if !ok || varMount.Percent == nil || *varMount.Percent != 5 {
		t.Fatalf("unexpected wrapped /var stats: %+v", varMount)
	}
	efi, ok := stats["/boot/efi"]
	if !ok || efi.Percent != nil {
		t.Fatalf("expected vfat /boot/efi to have nil percent, got %+v", efi)
	}

	disk := &server.DiskData{
		Filesystems: []server.DiskEntry{
			{MountPoint: "/"},
			{MountPoint: "/var"},
			{MountPoint: "/boot/efi"},
		},
	}
	mergeDiskInodes(disk, stats)
	if disk.MaxInodePercent == nil || *disk.MaxInodePercent != 86 {
		t.Fatalf("expected MaxInodePercent=86, got %v", disk.MaxInodePercent)
	}
	if disk.Filesystems[2].InodesPercent != nil {
		t.Fatalf("expected /boot/efi InodesPercent=nil, got %v", *disk.Filesystems[2].InodesPercent)
	}
}
