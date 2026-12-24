package storage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeSession struct {
	handler func(cmd string) (CommandResult, error)
	cmds    []string
	closed  bool
}

func (f *fakeSession) Run(_ context.Context, cmd string, _ time.Duration, _ int) (CommandResult, error) {
	f.cmds = append(f.cmds, cmd)
	if f.handler == nil {
		return CommandResult{ExitCode: 0}, nil
	}
	return f.handler(cmd)
}

func (f *fakeSession) Close() error {
	f.closed = true
	return nil
}

func decodePayload(t *testing.T, raw json.RawMessage) SnapshotPayload {
	t.Helper()
	var p SnapshotPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return p
}

func TestCollectorBareMetalHealthy(t *testing.T) {
	sess := &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			switch cmd {
			case cmdReadMdstat:
				return CommandResult{Stdout: "md0 : active raid1 sda1[0] sdb1[1]\n      100 blocks [2/2] [UU]\n"}, nil
			case cmdCheckZpool:
				return CommandResult{Stdout: "/sbin/zpool\n"}, nil
			case cmdZpoolList:
				return CommandResult{Stdout: "rpool\t1000\t200\t800\t20\t5\tONLINE\n"}, nil
			case cmdZpoolStatus:
				return CommandResult{Stdout: "  pool: rpool\n state: ONLINE\nconfig:\n\tNAME STATE READ WRITE CKSUM\n\trpool ONLINE 0 0 0\n"}, nil
			case cmdListBlock:
				return CommandResult{Stdout: "sda disk sata\nnvme0n1 disk nvme\nvda disk virtio\nloop0 loop\n"}, nil
			case cmdCheckSmart:
				return CommandResult{Stdout: "/usr/sbin/smartctl\n"}, nil
			case cmdCheckNVMe:
				return CommandResult{Stdout: "/usr/sbin/nvme\n"}, nil
			case "smartctl -j -n standby -H -A -i /dev/nvme0n1":
				return CommandResult{Stdout: `{"model_name":"NVMe Pro","device":{"protocol":"NVMe"},"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":310,"percentage_used":5,"media_errors":0}}`}, nil
			case "smartctl -j -n standby -H -A -i /dev/sda":
				return CommandResult{Stdout: `{"model_name":"SATA SSD","device":{"protocol":"ATA"},"smart_status":{"passed":true},"temperature":{"current":33}}`}, nil
			default:
				return CommandResult{ExitCode: 1, Stderr: "unexpected: " + cmd}, nil
			}
		},
	}

	c := NewCollector(CollectorOptions{
		Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil },
		Now:  func() time.Time { return time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC) },
	})
	snap, err := c.CollectServer(context.Background(), 42)
	if err != nil {
		t.Fatalf("CollectServer: %v", err)
	}
	if !sess.closed {
		t.Fatal("expected SSH session to be closed")
	}
	if snap.OverallStatus != "healthy" || snap.ZFSPoolCount != 1 || snap.MdadmArrayCount != 1 || snap.SMARTDeviceCount != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}

func TestCollectorDegradedAndStandby(t *testing.T) {
	sess := &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			switch cmd {
			case cmdReadMdstat:
				return CommandResult{Stdout: "md0 : active raid1 sdb1[2](F) sda1[0]\n      100 blocks [2/1] [U_]\n"}, nil
			case cmdCheckZpool:
				return CommandResult{Stdout: "/sbin/zpool\n"}, nil
			case cmdZpoolList:
				return CommandResult{Stdout: "tank\t2000\t1000\t1000\t50\t10\tDEGRADED\n"}, nil
			case cmdZpoolStatus:
				return CommandResult{Stdout: "  pool: tank\n state: DEGRADED\nconfig:\n\tNAME STATE READ WRITE CKSUM\n\ttank DEGRADED 1 0 0\n"}, nil
			case cmdListBlock:
				return CommandResult{Stdout: "sda disk sata\nsdb disk sata\n"}, nil
			case cmdCheckSmart:
				return CommandResult{Stdout: "/usr/sbin/smartctl\n"}, nil
			case cmdCheckNVMe:
				return CommandResult{ExitCode: 1}, nil
			case "smartctl -j -n standby -H -A -i /dev/sda":
				return CommandResult{ExitCode: 2, Stdout: `{"model_name":"Archive","power_mode":"STANDBY","smartctl":{"exit_status":2}}`}, nil
			case "smartctl -j -n standby -H -A -i /dev/sdb":
				return CommandResult{ExitCode: 4, Stdout: `{"model_name":"WarnDisk","smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":2}}]}}`}, nil
			default:
				return CommandResult{ExitCode: 1}, nil
			}
		},
	}

	c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
	snap, err := c.CollectServer(context.Background(), 7)
	if err != nil {
		t.Fatalf("CollectServer: %v", err)
	}
	if snap.OverallStatus != "degraded" || snap.ZFSDegradedCount != 1 || snap.MdadmDegradedCount != 1 || snap.SMARTStandbyCount != 1 {
		t.Fatalf("unexpected degraded/standby snapshot: %+v", snap)
	}
}

func TestCollectorLegacySmartctlFallback(t *testing.T) {
	sess := &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			switch cmd {
			case cmdReadMdstat:
				return CommandResult{ExitCode: 1, Stderr: "No such file or directory"}, nil
			case cmdCheckZpool:
				return CommandResult{ExitCode: 1}, nil
			case cmdListBlock:
				return CommandResult{Stdout: "sda disk sata\nsdb disk sata\n"}, nil
			case cmdCheckSmart:
				return CommandResult{Stdout: "/usr/sbin/smartctl\n"}, nil
			case cmdCheckNVMe:
				return CommandResult{ExitCode: 1}, nil
			case "smartctl -j -n standby -H -A -i /dev/sda":
				return CommandResult{ExitCode: 1, Stderr: "smartctl: invalid option -- 'j'"}, nil
			case "smartctl -n standby -H -A -i /dev/sda", "smartctl -n standby -H -A -i /dev/sdb":
				return CommandResult{Stdout: "Device Model: LegacyHDD\nSMART overall-health self-assessment test result: PASSED\n"}, nil
			default:
				return CommandResult{ExitCode: 1, Stderr: "unexpected: " + cmd}, nil
			}
		},
	}

	c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
	snap, err := c.CollectServer(context.Background(), 9)
	if err != nil {
		t.Fatalf("CollectServer: %v", err)
	}
	if snap.OverallStatus != "healthy" || snap.SMARTDeviceCount != 2 {
		t.Fatalf("unexpected legacy snapshot: %+v", snap)
	}
	// Second disk should have reused legacy text mode without retrying -j.
	for _, cmd := range sess.cmds {
		if cmd == "smartctl -j -n standby -H -A -i /dev/sdb" {
			t.Fatal("expected legacyTextMode to persist for /dev/sdb")
		}
	}
}

func TestCollectorNVMeFallbackWhenSmartctlMissing(t *testing.T) {
	sess := &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			switch cmd {
			case cmdReadMdstat:
				return CommandResult{Stdout: ""}, nil
			case cmdCheckZpool:
				return CommandResult{ExitCode: 1}, nil
			case cmdListBlock:
				return CommandResult{Stdout: "nvme0n1 disk nvme\nsda disk sata\n"}, nil
			case cmdCheckSmart:
				return CommandResult{ExitCode: 1}, nil
			case cmdCheckNVMe:
				return CommandResult{Stdout: "/usr/sbin/nvme\n"}, nil
			case "nvme smart-log /dev/nvme0n1 -o json":
				return CommandResult{Stdout: `{"critical_warning":0,"temperature":311,"percent_used":12,"media_errors":0}`}, nil
			default:
				return CommandResult{ExitCode: 1, Stderr: "unexpected: " + cmd}, nil
			}
		},
	}

	c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
	snap, err := c.CollectServer(context.Background(), 10)
	if err != nil {
		t.Fatalf("CollectServer: %v", err)
	}
	if snap.OverallStatus != "healthy" || snap.SMARTDeviceCount != 1 {
		t.Fatalf("unexpected nvme fallback snapshot: %+v", snap)
	}
	p := decodePayload(t, snap.Payload)
	if p.SMART.Devices[0].Source != "nvme-smart-log" || *p.SMART.Devices[0].TempC != 38 {
		t.Fatalf("unexpected nvme device: %+v", p.SMART.Devices[0])
	}
}

func TestCollectorCloudVPSVirtualDisksUnsupported(t *testing.T) {
	sess := &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			switch cmd {
			case cmdReadMdstat:
				return CommandResult{Stdout: "Personalities :\nunused devices: <none>\n"}, nil
			case cmdCheckZpool:
				return CommandResult{ExitCode: 1}, nil
			case cmdListBlock:
				return CommandResult{Stdout: "vda disk virtio\nxvda disk\nloop0 loop\ndm-0 dm\nsr0 rom\n"}, nil
			default:
				return CommandResult{ExitCode: 1, Stderr: "unexpected: " + cmd}, nil
			}
		},
	}

	c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
	snap, err := c.CollectServer(context.Background(), 11)
	if err != nil {
		t.Fatalf("CollectServer: %v", err)
	}
	if snap.OverallStatus != "unsupported" || snap.ErrorSummary != "" || snap.SMARTCapability != "unsupported" {
		t.Fatalf("unexpected VPS snapshot: %+v", snap)
	}
}

func TestCollectorPermissionDeniedAndSudoFallback(t *testing.T) {
	t.Run("sudo succeeds for zfs and smartctl", func(t *testing.T) {
		sess := &fakeSession{
			handler: func(cmd string) (CommandResult, error) {
				switch cmd {
				case cmdReadMdstat:
					return CommandResult{Stdout: ""}, nil
				case cmdCheckZpool:
					return CommandResult{Stdout: "/sbin/zpool\n"}, nil
				case cmdZpoolList:
					return CommandResult{ExitCode: 1, Stderr: "permission denied"}, nil
				case cmdZpoolListSu:
					return CommandResult{Stdout: "tank\t100\t50\t50\t50\t0\tONLINE\n"}, nil
				case cmdZpoolStatSu:
					return CommandResult{Stdout: "  pool: tank\n state: ONLINE\n"}, nil
				case cmdListBlock:
					return CommandResult{Stdout: "sda disk sata\nsdb disk sata\n"}, nil
				case cmdCheckSmart:
					return CommandResult{Stdout: "/usr/sbin/smartctl\n"}, nil
				case cmdCheckNVMe:
					return CommandResult{ExitCode: 1}, nil
				case "smartctl -j -n standby -H -A -i /dev/sda":
					return CommandResult{ExitCode: 2, Stderr: "Permission denied"}, nil
				case "sudo -n smartctl -j -n standby -H -A -i /dev/sda",
					"sudo -n smartctl -j -n standby -H -A -i /dev/sdb":
					return CommandResult{Stdout: `{"smart_status":{"passed":true}}`}, nil
				default:
					return CommandResult{ExitCode: 1, Stderr: "unexpected: " + cmd}, nil
				}
			},
		}
		c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
		snap, err := c.CollectServer(context.Background(), 12)
		if err != nil {
			t.Fatalf("CollectServer: %v", err)
		}
		if snap.OverallStatus != "healthy" || snap.ZFSPoolCount != 1 || snap.SMARTDeviceCount != 2 {
			t.Fatalf("unexpected sudo-success snapshot: %+v", snap)
		}
	})

	t.Run("sudo denied stops at first disk with sudoers hint", func(t *testing.T) {
		smartCalls := 0
		sess := &fakeSession{
			handler: func(cmd string) (CommandResult, error) {
				if strings.Contains(cmd, "smartctl") && strings.Contains(cmd, "/dev/") {
					smartCalls++
				}
				switch cmd {
				case cmdReadMdstat:
					return CommandResult{Stdout: ""}, nil
				case cmdCheckZpool:
					return CommandResult{Stdout: "/sbin/zpool\n"}, nil
				case cmdZpoolList:
					return CommandResult{ExitCode: 1, Stderr: "Permission denied"}, nil
				case cmdZpoolListSu:
					return CommandResult{ExitCode: 1, Stderr: "sudo: a password is required"}, nil
				case cmdListBlock:
					return CommandResult{Stdout: "sda disk sata\nsdb disk sata\nsdc disk sata\n"}, nil
				case cmdCheckSmart:
					return CommandResult{Stdout: "/usr/sbin/smartctl\n"}, nil
				case cmdCheckNVMe:
					return CommandResult{ExitCode: 1}, nil
				case "smartctl -j -n standby -H -A -i /dev/sda":
					return CommandResult{ExitCode: 1, Stderr: "Operation not permitted"}, nil
				case "sudo -n smartctl -j -n standby -H -A -i /dev/sda":
					return CommandResult{ExitCode: 1, Stderr: "sudo: a password is required"}, nil
				default:
					return CommandResult{ExitCode: 1}, nil
				}
			},
		}
		c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
		snap, err := c.CollectServer(context.Background(), 13)
		if err != nil {
			t.Fatalf("CollectServer: %v", err)
		}
		if snap.OverallStatus != "permission_denied" || snap.ZFSCapability != "permission_denied" || snap.SMARTCapability != "permission_denied" {
			t.Fatalf("unexpected permission_denied snapshot: %+v", snap)
		}
		if !strings.Contains(snap.ErrorSummary, "/etc/sudoers.d/suar-storage") {
			t.Fatalf("expected sudoers hint in error summary, got %q", snap.ErrorSummary)
		}
		if smartCalls != 2 {
			t.Fatalf("expected collector to stop after first disk (2 calls: non-root + sudo -n), got %d", smartCalls)
		}
	})
}

func TestCollectorRejectsInjectionDevicePathsAndOpenError(t *testing.T) {
	badPaths := []string{
		"/dev/sda;id",
		"/dev/../nvme0n1",
		"/dev/sda $(whoami)",
		"/dev/vda",
		"/dev/loop0",
		"sda",
	}
	for _, p := range badPaths {
		if IsAllowedDevicePath(p) {
			t.Fatalf("IsAllowedDevicePath(%q) = true, want false", p)
		}
	}
	goodPaths := []string{"/dev/sda", "/dev/sdb", "/dev/hda", "/dev/nvme0n1", "/dev/nvme1n2", "/dev/sg0"}
	for _, p := range goodPaths {
		if !IsAllowedDevicePath(p) {
			t.Fatalf("IsAllowedDevicePath(%q) = false, want true", p)
		}
	}

	// Open error propagates cleanly without panic.
	wantErr := errors.New("ssh unreachable")
	c := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return nil, wantErr }})
	if _, err := c.CollectServer(context.Background(), 99); !errors.Is(err, wantErr) {
		t.Fatalf("CollectServer open err = %v, want %v", err, wantErr)
	}

	// SMART unavailable on virtual SCSI device reports unsupported.
	sess := &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			switch cmd {
			case cmdReadMdstat:
				return CommandResult{Stdout: ""}, nil
			case cmdCheckZpool:
				return CommandResult{ExitCode: 1}, nil
			case cmdListBlock:
				return CommandResult{ExitCode: 1}, nil // triggers /sys/block fallback
			case cmdListSysBlock:
				return CommandResult{Stdout: "sda sda;id vda\n"}, nil
			case cmdCheckSmart:
				return CommandResult{Stdout: "/usr/sbin/smartctl\n"}, nil
			case cmdCheckNVMe:
				return CommandResult{ExitCode: 1}, nil
			case "smartctl -j -n standby -H -A -i /dev/sda":
				return CommandResult{ExitCode: 1, Stderr: "SMART support is: Unavailable"}, nil
			default:
				return CommandResult{ExitCode: 1}, nil
			}
		},
	}
	c2 := NewCollector(CollectorOptions{Open: func(_ context.Context, _ int64) (Session, error) { return sess, nil }})
	snap, err := c2.CollectServer(context.Background(), 14)
	if err != nil {
		t.Fatalf("CollectServer fallback: %v", err)
	}
	if snap.OverallStatus != "unsupported" || snap.SMARTCapability != "unsupported" {
		t.Fatalf("expected unsupported, got %+v", snap)
	}
	for _, cmd := range sess.cmds {
		if strings.Contains(cmd, ";id") {
			t.Fatalf("command injection slipped through: %q", cmd)
		}
	}
}
