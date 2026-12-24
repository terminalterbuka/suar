package storage

import (
	"testing"
)

func TestParseProcMdstat(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		arr, err := ParseProcMdstat("Personalities : [raid1]\nunused devices: <none>\n")
		if err != nil || len(arr) != 0 {
			t.Fatalf("got (%v, %v), want empty", arr, err)
		}
	})

	t.Run("raid1 healthy", func(t *testing.T) {
		raw := `Personalities : [raid1]
md0 : active raid1 sdb1[1] sda1[0]
      1047552 blocks super 1.2 [2/2] [UU]

unused devices: <none>`
		arr, err := ParseProcMdstat(raw)
		if err != nil || len(arr) != 1 {
			t.Fatalf("got (%+v, %v)", arr, err)
		}
		if arr[0].Name != "md0" || arr[0].Level != "raid1" || arr[0].TotalDevices != 2 || arr[0].ActiveDevices != 2 || arr[0].Bitmap != "UU" || arr[0].Degraded {
			t.Fatalf("unexpected array: %+v", arr[0])
		}
	})

	t.Run("raid1 degraded with failed disk", func(t *testing.T) {
		raw := `md0 : active raid1 sdb1[2](F) sda1[0]
      1047552 blocks super 1.2 [2/1] [U_]
`
		arr, err := ParseProcMdstat(raw)
		if err != nil || len(arr) != 1 {
			t.Fatalf("got (%+v, %v)", arr, err)
		}
		if !arr[0].Degraded || arr[0].FailedDevices != 1 || arr[0].ActiveDevices != 1 || arr[0].Bitmap != "U_" {
			t.Fatalf("unexpected degraded array: %+v", arr[0])
		}
	})

	t.Run("raid5 recovery with spare", func(t *testing.T) {
		raw := `md1 : active raid5 sdd1[4](S) sdc1[2] sdb1[1] sda1[0]
      2095104 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]
      [====>................]  recovery = 23.4% (245760/1047552) finish=1.2min speed=11120K/sec
`
		arr, err := ParseProcMdstat(raw)
		if err != nil || len(arr) != 1 {
			t.Fatalf("got (%+v, %v)", arr, err)
		}
		a := arr[0]
		if !a.Degraded || a.SpareDevices != 1 || a.SyncAction != "recovery" || a.SyncPct == nil || *a.SyncPct != 23.4 {
			t.Fatalf("unexpected recovery array: %+v", a)
		}
	})

	t.Run("inactive array", func(t *testing.T) {
		raw := `md2 : inactive sda2[0]
      524288 blocks super 1.2
`
		arr, err := ParseProcMdstat(raw)
		if err != nil || len(arr) != 1 {
			t.Fatalf("got (%+v, %v)", arr, err)
		}
		if arr[0].State != "inactive" || !arr[0].Degraded {
			t.Fatalf("unexpected inactive array: %+v", arr[0])
		}
	})

	t.Run("multiple arrays and malformed lines ignored", func(t *testing.T) {
		raw := `md_no_colon
md9 :
md0 : active raid1 (auto-read-only) sda1[0] sdb1[1]
      100 blocks [2/2] [UU]
md1 : active linear sdc1[0]
      200 blocks [1/1] [U]
`
		arr, err := ParseProcMdstat(raw)
		if err != nil || len(arr) != 2 {
			t.Fatalf("got (%+v, %v), want 2 arrays", arr, err)
		}
		if arr[1].Level != "linear" || arr[1].Degraded {
			t.Fatalf("unexpected second array: %+v", arr[1])
		}
	})
}

func TestParseZpoolListAndStatus(t *testing.T) {
	t.Run("no pools available", func(t *testing.T) {
		pools, err := ParseZpoolListAndStatus("no pools available\n", "no pools available\n")
		if err != nil || len(pools) != 0 {
			t.Fatalf("got (%v, %v), want empty", pools, err)
		}
	})

	t.Run("online healthy with dash frag", func(t *testing.T) {
		listRaw := "rpool\t1000000000\t250000000\t750000000\t25\t-\tONLINE\n"
		pools, err := ParseZpoolListAndStatus(listRaw, "")
		if err != nil || len(pools) != 1 {
			t.Fatalf("got (%+v, %v)", pools, err)
		}
		p := pools[0]
		if p.Name != "rpool" || p.Health != "ONLINE" || p.SizeBytes != 1000000000 || p.CapacityPct == nil || *p.CapacityPct != 25 || p.FragPct != nil {
			t.Fatalf("unexpected pool: %+v", p)
		}
	})

	t.Run("degraded with faulted vdev and K suffix errors", func(t *testing.T) {
		listRaw := "tank\t2000\t1000\t1000\t50\t12\tDEGRADED\n"
		statusRaw := `  pool: tank
 state: DEGRADED
  scan: resilvered 1.2G in 00:02:10 with 0 errors on Thu Dec 24 01:00:00 2026
config:

	NAME        STATE     READ WRITE CKSUM
	tank        DEGRADED     2     0   1.5K
	  mirror-0  DEGRADED     2     0   1.5K
	    sda1    ONLINE       0     0     0
	    sdb1    FAULTED      2     0   1.5K

errors: Permanent errors have been detected
`
		pools, err := ParseZpoolListAndStatus(listRaw, statusRaw)
		if err != nil || len(pools) != 1 {
			t.Fatalf("got (%+v, %v)", pools, err)
		}
		p := pools[0]
		if p.Health != "DEGRADED" || p.ReadErrors != 2 || p.ChecksumErrs != 1500 || len(p.FaultedVdevs) != 3 {
			t.Fatalf("unexpected degraded pool: %+v", p)
		}
	})

	t.Run("status only fallback for faulted pool", func(t *testing.T) {
		statusRaw := `  pool: backup
 state: UNAVAIL
config:

	NAME        STATE     READ WRITE CKSUM
	backup      UNAVAIL      0     0     0
	  sdc       UNAVAIL      0     0     0
`
		pools, err := ParseZpoolListAndStatus("", statusRaw)
		if err != nil || len(pools) != 1 {
			t.Fatalf("got (%+v, %v)", pools, err)
		}
		if pools[0].Name != "backup" || pools[0].Health != "UNAVAIL" {
			t.Fatalf("unexpected status-only pool: %+v", pools[0])
		}
	})
}

func TestParseSmartctlJSON(t *testing.T) {
	t.Run("SATA healthy", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "Samsung SSD 870 EVO",
			"serial_number": "S12345",
			"device": {"protocol": "ATA"},
			"smart_status": {"passed": true},
			"temperature": {"current": 31},
			"power_on_time": {"hours": 1200},
			"ata_smart_attributes": {
				"table": [
					{"id": 5, "raw": {"value": 0}},
					{"id": 197, "raw": {"value": 0}},
					{"id": 198, "raw": {"value": 0}}
				]
			}
		}`)
		dev, err := ParseSmartctlJSON("/dev/sda", raw, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dev.Health != DeviceHealthPassed || dev.TempC == nil || *dev.TempC != 31 || dev.PowerOnHours == nil || *dev.PowerOnHours != 1200 {
			t.Fatalf("unexpected SATA healthy device: %+v", dev)
		}
	})

	t.Run("SATA warning on ID 5/197/198", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "WDC WD40EFAX",
			"device": {"type": "sat"},
			"smart_status": {"passed": true},
			"ata_smart_attributes": {
				"table": [
					{"id": 5, "raw": {"value": 3}},
					{"id": 197, "raw": {"string": "2 (0 0)"}},
					{"id": 198, "raw": {"value": 1}}
				]
			}
		}`)
		dev, err := ParseSmartctlJSON("/dev/sdb", raw, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dev.Health != DeviceHealthWarning || len(dev.Warnings) != 3 {
			t.Fatalf("unexpected SATA warning device: %+v", dev)
		}
	})

	t.Run("SATA failed", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "Old HDD",
			"smart_status": {"passed": false}
		}`)
		dev, err := ParseSmartctlJSON("/dev/sdc", raw, 8)
		if err != nil || dev.Health != DeviceHealthFailed {
			t.Fatalf("got (%+v, %v), want failed", dev, err)
		}
	})

	t.Run("standby via exit code 2", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "Archive HDD",
			"power_mode": "STANDBY",
			"smartctl": {"exit_status": 2, "messages": [{"string": "Device is in STANDBY mode, exit(2)"}]}
		}`)
		dev, err := ParseSmartctlJSON("/dev/sdd", raw, 2)
		if err != nil || dev.Health != DeviceHealthStandby || dev.PowerMode != "standby" {
			t.Fatalf("got (%+v, %v), want standby", dev, err)
		}
	})

	t.Run("NVMe healthy, warning, failed", func(t *testing.T) {
		healthy := []byte(`{
			"model_name": "NVMe A",
			"device": {"protocol": "NVMe"},
			"smart_status": {"passed": true},
			"nvme_smart_health_information_log": {
				"critical_warning": 0,
				"temperature": 310,
				"percentage_used": 12,
				"media_errors": 0,
				"power_on_hours": 500
			}
		}`)
		d1, err := ParseSmartctlJSON("/dev/nvme0n1", healthy, 0)
		if err != nil || d1.Health != DeviceHealthPassed || d1.TempC == nil || *d1.TempC != 37 {
			t.Fatalf("NVMe healthy got (%+v, %v)", d1, err)
		}

		warn := []byte(`{
			"model_name": "NVMe B",
			"device": {"protocol": "NVMe"},
			"smart_status": {"passed": true},
			"nvme_smart_health_information_log": {
				"critical_warning": 0,
				"percentage_used": 95,
				"media_errors": 1
			}
		}`)
		d2, err := ParseSmartctlJSON("/dev/nvme1n1", warn, 0)
		if err != nil || d2.Health != DeviceHealthWarning || len(d2.Warnings) != 2 {
			t.Fatalf("NVMe warning got (%+v, %v)", d2, err)
		}

		fail := []byte(`{
			"model_name": "NVMe C",
			"device": {"protocol": "NVMe"},
			"smart_status": {"passed": true},
			"nvme_smart_health_information_log": {
				"critical_warning": 4,
				"percentage_used": 20
			}
		}`)
		d3, err := ParseSmartctlJSON("/dev/nvme2n1", fail, 0)
		if err != nil || d3.Health != DeviceHealthFailed {
			t.Fatalf("NVMe failed got (%+v, %v)", d3, err)
		}
	})

	t.Run("invalid JSON returns error without panic", func(t *testing.T) {
		if _, err := ParseSmartctlJSON("/dev/sda", []byte(`{broken`), 0); err == nil {
			t.Fatal("expected JSON error")
		}
	})
}

func TestParseSmartctlTextAndAuto(t *testing.T) {
	t.Run("text healthy SATA", func(t *testing.T) {
		raw := `Device Model:     ST4000VN008
Serial Number:    ZDH001
SMART overall-health self-assessment test result: PASSED
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       0
  9 Power_On_Hours          0x0032   090   090   000    Old_age   Always       -       8800
194 Temperature_Celsius     0x0022   034   040   000    Old_age   Always       -       34 (0 18 0 0 0)
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       0
198 Offline_Uncorrectable   0x0010   100   100   000    Old_age   Offline      -       0`
		dev, err := ParseSmartctlAuto("/dev/sda", []byte(raw), 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dev.Source != "smartctl-text" || dev.Health != DeviceHealthPassed || dev.TempC == nil || *dev.TempC != 34 || dev.PowerOnHours == nil || *dev.PowerOnHours != 8800 {
			t.Fatalf("unexpected text healthy device: %+v", dev)
		}
	})

	t.Run("text warning and failed", func(t *testing.T) {
		warn := `Device Model:     WD Blue
SMART overall-health self-assessment test result: PASSED
  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       4`
		dWarn, err := ParseSmartctlText("/dev/sdb", warn, 0)
		if err != nil || dWarn.Health != DeviceHealthWarning {
			t.Fatalf("got (%+v, %v), want warning", dWarn, err)
		}

		fail := `Model Number: WDC
SMART overall-health self-assessment test result: FAILED!`
		dFail, err := ParseSmartctlText("/dev/sdc", fail, 8)
		if err != nil || dFail.Health != DeviceHealthFailed {
			t.Fatalf("got (%+v, %v), want failed", dFail, err)
		}
	})

	t.Run("text standby and empty", func(t *testing.T) {
		dStandby, err := ParseSmartctlText("/dev/sdd", "Device is in STANDBY mode, exit(2)\n", 2)
		if err != nil || dStandby.Health != DeviceHealthStandby {
			t.Fatalf("got (%+v, %v), want standby", dStandby, err)
		}
		if _, err := ParseSmartctlText("/dev/sde", "   ", 0); err == nil {
			t.Fatal("expected error for empty text")
		}
	})

	t.Run("text NVMe section", func(t *testing.T) {
		raw := `Model Number: Samsung PM9A1
SMART Health Status: OK
Critical Warning: 0x00
Temperature: 41 Celsius
Percentage Used: 91%
Media and Data Integrity Errors: 0
Power On Hours: 1,234`
		dev, err := ParseSmartctlText("/dev/nvme0n1", raw, 0)
		if err != nil || dev.Health != DeviceHealthWarning || dev.TempC == nil || *dev.TempC != 41 || dev.PowerOnHours == nil || *dev.PowerOnHours != 1234 {
			t.Fatalf("unexpected NVMe text device: (%+v, %v)", dev, err)
		}
	})

	t.Run("auto dispatches JSON", func(t *testing.T) {
		dev, err := ParseSmartctlAuto("/dev/sda", []byte(`  {"smart_status":{"passed":true}}`), 0)
		if err != nil || dev.Source != "smartctl-json" || dev.Health != DeviceHealthPassed {
			t.Fatalf("got (%+v, %v), want smartctl-json passed", dev, err)
		}
	})
}

func TestParseNVMeSmartLog(t *testing.T) {
	t.Run("JSON Kelvin to Celsius", func(t *testing.T) {
		raw := []byte(`{"critical_warning":0,"temperature":311,"percent_used":10,"media_errors":0,"power_on_hours":420}`)
		dev, err := ParseNVMeSmartLog("/dev/nvme0n1", raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dev.Health != DeviceHealthPassed || dev.TempC == nil || *dev.TempC != 38 || dev.WearPct == nil || *dev.WearPct != 10 {
			t.Fatalf("unexpected nvme json device: %+v", dev)
		}
	})

	t.Run("JSON percentage_used alias and critical warning", func(t *testing.T) {
		raw := []byte(`{"critical_warning":2,"temperature":42,"percentage_used":50}`)
		dev, err := ParseNVMeSmartLog("/dev/nvme1n1", raw)
		if err != nil || dev.Health != DeviceHealthFailed || dev.TempC == nil || *dev.TempC != 42 {
			t.Fatalf("got (%+v, %v), want failed with 42C", dev, err)
		}
	})

	t.Run("text format", func(t *testing.T) {
		raw := `Smart Log for NVME device:nvme0n1 namespace-id:ffffffff
critical_warning			: 0
temperature				: 39 C
percentage_used				: 15%
power_on_hours				: 2,000
media_errors				: 0`
		dev, err := ParseNVMeSmartLog("/dev/nvme0n1", []byte(raw))
		if err != nil || dev.Health != DeviceHealthPassed || dev.TempC == nil || *dev.TempC != 39 || dev.PowerOnHours == nil || *dev.PowerOnHours != 2000 {
			t.Fatalf("got (%+v, %v)", dev, err)
		}
	})

	t.Run("empty and invalid JSON", func(t *testing.T) {
		if _, err := ParseNVMeSmartLog("/dev/nvme0n1", nil); err == nil {
			t.Fatal("expected error for empty nvme log")
		}
		if _, err := ParseNVMeSmartLog("/dev/nvme0n1", []byte("{invalid")); err == nil {
			t.Fatal("expected error for malformed nvme JSON")
		}
	})
}

func TestClassifyCapabilityError(t *testing.T) {
	cases := []struct {
		stderr string
		want   CapabilityState
	}{
		{"Permission denied", CapabilityPermissionDenied},
		{"sudo: a password is required", CapabilityPermissionDenied},
		{"Operation not permitted", CapabilityPermissionDenied},
		{"You must be root to run this", CapabilityPermissionDenied},
		{"bash: zpool: command not found", CapabilityUnsupported},
		{"no pools available", CapabilityUnsupported},
		{"/proc/mdstat: No such file or directory", CapabilityUnsupported},
		{"SMART support is: Unavailable", CapabilityUnsupported},
		{"unable to detect device type", CapabilityUnsupported},
		{"unexpected internal failure", CapabilityError},
	}
	for _, tc := range cases {
		if got := ClassifyCapabilityError(tc.stderr, 1); got != tc.want {
			t.Fatalf("ClassifyCapabilityError(%q) = %q, want %q", tc.stderr, got, tc.want)
		}
	}
}

func TestSummarizeSnapshotPriorityAndCounters(t *testing.T) {
	// 1. unsupported (default)
	s := SummarizeSnapshot(SnapshotPayload{
		ZFS:   ZFSSection{Capability: CapabilityUnsupported},
		Mdadm: MdadmSection{Capability: CapabilityUnsupported},
		SMART: SMARTSection{Capability: CapabilityUnsupported},
	})
	if s.OverallStatus != StatusUnsupported {
		t.Fatalf("want unsupported, got %s", s.OverallStatus)
	}

	// 2. error beats unsupported
	s = SummarizeSnapshot(SnapshotPayload{
		ZFS:   ZFSSection{Capability: CapabilityUnsupported},
		Mdadm: MdadmSection{Capability: CapabilityError},
		SMART: SMARTSection{Capability: CapabilityUnsupported},
	})
	if s.OverallStatus != StatusError {
		t.Fatalf("want error, got %s", s.OverallStatus)
	}

	// 3. permission_denied beats error
	s = SummarizeSnapshot(SnapshotPayload{
		ZFS:   ZFSSection{Capability: CapabilityError},
		SMART: SMARTSection{Capability: CapabilityPermissionDenied},
	})
	if s.OverallStatus != StatusPermissionDenied {
		t.Fatalf("want permission_denied, got %s", s.OverallStatus)
	}

	// 4. healthy beats permission_denied
	s = SummarizeSnapshot(SnapshotPayload{
		ZFS:   ZFSSection{Capability: CapabilityAvailable, Pools: []ZFSPool{{Name: "rpool", Health: "ONLINE"}}},
		Mdadm: MdadmSection{Capability: CapabilityAvailable, Arrays: []MdadmArray{{Name: "md0", State: "active"}}},
		SMART: SMARTSection{Capability: CapabilityPermissionDenied, Devices: []SMARTDevice{{Health: DeviceHealthStandby}, {Health: DeviceHealthPassed}}},
	})
	if s.OverallStatus != StatusHealthy || s.ZFSPoolCount != 1 || s.MdadmArrayCount != 1 || s.SMARTDeviceCount != 2 || s.SMARTStandbyCount != 1 {
		t.Fatalf("unexpected healthy summary: %+v", s)
	}

	// 5. degraded beats healthy
	s = SummarizeSnapshot(SnapshotPayload{
		ZFS:   ZFSSection{Capability: CapabilityAvailable, Pools: []ZFSPool{{Name: "tank", Health: "DEGRADED"}}},
		Mdadm: MdadmSection{Capability: CapabilityAvailable, Arrays: []MdadmArray{{Name: "md0", State: "active", Degraded: true}}},
		SMART: SMARTSection{Capability: CapabilityAvailable, Devices: []SMARTDevice{{Health: DeviceHealthWarning}}},
	})
	if s.OverallStatus != StatusDegraded || s.ZFSDegradedCount != 1 || s.MdadmDegradedCount != 1 {
		t.Fatalf("unexpected degraded summary: %+v", s)
	}

	// 6. failing beats degraded
	s = SummarizeSnapshot(SnapshotPayload{
		ZFS:   ZFSSection{Capability: CapabilityAvailable, Pools: []ZFSPool{{Name: "tank", Health: "FAULTED"}}},
		Mdadm: MdadmSection{Capability: CapabilityAvailable, Arrays: []MdadmArray{{Name: "md0", State: "inactive"}}},
		SMART: SMARTSection{Capability: CapabilityAvailable, Devices: []SMARTDevice{{Health: DeviceHealthFailed}}},
	})
	if s.OverallStatus != StatusFailing || s.ZFSDegradedCount != 1 || s.MdadmDegradedCount != 1 || s.SMARTFailingCount != 1 {
		t.Fatalf("unexpected failing summary: %+v", s)
	}
}
