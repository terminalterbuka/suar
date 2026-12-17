package monitorsvc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"suar/internal/monitoring"
	"suar/internal/server"
)

func testCheckedAt() time.Time {
	return time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
}

func allOKStatus() server.CollectorStatus {
	out := server.CollectorStatus{}
	for _, name := range monitoring.AllCollectors {
		out[string(name)] = server.CollectorResult{State: monitoring.StateOK}
	}
	return out
}

func fullSuccessResult(serverID int64) monitoring.EvaluationResult {
	uptime := int64(12345)
	pct := 42.5
	return monitoring.EvaluationResult{
		ServerID:          serverID,
		OperationalStatus: "online",
		CheckedAt:         testCheckedAt(),
		LatencyMS:         250,
		UptimeSeconds:     &uptime,
		CPUPercent:        &pct,
		CollectorStatus:   allOKStatus(),
		ErrorStage:        server.ErrorStageFullSuccess,
	}
}

func TestBuildSnapshotPatchDiskRootPrimaryContract(t *testing.T) {
	legacy := &server.DiskData{Root: &server.DiskRoot{
		Filesystem: "/dev/root", MountPoint: "/", TotalBytes: 100, UsedBytes: 60, AvailableBytes: 40, UsedPercent: 60,
	}}
	modern := &server.DiskData{
		Primary: &server.DiskRoot{
			Filesystem: "/dev/sda4", Type: "xfs", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40,
		},
		Filesystems: []server.DiskEntry{{
			Filesystem: "/dev/sda4", Type: "xfs", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40,
		}},
	}
	both := &server.DiskData{
		Root:    &server.DiskRoot{Filesystem: "composefs", MountPoint: "/", TotalBytes: 10, UsedBytes: 10, AvailableBytes: 0, UsedPercent: 100},
		Primary: modern.Primary,
	}
	cases := []struct {
		name    string
		disk    *server.DiskData
		wantErr bool
	}{
		{"root-null-primary-present", modern, false},
		{"legacy-root-only", legacy, false},
		{"both-present", both, false},
		{"neither-present", &server.DiskData{}, true},
		{"nil-disk", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fullSuccessResult(42)
			res.DiskData = tc.disk
			patch, err := BuildSnapshotPatch(42, res)
			if tc.wantErr {
				if !errors.Is(err, ErrSnapshotMapping) {
					t.Fatalf("err = %v, want ErrSnapshotMapping", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.disk == nil {
				if patch.DiskData.Op != server.PatchUnchanged {
					t.Fatalf("nil disk patch op = %v, want PatchUnchanged", patch.DiskData.Op)
				}
				return
			}
			if patch.DiskData.Op != server.PatchSet {
				t.Fatalf("disk patch op = %v, want PatchSet", patch.DiskData.Op)
			}
			if patch.DiskData.Value.Root == nil && patch.DiskData.Value.Primary == nil {
				t.Fatal("both root and primary lost")
			}
			// Never substitute primary for a missing root.
			if tc.disk != nil && tc.disk.Root == nil && patch.DiskData.Value.Root != nil {
				t.Fatalf("root was substituted: %+v", patch.DiskData.Value.Root)
			}
		})
	}
}

func TestBuildSnapshotPatchFullSuccess(t *testing.T) {
	res := fullSuccessResult(7)
	patch, err := BuildSnapshotPatch(7, res)
	if err != nil {
		t.Fatal(err)
	}
	if patch.ServerID != 7 || patch.OperationalStatus != "online" || !patch.CheckedAt.Equal(res.CheckedAt) {
		t.Fatalf("identity/status = %+v", patch)
	}
	if patch.LastSuccessAt.Op != server.PatchSet || !patch.LastSuccessAt.Value.Equal(res.CheckedAt) {
		t.Fatalf("lastSuccess = %+v", patch.LastSuccessAt)
	}
	if patch.ErrorCode.Op != server.PatchClear || patch.ErrorCodeStage != server.ErrorStageFullSuccess {
		t.Fatalf("error = %+v stage=%d", patch.ErrorCode, patch.ErrorCodeStage)
	}
	if patch.UptimeSeconds.Op != server.PatchSet || patch.UptimeSeconds.Value != 12345 {
		t.Fatal("uptime not set")
	}
	if patch.MemoryTotalBytes.Op != server.PatchUnchanged {
		t.Fatal("nil metric must be PatchUnchanged, not cleared")
	}
	if patch.CollectorStatus.Op != server.PatchSet || len(patch.CollectorStatus.Value) != len(monitoring.AllCollectors) {
		t.Fatalf("collector status = %+v", patch.CollectorStatus)
	}
}

func TestBuildSnapshotPatchOfflineSSHFailure(t *testing.T) {
	res := fullSuccessResult(8)
	res.OperationalStatus = "offline"
	res.ErrorStage = server.ErrorStageSSHFailure
	code := "ssh_error"
	res.ErrorCode = &code
	res.CPUPercent = nil

	patch, err := BuildSnapshotPatch(8, res)
	if err != nil {
		t.Fatal(err)
	}
	if patch.OperationalStatus != "offline" || patch.ErrorCode.Op != server.PatchSet ||
		patch.ErrorCode.Value != "ssh_error" {
		t.Fatalf("offline patch = %+v", patch)
	}
	if patch.LastSuccessAt.Op != server.PatchUnchanged {
		t.Fatal("lastSuccess must not move on SSH failure")
	}
	if patch.CPUPercent.Op != server.PatchUnchanged {
		t.Fatal("missing metric must preserve previous value")
	}
}

func TestBuildSnapshotPatchDegradedCollectorFailure(t *testing.T) {
	res := fullSuccessResult(9)
	res.OperationalStatus = "degraded"
	res.ErrorStage = server.ErrorStageCollectorEvaluation
	summary := monitoring.SummaryFailed
	res.ErrorCode = &summary
	failedCode := commandFailedCode()
	res.CollectorStatus["disk"] = server.CollectorResult{State: monitoring.StateFailed, Code: &failedCode}

	patch, err := BuildSnapshotPatch(9, res)
	if err != nil {
		t.Fatal(err)
	}
	if patch.OperationalStatus != "degraded" || patch.ErrorCode.Value != monitoring.SummaryFailed {
		t.Fatalf("degraded patch = %+v", patch)
	}
	if patch.LastSuccessAt.Op != server.PatchUnchanged {
		t.Fatal("lastSuccess must not move on collector failure")
	}
	if patch.DiskData.Op != server.PatchUnchanged {
		t.Fatal("failed optional disk must not clear previous disk")
	}
}

func commandFailedCode() string { return "command_failed" }

func TestBuildSnapshotPatchRejectsInvalidResults(t *testing.T) {
	valid := fullSuccessResult(10)
	cases := []struct {
		name   string
		server int64
		mutate func(*monitoring.EvaluationResult)
	}{
		{"identity", 11, func(r *monitoring.EvaluationResult) {}},
		{"stage status mismatch", 10, func(r *monitoring.EvaluationResult) {
			r.OperationalStatus = "online"
			r.ErrorStage = server.ErrorStageSSHFailure
			code := "ssh_error"
			r.ErrorCode = &code
		}},
		{"negative latency", 10, func(r *monitoring.EvaluationResult) { r.LatencyMS = -1 }},
		{"zero checkedAt", 10, func(r *monitoring.EvaluationResult) { r.CheckedAt = time.Time{} }},
		{"non UTC checkedAt", 10, func(r *monitoring.EvaluationResult) {
			r.CheckedAt = time.Date(2026, 2, 1, 12, 0, 0, 0, time.FixedZone("x", 3600))
		}},
		{"full success with code", 10, func(r *monitoring.EvaluationResult) {
			code := "oops"
			r.ErrorCode = &code
		}},
		{"nil collector status", 10, func(r *monitoring.EvaluationResult) { r.CollectorStatus = nil }},
		{"disk root nil", 10, func(r *monitoring.EvaluationResult) { r.DiskData = &server.DiskData{} }},
		{"invalid disk", 10, func(r *monitoring.EvaluationResult) {
			r.DiskData = &server.DiskData{Root: &server.DiskRoot{
				Filesystem: "x", MountPoint: "/", TotalBytes: -1,
			}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := valid
			res.CollectorStatus = allOKStatus()
			tc.mutate(&res)
			_, err := BuildSnapshotPatch(tc.server, res)
			if !errors.Is(err, ErrSnapshotMapping) {
				t.Fatalf("err = %v, want ErrSnapshotMapping", err)
			}
		})
	}
}

func TestBuildSnapshotPatchPreservesCapabilityContract(t *testing.T) {
	res := fullSuccessResult(12)
	res.CapabilityData = &server.CapabilityData{
		CollectedAt:  "2026-02-01T12:00:00Z",
		Capabilities: []server.CapabilityEntry{},
		Errors:       []server.CapabilityError{},
	}
	patch, err := BuildSnapshotPatch(12, res)
	if err != nil {
		t.Fatal(err)
	}
	if patch.CapabilityData.Op != server.PatchSet {
		t.Fatal("capability data not set")
	}
	data, err := json.Marshal(patch.CapabilityData.Value)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"capabilities":[]`) || !strings.Contains(string(data), `"errors":[]`) {
		t.Fatalf("capability JSON = %s", data)
	}
}

func TestBuildSnapshotPatchObservabilityAndNetwork(t *testing.T) {
	res := fullSuccessResult(15)
	cores, rq, pt, pb := 4, 2, 180, 1
	u, sy, ioW, irq, oth, idl := 20.0, 5.0, 2.0, 1.0, 0.5, 71.5
	iface := "eth0"
	rxRaw, txRaw, rxErr, txErr := int64(10000), int64(5000), int64(1), int64(0)
	sampledAt := testCheckedAt()
	res.LogicalCPUCount = &cores
	res.RunqSize = &rq
	res.ProcsTotal = &pt
	res.ProcsBlocked = &pb
	res.CPUUserPct = &u
	res.CPUSystemPct = &sy
	res.CPUIowaitPct = &ioW
	res.CPUIRQPct = &irq
	res.CPUOtherPct = &oth
	res.CPUIdlePct = &idl
	res.NetInterface = &iface
	res.NetRXBytesRaw = &rxRaw
	res.NetTXBytesRaw = &txRaw
	res.NetRXErrorsRaw = &rxErr
	res.NetTXErrorsRaw = &txErr
	res.NetSampledAt = &sampledAt

	patch, err := BuildSnapshotPatch(15, res)
	if err != nil {
		t.Fatalf("BuildSnapshotPatch: %v", err)
	}
	if patch.CPUCores.Op != server.PatchSet || patch.CPUCores.Value != 4 ||
		patch.RunqSize.Op != server.PatchSet || patch.RunqSize.Value != 2 ||
		patch.ProcsTotal.Op != server.PatchSet || patch.ProcsTotal.Value != 180 ||
		patch.ProcsBlocked.Op != server.PatchSet || patch.ProcsBlocked.Value != 1 ||
		patch.CPUUserPct.Op != server.PatchSet || patch.CPUUserPct.Value != 20.0 ||
		patch.NetInterface.Op != server.PatchSet || patch.NetInterface.Value != "eth0" ||
		patch.NetRXBytesRaw.Op != server.PatchSet || patch.NetRXBytesRaw.Value != 10000 ||
		patch.NetRXErrors.Op != server.PatchSet || patch.NetRXErrors.Value != 1 ||
		patch.NetRXBps.Op != server.PatchUnchanged {
		t.Fatalf("unexpected observability patch: %+v", patch)
	}

	// Unsupported network clears stale network fields.
	res.CollectorStatus[string(monitoring.CollectorNetwork)] = server.CollectorResult{State: monitoring.StateUnsupported}
	res.NetInterface = nil
	res.NetRXBytesRaw = nil
	res.NetTXBytesRaw = nil
	res.NetRXErrorsRaw = nil
	res.NetTXErrorsRaw = nil
	res.NetSampledAt = nil
	unsupPatch, err := BuildSnapshotPatch(15, res)
	if err != nil {
		t.Fatalf("BuildSnapshotPatch unsupported network: %v", err)
	}
	if unsupPatch.NetInterface.Op != server.PatchClear || unsupPatch.NetRXBps.Op != server.PatchClear || unsupPatch.NetRXBytesRaw.Op != server.PatchClear {
		t.Fatalf("unsupported network must clear stale fields: %+v", unsupPatch)
	}
}

func TestBuildSnapshotPatchTemperature(t *testing.T) {
	res := fullSuccessResult(21)
	cpuC, maxC := 61.5, 68.0
	res.TempCPUC = &cpuC
	res.TempMaxC = &maxC
	res.TempSensors = []server.TempSensor{
		{ID: "hwmon0:temp1", Name: "coretemp", Label: "Package id 0", Source: "hwmon", TempC: 61.5},
		{ID: "hwmon1:temp1", Name: "nvme", Label: "Composite", Source: "hwmon", TempC: 68.0},
	}

	patch, err := BuildSnapshotPatch(21, res)
	if err != nil {
		t.Fatalf("BuildSnapshotPatch temperature ok: %v", err)
	}
	if patch.TempCPUC.Op != server.PatchSet || patch.TempCPUC.Value != 61.5 ||
		patch.TempMaxC.Op != server.PatchSet || patch.TempMaxC.Value != 68.0 ||
		patch.TempSensors.Op != server.PatchSet || len(patch.TempSensors.Value) != 2 {
		t.Fatalf("unexpected temperature patch: %+v", patch)
	}

	// StateUnsupported (VPS) clears stale thermal values.
	code := "temperature_unavailable"
	res.CollectorStatus[string(monitoring.CollectorTemperature)] = server.CollectorResult{State: monitoring.StateUnsupported, Code: &code}
	res.TempCPUC = nil
	res.TempMaxC = nil
	res.TempSensors = nil
	unsupPatch, err := BuildSnapshotPatch(21, res)
	if err != nil {
		t.Fatalf("BuildSnapshotPatch unsupported temperature: %v", err)
	}
	if unsupPatch.TempCPUC.Op != server.PatchClear || unsupPatch.TempMaxC.Op != server.PatchClear || unsupPatch.TempSensors.Op != server.PatchClear {
		t.Fatalf("unsupported temperature must clear stale fields: %+v", unsupPatch)
	}

	// StateNotRun keeps previous thermal values.
	res.CollectorStatus[string(monitoring.CollectorTemperature)] = server.CollectorResult{State: monitoring.StateNotRun}
	keepPatch, err := BuildSnapshotPatch(21, res)
	if err != nil {
		t.Fatalf("BuildSnapshotPatch not_run temperature: %v", err)
	}
	if keepPatch.TempCPUC.Op != server.PatchUnchanged || keepPatch.TempMaxC.Op != server.PatchUnchanged || keepPatch.TempSensors.Op != server.PatchUnchanged {
		t.Fatalf("not_run temperature must keep stale fields: %+v", keepPatch)
	}
}
