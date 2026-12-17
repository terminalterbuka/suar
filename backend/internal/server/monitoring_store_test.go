package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func successPatch(serverID int64, at time.Time) MonitoringSnapshotPatch {
	version := "27.3.1"
	return MonitoringSnapshotPatch{
		ServerID:             serverID,
		OperationalStatus:    "online",
		CheckedAt:            at,
		LastSuccessAt:        SetValue(at),
		LatencyMS:            SetValue(int64(12)),
		DetectedHostname:     SetValue("web-01"),
		OSID:                 SetValue("debian"),
		OSName:               SetValue("Debian GNU/Linux"),
		OSVersion:            SetValue("13"),
		KernelVersion:        SetValue("6.12.0"),
		Architecture:         SetValue("x86_64"),
		UptimeSeconds:        SetValue(int64(3600)),
		Load1:                SetValue(0.25),
		Load5:                SetValue(0.30),
		Load15:               SetValue(0.40),
		CPUPercent:           SetValue(12.5),
		MemoryTotalBytes:     SetValue(int64(1024)),
		MemoryAvailableBytes: SetValue(int64(512)),
		MemoryUsedPercent:    SetValue(50.0),
		DiskData: SetValue(DiskData{Root: &DiskRoot{
			Filesystem:     "/dev/root",
			MountPoint:     "/",
			TotalBytes:     100,
			UsedBytes:      60,
			AvailableBytes: 40,
			UsedPercent:    60.0,
		}}),
		CapabilityData: SetValue(CapabilityData{
			CollectedAt: at.UTC().Format(time.RFC3339),
			Capabilities: []CapabilityEntry{
				{Capability: "docker", Available: true, Version: &version},
				{Capability: "podman", Available: false, Version: nil},
			},
			Errors: []CapabilityError{{Capability: "podman", Code: "not_available"}},
		}),
		CollectorStatus: SetValue(CollectorStatus{
			"cpu":          {State: "ok"},
			"capabilities": {State: "ok"},
		}),
		ErrorCode:      Clear[string](),
		ErrorCodeStage: ErrorStageFullSuccess,
	}
}

func TestMonitoringSnapshotInsertAndPreserveMetrics(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("monitor-01"))
	if err != nil {
		t.Fatal(err)
	}
	first := time.Now().UTC()
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(server.ID, first)); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	snapshot, err := store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.OperationalStatus != "online" || snapshot.CPUPercent == nil || *snapshot.CPUPercent != 12.5 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	if snapshot.LastSuccessAt == nil || !snapshot.LastSuccessAt.Equal(first.Truncate(time.Second)) {
		t.Fatalf("last_success_at = %v", snapshot.LastSuccessAt)
	}

	second := first.Add(2 * time.Minute)
	offline := MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "offline",
		CheckedAt:         second,
		LatencyMS:         Clear[int64](),
		ErrorCode:         SetValue("auth_failed"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, offline); err != nil {
		t.Fatalf("offline upsert: %v", err)
	}
	snapshot, err = store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.OperationalStatus != "offline" {
		t.Fatalf("status = %s", snapshot.OperationalStatus)
	}
	if snapshot.CPUPercent == nil || *snapshot.CPUPercent != 12.5 {
		t.Fatalf("required metric was overwritten: %v", snapshot.CPUPercent)
	}
	if snapshot.LastSuccessAt == nil || !snapshot.LastSuccessAt.Equal(first.Truncate(time.Second)) {
		t.Fatalf("last_success_at changed: %v", snapshot.LastSuccessAt)
	}
	if snapshot.LatencyMS != nil {
		t.Fatalf("latency should be cleared on SSH failure: %v", snapshot.LatencyMS)
	}
	if snapshot.ErrorCode == nil || *snapshot.ErrorCode != "auth_failed" {
		t.Fatalf("error_code = %v", snapshot.ErrorCode)
	}
}

func TestMonitoringPatchOperations(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("patch-01"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(server.ID, now)); err != nil {
		t.Fatal(err)
	}

	patch := MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "degraded",
		CheckedAt:         now.Add(time.Minute),
		CPUPercent:        SetValue(0.0),
		OSID:              Clear[string](),
		ErrorCode:         SetValue("required_collector_failed"),
		ErrorCodeStage:    ErrorStageCollectorEvaluation,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CPUPercent == nil || *got.CPUPercent != 0 {
		t.Fatalf("zero Set must persist zero: %v", got.CPUPercent)
	}
	if got.OSID != nil {
		t.Fatalf("Clear must produce NULL: %v", *got.OSID)
	}
	if got.MemoryUsedPercent == nil || *got.MemoryUsedPercent != 50.0 {
		t.Fatalf("Unchanged must keep prior value: %v", got.MemoryUsedPercent)
	}
}

func TestErrorCodeStageMatrix(t *testing.T) {
	now := time.Now().UTC()
	sshCodes := []string{
		"credential_missing", "credential_invalid", "auth_failed",
		"host_key_untrusted", "host_key_changed", "host_key_invalid",
		"dns_failed", "connection_refused", "unreachable",
		"connection_timeout", "handshake_failed", "ssh_timeout", "ssh_error",
	}
	for _, code := range sshCodes {
		p := MonitoringSnapshotPatch{
			ServerID: 1, OperationalStatus: "offline", CheckedAt: now,
			ErrorCode: SetValue(code), ErrorCodeStage: ErrorStageSSHFailure,
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("SSH code %s rejected: %v", code, err)
		}
	}
	for _, code := range []string{
		"required_collector_failed", "required_collector_timeout",
		"collector_not_run", "unsupported_required_collector",
	} {
		p := MonitoringSnapshotPatch{
			ServerID: 1, OperationalStatus: "degraded", CheckedAt: now,
			ErrorCode: SetValue(code), ErrorCodeStage: ErrorStageCollectorEvaluation,
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("summary code %s rejected: %v", code, err)
		}
	}

	clearCollector := MonitoringSnapshotPatch{ServerID: 1, OperationalStatus: "online", CheckedAt: now,
		ErrorCode: Clear[string](), ErrorCodeStage: ErrorStageCollectorEvaluation}
	if err := clearCollector.Validate(); err != nil {
		t.Fatalf("collector clear rejected: %v", err)
	}
	fullClear := MonitoringSnapshotPatch{ServerID: 1, OperationalStatus: "online", CheckedAt: now,
		ErrorCode: Clear[string](), ErrorCodeStage: ErrorStageFullSuccess}
	if err := fullClear.Validate(); err != nil {
		t.Fatalf("full success clear rejected: %v", err)
	}

	for _, stage := range []ErrorCodeStage{ErrorStageSSHFailure, ErrorStageCollectorEvaluation, ErrorStageFullSuccess} {
		p := MonitoringSnapshotPatch{ServerID: 1, OperationalStatus: "online", CheckedAt: now,
			ErrorCode: Keep[string](), ErrorCodeStage: stage}
		if err := p.Validate(); !errors.Is(err, ErrInvalidErrorCode) {
			t.Fatalf("stage %d PatchUnchanged err = %v", stage, err)
		}
	}

	bad := MonitoringSnapshotPatch{ServerID: 1, OperationalStatus: "offline", CheckedAt: now,
		ErrorCode: SetValue("auth_failed"), ErrorCodeStage: ErrorStageCollectorEvaluation}
	if err := bad.Validate(); !errors.Is(err, ErrInvalidErrorCode) {
		t.Fatalf("cross-category err = %v", err)
	}
	bad.OperationalStatus = "online"
	bad.ErrorCode = SetValue("required_collector_failed")
	bad.ErrorCodeStage = ErrorStageFullSuccess
	if err := bad.Validate(); !errors.Is(err, ErrInvalidErrorCode) {
		t.Fatalf("full success with code err = %v", err)
	}
	bad.ErrorCodeStage = ErrorCodeStage(99)
	bad.ErrorCode = Clear[string]()
	if err := bad.Validate(); !errors.Is(err, ErrInvalidErrorCodeStage) {
		t.Fatalf("unknown stage err = %v", err)
	}
	bad.ErrorCodeStage = ErrorStageFullSuccess
	bad.CPUPercent = Patch[float64]{Op: PatchOp(99)}
	if err := bad.Validate(); !errors.Is(err, ErrInvalidPatchOperation) {
		t.Fatalf("unknown patch op err = %v", err)
	}
}

func TestInvalidPatchRejectedBeforeSQL(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	patch := MonitoringSnapshotPatch{
		ServerID:          999999,
		OperationalStatus: "offline",
		CheckedAt:         time.Now().UTC(),
		ErrorCode:         SetValue("not_a_real_code"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); !errors.Is(err, ErrInvalidErrorCode) {
		t.Fatalf("validation err = %v, want ErrInvalidErrorCode", err)
	}
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM server_monitoring_snapshots`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("invalid patch wrote rows: %d, %v", n, err)
	}
}

func TestCapabilityDataJSONContract(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("json-01"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	patch := successPatch(server.ID, now)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); err != nil {
		t.Fatal(err)
	}

	var raw string
	if err := store.db.QueryRow(`SELECT capability_data FROM server_monitoring_snapshots WHERE server_id = $1`, server.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatal(err)
	}
	errs, ok := decoded["errors"].([]any)
	if !ok || len(errs) != 1 {
		t.Fatalf("errors = %#v", decoded["errors"])
	}
	errEntry := errs[0].(map[string]any)
	if errEntry["capability"] != "podman" {
		t.Fatalf("errors must use capability: %#v", errEntry)
	}
	if _, hasCollector := errEntry["collector"]; hasCollector {
		t.Fatalf("errors must not use collector: %#v", errEntry)
	}
	caps := decoded["capabilities"].([]any)
	podman := caps[1].(map[string]any)
	if value, ok := podman["version"]; !ok || value != nil {
		t.Fatalf("nil version must serialize as null: %v", decoded)
	}

	empty := successPatch(server.ID, now.Add(time.Minute))
	empty.CapabilityData = SetValue(CapabilityData{CollectedAt: now.UTC().Format(time.RFC3339)})
	if err := store.UpsertMonitoringSnapshot(ctx, nil, empty); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT capability_data FROM server_monitoring_snapshots WHERE server_id = $1`, server.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var emptyDecoded map[string]any
	if err := json.Unmarshal([]byte(raw), &emptyDecoded); err != nil {
		t.Fatal(err)
	}
	if emptyCaps, ok := emptyDecoded["capabilities"].([]any); !ok || len(emptyCaps) != 0 {
		t.Fatalf("empty capabilities must serialize as array: %#v", emptyDecoded["capabilities"])
	}
	if emptyErrs, ok := emptyDecoded["errors"].([]any); !ok || len(emptyErrs) != 0 {
		t.Fatalf("empty errors must serialize as array: %#v", emptyDecoded["errors"])
	}
}

func TestCapabilityDataRejectsUnsanitizedCode(t *testing.T) {
	value := CapabilityData{
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Errors:      []CapabilityError{{Capability: "podman", Code: "failed: stdout raw output\n"}},
	}
	if err := validateCapabilityData(&value); err == nil {
		t.Fatal("unsanitized capability error code accepted")
	}
}

func TestMonitoringTransactionOwnership(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("tx-monitor"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMonitoringSnapshot(ctx, tx, successPatch(server.ID, now)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetMonitoringSnapshot(ctx, server.ID); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("rollback left snapshot: %v", err)
	}

	tx, err = store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMonitoringSnapshot(ctx, tx, successPatch(server.ID, now)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetMonitoringSnapshot(ctx, server.ID); err != nil {
		t.Fatalf("commit did not store snapshot: %v", err)
	}
}

func TestMonitoringSnapshotMissingServer(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	patch := successPatch(999999, time.Now().UTC())
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); !errors.Is(err, ErrNoServer) {
		t.Fatalf("err = %v, want ErrNoServer", err)
	}
}

func TestMonitoringTxNilStillUsesDB(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("tx-nil"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(server.ID, time.Now().UTC())); err != nil {
		t.Fatalf("nil tx upsert: %v", err)
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM server_monitoring_snapshots WHERE server_id = $1`, server.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("snapshot count=%d err=%v", count, err)
	}
}

func TestSanitizedCodeContract(t *testing.T) {
	unsupported := CollectorStatus{"capabilities": {State: "unsupported"}}
	if err := validateCollectorStatus(&unsupported); err != nil {
		t.Fatalf("unsupported without code must be valid: %v", err)
	}
	for _, code := range []string{"auth_failed", "not_available", "supported", "unsupported_required_collector"} {
		if !isSanitizedCode(code) {
			t.Fatalf("valid code rejected: %s", code)
		}
	}
	for _, code := range []string{"", "raw stdout\n", "stdout: secret", strings.Repeat("a", 65)} {
		if isSanitizedCode(code) {
			t.Fatalf("invalid code accepted: %q", code)
		}
	}
}

func TestNoRawSSHOutputPersisted(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("no-raw"))
	if err != nil {
		t.Fatal(err)
	}
	patch := successPatch(server.ID, time.Now().UTC())
	patch.ErrorCode = SetValue(fmt.Sprintf("ssh_error: %s", "raw stderr"))
	patch.ErrorCodeStage = ErrorStageSSHFailure
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); !errors.Is(err, ErrInvalidErrorCode) {
		t.Fatalf("raw stderr code accepted: %v", err)
	}
}

func TestOfflineFirstSnapshotNullLastSuccess(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("offline-first"))
	if err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Now().UTC().Truncate(time.Second)
	patch := MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "offline",
		CheckedAt:         checkedAt,
		LatencyMS:         Clear[int64](),
		ErrorCode:         SetValue("auth_failed"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); err != nil {
		t.Fatalf("offline upsert: %v", err)
	}

	got, err := store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatalf("read offline snapshot: %v", err)
	}
	if got.CheckedAt == nil || !got.CheckedAt.Equal(checkedAt) {
		t.Fatalf("checked_at = %v, want %v", got.CheckedAt, checkedAt)
	}
	if got.LastSuccessAt != nil {
		t.Fatalf("last_success_at = %v, want nil", got.LastSuccessAt)
	}
	if got.CPUPercent != nil {
		t.Fatalf("cpu_percent = %v, want nil", got.CPUPercent)
	}
	if got.ErrorCode == nil || *got.ErrorCode != "auth_failed" {
		t.Fatalf("error_code = %v", got.ErrorCode)
	}
}

func TestOfflineAfterSuccessPreservesLastSuccessAndMetrics(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("offline-after"))
	if err != nil {
		t.Fatal(err)
	}
	successAt := time.Now().UTC().Truncate(time.Second)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(server.ID, successAt)); err != nil {
		t.Fatal(err)
	}

	offlineAt := successAt.Add(2 * time.Minute)
	patch := MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "offline",
		CheckedAt:         offlineAt,
		LatencyMS:         Clear[int64](),
		ErrorCode:         SetValue("unreachable"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CheckedAt == nil || !got.CheckedAt.Equal(offlineAt) {
		t.Fatalf("checked_at = %v, want %v", got.CheckedAt, offlineAt)
	}
	if got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(successAt) {
		t.Fatalf("last_success_at = %v, want %v", got.LastSuccessAt, successAt)
	}
	if got.CPUPercent == nil || *got.CPUPercent != 12.5 {
		t.Fatalf("cpu_percent changed: %v", got.CPUPercent)
	}
	if got.DiskData == nil || got.DiskData.Root == nil {
		t.Fatalf("disk_data was overwritten: %+v", got.DiskData)
	}
}

func TestDiskDataPatchContract(t *testing.T) {
	if err := validateDiskData(&DiskData{}); !errors.Is(err, ErrInvalidDiskData) {
		t.Fatalf("nil root err = %v", err)
	}
	valid := DiskData{Root: &DiskRoot{
		Filesystem: "/dev/root", MountPoint: "/",
		TotalBytes: 100, UsedBytes: 60, AvailableBytes: 40, UsedPercent: 60,
	}}
	if err := validateDiskData(&valid); err != nil {
		t.Fatalf("valid root rejected: %v", err)
	}

	ctx := context.Background()
	_, store := testDB(t)
	server, err := store.Create(ctx, nil, sampleServer("disk-patch"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(server.ID, now)); err != nil {
		t.Fatal(err)
	}

	keep := MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "degraded",
		CheckedAt:         now.Add(time.Minute),
		DiskData:          Keep[DiskData](),
		ErrorCode:         SetValue("required_collector_failed"),
		ErrorCodeStage:    ErrorStageCollectorEvaluation,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, keep); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DiskData == nil || got.DiskData.Root == nil {
		t.Fatalf("PatchUnchanged lost disk data: %+v", got.DiskData)
	}

	clear := MonitoringSnapshotPatch{
		ServerID:          server.ID,
		OperationalStatus: "degraded",
		CheckedAt:         now.Add(2 * time.Minute),
		DiskData:          Clear[DiskData](),
		ErrorCode:         Clear[string](),
		ErrorCodeStage:    ErrorStageCollectorEvaluation,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, clear); err != nil {
		t.Fatal(err)
	}
	got, err = store.GetMonitoringSnapshot(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DiskData != nil {
		t.Fatalf("PatchClear left disk data: %+v", got.DiskData)
	}
}

func TestDiskDataRootAndPrimaryContract(t *testing.T) {
	legacy := DiskData{Root: &DiskRoot{
		Filesystem: "/dev/root", MountPoint: "/", TotalBytes: 100, UsedBytes: 60, AvailableBytes: 40, UsedPercent: 60,
	}}
	if err := validateDiskData(&legacy); err != nil {
		t.Fatalf("legacy root-only snapshot rejected: %v", err)
	}
	noRoot := DiskData{Primary: &DiskRoot{
		Filesystem: "/dev/sda4", Type: "xfs", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40,
	}}
	if err := validateDiskData(&noRoot); err != nil {
		t.Fatalf("root-unavailable snapshot rejected: %v", err)
	}
	if err := validateDiskData(&DiskData{}); !errors.Is(err, ErrInvalidDiskData) {
		t.Fatalf("empty disk data err = %v, want ErrInvalidDiskData", err)
	}

	// The optional primary field survives the JSON round-trip used by the store.
	raw, err := marshalDiskData(&noRoot)
	if err != nil {
		t.Fatal(err)
	}
	encoded, ok := raw.(string)
	if !ok {
		t.Fatalf("marshalDiskData returned %T", raw)
	}
	var decoded DiskData
	if err := json.Unmarshal([]byte(encoded), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Root != nil || decoded.Primary == nil || decoded.Primary.MountPoint != "/var" {
		t.Fatalf("round-trip = %+v", decoded)
	}
}

func TestDiskSnapshotPersistenceRootNullAndLegacy(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("disk-compat"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	cases := []struct {
		name    string
		disk    DiskData
		wantErr bool
	}{
		{
			name: "root-null-primary-present",
			disk: DiskData{Primary: &DiskRoot{
				Filesystem: "/dev/sda4", Type: "xfs", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40,
			}, Filesystems: []DiskEntry{{
				Filesystem: "/dev/sda4", Type: "xfs", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40,
			}}},
		},
		{
			name: "legacy-root-only",
			disk: DiskData{Root: &DiskRoot{
				Filesystem: "/dev/root", MountPoint: "/", TotalBytes: 100, UsedBytes: 60, AvailableBytes: 40, UsedPercent: 60,
			}},
		},
		{
			name: "both-present",
			disk: DiskData{
				Root:    &DiskRoot{Filesystem: "composefs", MountPoint: "/", TotalBytes: 10, UsedBytes: 10, AvailableBytes: 0, UsedPercent: 100},
				Primary: &DiskRoot{Filesystem: "/dev/sda4", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40},
			},
		},
		{name: "neither-present", disk: DiskData{}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			patch := successPatch(srv.ID, now)
			patch.DiskData = SetValue(tc.disk)
			err := store.UpsertMonitoringSnapshot(ctx, nil, patch)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidDiskData) {
					t.Fatalf("upsert err = %v, want ErrInvalidDiskData", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.GetMonitoringSnapshot(ctx, srv.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.DiskData == nil {
				t.Fatal("disk data lost after retrieval")
			}
			if (got.DiskData.Root == nil) != (tc.disk.Root == nil) {
				t.Fatalf("root null semantics changed: got %+v, want %+v", got.DiskData.Root, tc.disk.Root)
			}
			if (got.DiskData.Primary == nil) != (tc.disk.Primary == nil) {
				t.Fatalf("primary null semantics changed: got %+v, want %+v", got.DiskData.Primary, tc.disk.Primary)
			}
			if tc.disk.Root == nil && got.DiskData.Primary != nil && got.DiskData.Primary.MountPoint != tc.disk.Primary.MountPoint {
				t.Fatalf("primary replaced: %+v", got.DiskData.Primary)
			}
			if tc.disk.Root != nil && got.DiskData.Root != nil && got.DiskData.Root.MountPoint != tc.disk.Root.MountPoint {
				t.Fatalf("root changed: %+v", got.DiskData.Root)
			}
		})
	}
}

func TestDiskDataInvalidRootRejectedBeforeSQL(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	patch := successPatch(999999, time.Now().UTC())
	patch.DiskData = SetValue(DiskData{})
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); !errors.Is(err, ErrInvalidDiskData) {
		t.Fatalf("invalid disk root err = %v", err)
	}
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM server_monitoring_snapshots`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("invalid disk root wrote rows: %d, %v", n, err)
	}
}

func TestCapabilityCollectedAtUTCValidation(t *testing.T) {
	valid := CapabilityData{CollectedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := validateCapabilityData(&valid); err != nil {
		t.Fatalf("UTC timestamp rejected: %v", err)
	}
	invalid := CapabilityData{CollectedAt: "2026-11-19T10:00:00+07:00"}
	if err := validateCapabilityData(&invalid); err == nil {
		t.Fatal("non-UTC timestamp accepted")
	}
}

func TestCollectorDurationValidation(t *testing.T) {
	negative := int64(-1)
	zero := int64(0)
	positive := int64(3)

	if err := validateCollectorStatus(&CollectorStatus{"cpu": {State: "ok", DurationMS: &negative}}); err == nil {
		t.Fatal("negative duration accepted")
	}
	for _, value := range []*int64{nil, &zero, &positive} {
		status := CollectorStatus{"cpu": {State: "ok", DurationMS: value}}
		if err := validateCollectorStatus(&status); err != nil {
			t.Fatalf("duration %v rejected: %v", value, err)
		}
	}
}

func TestCollectorInvalidDurationRejectedBeforeSQL(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	negative := int64(-1)
	patch := successPatch(999999, time.Now().UTC())
	patch.CollectorStatus = SetValue(CollectorStatus{"cpu": {State: "ok", DurationMS: &negative}})
	if err := store.UpsertMonitoringSnapshot(ctx, nil, patch); err == nil {
		t.Fatal("negative duration accepted")
	}
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM server_monitoring_snapshots`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("invalid duration wrote rows: %d, %v", n, err)
	}
}

func TestUpsertMonitoringSnapshotSyncsServerConnectivityStatus(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("conn-sync"))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	if err := store.SetConnectivityResult(ctx, srv.ID, StatusReachable, "Debian", "6.1", "amd64", "conn-sync"); err != nil {
		t.Fatal(err)
	}

	// Failed monitoring poll marks health=offline and must sync servers.status=unreachable.
	offlinePatch := MonitoringSnapshotPatch{
		ServerID:          srv.ID,
		OperationalStatus: HealthOffline,
		CheckedAt:         now,
		ErrorCode:         SetValue("connection_refused"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}
	if err := store.UpsertMonitoringSnapshot(ctx, nil, offlinePatch); err != nil {
		t.Fatalf("upsert offline: %v", err)
	}
	got, err := store.GetByID(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusUnreachable {
		t.Fatalf("server status after offline poll = %q, want %q", got.Status, StatusUnreachable)
	}

	// Subsequent successful poll restores servers.status=reachable.
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(srv.ID, now.Add(time.Minute))); err != nil {
		t.Fatalf("upsert online: %v", err)
	}
	got, err = store.GetByID(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusReachable {
		t.Fatalf("server status after online poll = %q, want %q", got.Status, StatusReachable)
	}
}

func TestMonitoringObservabilityAndNetworkDelta(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("net-delta-01"))
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	p1 := successPatch(srv.ID, t0)
	p1.CPUUserPct = SetValue(15.0)
	p1.CPUSystemPct = SetValue(5.0)
	p1.CPUIowaitPct = SetValue(1.5)
	p1.CPUIRQPct = SetValue(0.5)
	p1.CPUOtherPct = SetValue(0.0)
	p1.CPUIdlePct = SetValue(78.0)
	p1.RunqSize = SetValue(2)
	p1.ProcsTotal = SetValue(120)
	p1.ProcsBlocked = SetValue(0)
	p1.CPUCores = SetValue(4)
	p1.NetInterface = SetValue("eth0")
	p1.NetRXBytesRaw = SetValue(int64(1000))
	p1.NetTXBytesRaw = SetValue(int64(2000))
	p1.NetRXErrors = SetValue(int64(3))
	p1.NetTXErrors = SetValue(int64(1))
	p1.NetSampledAt = SetValue(t0)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p1); err != nil {
		t.Fatalf("first poll: %v", err)
	}
	s1, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s1.NetRXBps != nil || s1.NetTXBps != nil {
		t.Fatalf("first poll must leave bps nil, got rx=%v tx=%v", s1.NetRXBps, s1.NetTXBps)
	}
	if s1.CPUCores == nil || *s1.CPUCores != 4 || s1.CPUUserPct == nil || *s1.CPUUserPct != 15.0 {
		t.Fatalf("observability fields missing: %+v", s1)
	}

	// Second poll 10s later -> rx_bps = 500, tx_bps = 1000, sample errors delta rx=2, tx=0.
	t1 := t0.Add(10 * time.Second)
	p2 := successPatch(srv.ID, t1)
	p2.NetInterface = SetValue("eth0")
	p2.NetRXBytesRaw = SetValue(int64(6000))
	p2.NetTXBytesRaw = SetValue(int64(12000))
	p2.NetRXErrors = SetValue(int64(5))
	p2.NetTXErrors = SetValue(int64(1))
	p2.NetSampledAt = SetValue(t1)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p2); err != nil {
		t.Fatalf("second poll: %v", err)
	}
	s2, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s2.NetRXBps == nil || *s2.NetRXBps != 500 || s2.NetTXBps == nil || *s2.NetTXBps != 1000 {
		t.Fatalf("delta bps = rx:%v tx:%v, want 500/1000", s2.NetRXBps, s2.NetTXBps)
	}

	// Counter reset (reboot) -> bps cleared to nil.
	t2 := t1.Add(10 * time.Second)
	p3 := successPatch(srv.ID, t2)
	p3.NetInterface = SetValue("eth0")
	p3.NetRXBytesRaw = SetValue(int64(100))
	p3.NetTXBytesRaw = SetValue(int64(200))
	p3.NetRXErrors = SetValue(int64(0))
	p3.NetTXErrors = SetValue(int64(0))
	p3.NetSampledAt = SetValue(t2)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p3); err != nil {
		t.Fatalf("counter wrap poll: %v", err)
	}
	s3, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s3.NetRXBps != nil || s3.NetTXBps != nil {
		t.Fatalf("counter wrap must clear bps, got rx=%v tx=%v", s3.NetRXBps, s3.NetTXBps)
	}

	// Validation rejects out-of-range percentages and negative counts/bps.
	badPct := successPatch(srv.ID, t2)
	badPct.CPUUserPct = SetValue(101.0)
	if err := badPct.Validate(); err == nil {
		t.Fatal("cpuUserPct > 100 accepted")
	}
	badBps := successPatch(srv.ID, t2)
	badBps.NetRXBps = SetValue(-1.0)
	if err := badBps.Validate(); err == nil {
		t.Fatal("negative netRxBps accepted")
	}
	badCnt := successPatch(srv.ID, t2)
	badCnt.RunqSize = SetValue(-1)
	if err := badCnt.Validate(); err == nil {
		t.Fatal("negative runqSize accepted")
	}
}

func TestTemperatureSnapshotAndSamples(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("temp-node-01"))
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	bad := successPatch(srv.ID, t0)
	bad.TempCPUC = SetValue(250.0)
	if err := bad.Validate(); err == nil {
		t.Fatal("out-of-range tempCpuC accepted")
	}

	max80 := 80.0
	crit100 := 100.0
	p1 := successPatch(srv.ID, t0)
	p1.TempCPUC = SetValue(58.4)
	p1.TempMaxC = SetValue(64.2)
	p1.TempSensors = SetValue([]TempSensor{
		{ID: "hwmon0:temp1", Name: "coretemp", Label: "Package id 0", Source: "hwmon", TempC: 58.4, MaxC: &max80, CritC: &crit100},
		{ID: "hwmon1:temp1", Name: "nvme", Label: "Composite", Source: "hwmon", TempC: 64.2},
	})
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p1); err != nil {
		t.Fatalf("upsert thermal snapshot: %v", err)
	}
	got, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.TempCPUC == nil || *got.TempCPUC != 58.4 || got.TempMaxC == nil || *got.TempMaxC != 64.2 || len(got.TempSensors) != 2 {
		t.Fatalf("snapshot thermal = cpu:%v max:%v sensors:%+v", got.TempCPUC, got.TempMaxC, got.TempSensors)
	}

	var sampleCPU, sampleMax float64
	if err := store.db.QueryRowContext(ctx, `
		SELECT temp_cpu_c, temp_max_c FROM server_metric_samples WHERE server_id = $1 ORDER BY id DESC LIMIT 1`,
		srv.ID,
	).Scan(&sampleCPU, &sampleMax); err != nil {
		t.Fatal(err)
	}
	if sampleCPU != 58.4 || sampleMax != 64.2 {
		t.Fatalf("sample thermal = (%v, %v), want (58.4, 64.2)", sampleCPU, sampleMax)
	}

	// Clearing thermal fields (e.g., VPS unsupported) persists NULL.
	p2 := successPatch(srv.ID, t0.Add(time.Minute))
	p2.TempCPUC = Clear[float64]()
	p2.TempMaxC = Clear[float64]()
	p2.TempSensors = Clear[[]TempSensor]()
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p2); err != nil {
		t.Fatalf("clear thermal snapshot: %v", err)
	}
	cleared, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.TempCPUC != nil || cleared.TempMaxC != nil || len(cleared.TempSensors) != 0 {
		t.Fatalf("expected cleared thermal fields, got cpu:%v max:%v sensors:%+v", cleared.TempCPUC, cleared.TempMaxC, cleared.TempSensors)
	}
}
