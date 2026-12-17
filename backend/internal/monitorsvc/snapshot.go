package monitorsvc

import (
	"errors"
	"fmt"
	"time"

	"suar/internal/monitoring"
	"suar/internal/server"
)

// ErrSnapshotMapping marks an invalid, non-persistable evaluation result.
var ErrSnapshotMapping = errors.New("snapshot mapping failure")

const (
	jobCodeSnapshotMapping  = "snapshot_mapping_failed"
	jobCodeSnapshotPersist  = "snapshot_persist_failed"
	jobCodeSnapshotIdentity = "snapshot_server_mismatch"
	jobCodeServerGone       = "server_not_found"
)

// BuildSnapshotPatch converts one completed evaluation into a Phase 2 patch.
// It never mutates the result, and an error means the caller must not invoke
// the store: invalid data is rejected, never converted to PatchUnchanged.
func BuildSnapshotPatch(serverID int64, res monitoring.EvaluationResult) (server.MonitoringSnapshotPatch, error) {
	if serverID <= 0 {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: invalid server id", ErrSnapshotMapping)
	}
	if res.ServerID != serverID {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: result server %d != job server %d",
			ErrSnapshotMapping, res.ServerID, serverID)
	}
	if res.LatencyMS < 0 {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: negative latency %d", ErrSnapshotMapping, res.LatencyMS)
	}
	if res.CheckedAt.IsZero() || res.CheckedAt.Location() != time.UTC {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: checkedAt must be non-zero UTC", ErrSnapshotMapping)
	}
	if err := validateStageStatus(res.ErrorStage, res.OperationalStatus); err != nil {
		return server.MonitoringSnapshotPatch{}, err
	}
	if err := validateResultError(res.ErrorStage, res.ErrorCode); err != nil {
		return server.MonitoringSnapshotPatch{}, err
	}
	if res.CollectorStatus == nil {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: nil collector status", ErrSnapshotMapping)
	}
	// DiskData follows the AB-M1-R contract: root is the filesystem mounted
	// at "/" and may be null when no such mount was reported, provided the
	// primary capacity filesystem is present. Legacy root-only snapshots stay
	// valid; snapshots with neither representation remain invalid.
	if res.DiskData != nil && res.DiskData.Root == nil && res.DiskData.Primary == nil {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: disk root or primary is required", ErrSnapshotMapping)
	}

	errorPatch := server.Clear[string]()
	switch res.ErrorStage {
	case server.ErrorStageSSHFailure:
		errorPatch = server.SetValue(*res.ErrorCode)
	case server.ErrorStageCollectorEvaluation:
		if res.ErrorCode != nil {
			errorPatch = server.SetValue(*res.ErrorCode)
		}
	}

	lastSuccess := server.Keep[time.Time]()
	if res.ErrorStage == server.ErrorStageFullSuccess && res.OperationalStatus == "online" {
		lastSuccess = server.SetValue(res.CheckedAt)
	}

	updatesPatch := patchPointer[int]
	updatesBoolPatch := patchPointer[bool]
	updatesStringPatch := patchPointer[string]
	if st, ok := res.CollectorStatus[string(monitoring.CollectorUpdates)]; ok && st.State == monitoring.StateOK {
		updatesPatch = patchOrClearPointer[int]
		updatesBoolPatch = patchOrClearPointer[bool]
		updatesStringPatch = patchOrClearPointer[string]
	}
	powerWattsPatch := patchPointer[float64]
	powerSourcePatch := patchPointer[string]
	if st, ok := res.CollectorStatus[string(monitoring.CollectorPower)]; ok && (st.State == monitoring.StateOK || st.State == monitoring.StateUnsupported) {
		powerWattsPatch = patchOrClearPointer[float64]
		powerSourcePatch = patchOrClearPointer[string]
	}
	netStringPatch := patchPointer[string]
	netInt64Patch := patchPointer[int64]
	netTimePatch := patchPointer[time.Time]
	netBpsClear := server.Keep[float64]()
	if st, ok := res.CollectorStatus[string(monitoring.CollectorNetwork)]; ok && (st.State == monitoring.StateOK || st.State == monitoring.StateUnsupported) {
		netStringPatch = patchOrClearPointer[string]
		netInt64Patch = patchOrClearPointer[int64]
		netTimePatch = patchOrClearPointer[time.Time]
		if st.State == monitoring.StateUnsupported {
			netBpsClear = server.Clear[float64]()
		}
	}
	tempFloatPatch := patchPointer[float64]
	tempSensorsPatch := server.Keep[[]server.TempSensor]()
	if st, ok := res.CollectorStatus[string(monitoring.CollectorTemperature)]; ok && (st.State == monitoring.StateOK || st.State == monitoring.StateUnsupported) {
		tempFloatPatch = patchOrClearPointer[float64]
		if len(res.TempSensors) == 0 {
			tempSensorsPatch = server.Clear[[]server.TempSensor]()
		} else {
			sensorsCopy := make([]server.TempSensor, len(res.TempSensors))
			copy(sensorsCopy, res.TempSensors)
			tempSensorsPatch = server.SetValue(sensorsCopy)
		}
	} else if len(res.TempSensors) > 0 {
		sensorsCopy := make([]server.TempSensor, len(res.TempSensors))
		copy(sensorsCopy, res.TempSensors)
		tempSensorsPatch = server.SetValue(sensorsCopy)
	}

	patch := server.MonitoringSnapshotPatch{
		ServerID:             serverID,
		OperationalStatus:    res.OperationalStatus,
		CheckedAt:            res.CheckedAt,
		LastSuccessAt:        lastSuccess,
		LatencyMS:            server.SetValue(res.LatencyMS),
		DetectedHostname:     patchPointer(res.Hostname),
		OSID:                 patchPointer(res.OSID),
		OSName:               patchPointer(res.OSName),
		OSVersion:            patchPointer(res.OSVersion),
		KernelVersion:        patchPointer(res.Kernel),
		Architecture:         patchPointer(res.Architecture),
		UptimeSeconds:        patchPointer(res.UptimeSeconds),
		Load1:                patchPointer(res.Load1),
		Load5:                patchPointer(res.Load5),
		Load15:               patchPointer(res.Load15),
		RunqSize:             patchPointer(res.RunqSize),
		ProcsTotal:           patchPointer(res.ProcsTotal),
		ProcsBlocked:         patchPointer(res.ProcsBlocked),
		CPUPercent:           patchPointer(res.CPUPercent),
		CPUUserPct:           patchPointer(res.CPUUserPct),
		CPUSystemPct:         patchPointer(res.CPUSystemPct),
		CPUIowaitPct:         patchPointer(res.CPUIowaitPct),
		CPUIRQPct:            patchPointer(res.CPUIRQPct),
		CPUOtherPct:          patchPointer(res.CPUOtherPct),
		CPUIdlePct:           patchPointer(res.CPUIdlePct),
		CPUCores:             patchPointer(res.LogicalCPUCount),
		MemoryTotalBytes:     patchPointer(res.MemoryTotalBytes),
		MemoryAvailableBytes: patchPointer(res.MemoryAvailableBytes),
		MemoryUsedPercent:    patchPointer(res.MemoryUsedPercent),
		DiskData:             patchPointer(res.DiskData),
		CapabilityData:       patchPointer(res.CapabilityData),
		CollectorStatus:      server.SetValue(res.CollectorStatus),
		PendingUpdates:       updatesPatch(res.PendingUpdates),
		SecurityUpdates:      updatesPatch(res.SecurityUpdates),
		RebootRequired:       updatesBoolPatch(res.RebootRequired),
		PackageManager:       updatesStringPatch(res.PackageManager),
		PowerWatts:           powerWattsPatch(res.PowerWatts),
		PowerSource:          powerSourcePatch(res.PowerSource),
		NetInterface:         netStringPatch(res.NetInterface),
		NetRXBps:             netBpsClear,
		NetTXBps:             netBpsClear,
		NetRXErrors:          netInt64Patch(res.NetRXErrorsRaw),
		NetTXErrors:          netInt64Patch(res.NetTXErrorsRaw),
		NetRXBytesRaw:        netInt64Patch(res.NetRXBytesRaw),
		NetTXBytesRaw:        netInt64Patch(res.NetTXBytesRaw),
		NetSampledAt:         netTimePatch(res.NetSampledAt),
		TempCPUC:             tempFloatPatch(res.TempCPUC),
		TempMaxC:             tempFloatPatch(res.TempMaxC),
		TempSensors:          tempSensorsPatch,
		ErrorCode:            errorPatch,
		ErrorCodeStage:       res.ErrorStage,
	}
	if err := patch.Validate(); err != nil {
		return server.MonitoringSnapshotPatch{}, fmt.Errorf("%w: %v", ErrSnapshotMapping, err)
	}
	return patch, nil
}

func patchPointer[T any](value *T) server.Patch[T] {
	if value == nil {
		return server.Keep[T]()
	}
	return server.SetValue(*value)
}

func patchOrClearPointer[T any](value *T) server.Patch[T] {
	if value == nil {
		return server.Clear[T]()
	}
	return server.SetValue(*value)
}

func validateStageStatus(stage server.ErrorCodeStage, status string) error {
	want := ""
	switch stage {
	case server.ErrorStageSSHFailure:
		want = "offline"
	case server.ErrorStageCollectorEvaluation:
		want = "degraded"
	case server.ErrorStageFullSuccess:
		want = "online"
	default:
		return fmt.Errorf("%w: unknown error stage %d", ErrSnapshotMapping, stage)
	}
	if status != want {
		return fmt.Errorf("%w: stage %d requires status %q, got %q", ErrSnapshotMapping, stage, want, status)
	}
	return nil
}

func validateResultError(stage server.ErrorCodeStage, code *string) error {
	switch stage {
	case server.ErrorStageSSHFailure:
		if code == nil || !server.IsSSHErrorCode(*code) {
			return fmt.Errorf("%w: SSH failure requires a known SSH code", ErrSnapshotMapping)
		}
	case server.ErrorStageCollectorEvaluation:
		if code != nil && !server.IsSummaryErrorCode(*code) {
			return fmt.Errorf("%w: unknown summary code %q", ErrSnapshotMapping, *code)
		}
	case server.ErrorStageFullSuccess:
		if code != nil {
			return fmt.Errorf("%w: full success must not carry an error code", ErrSnapshotMapping)
		}
	}
	return nil
}
