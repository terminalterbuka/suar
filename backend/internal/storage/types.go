package storage

import "strings"

// SchemaVersion identifies the persisted SnapshotPayload JSON schema.
const SchemaVersion = 1

// CapabilityState reports whether a storage probe subsystem could run on a host.
type CapabilityState string

const (
	CapabilityAvailable        CapabilityState = "available"
	CapabilityUnsupported      CapabilityState = "unsupported"
	CapabilityPermissionDenied CapabilityState = "permission_denied"
	CapabilityError            CapabilityState = "error"
)

// OverallStatus summarizes the combined health of all storage subsystems on a server.
type OverallStatus string

const (
	StatusUnknown          OverallStatus = "unknown"
	StatusHealthy          OverallStatus = "healthy"
	StatusDegraded         OverallStatus = "degraded"
	StatusFailing          OverallStatus = "failing"
	StatusUnsupported      OverallStatus = "unsupported"
	StatusPermissionDenied OverallStatus = "permission_denied"
	StatusError            OverallStatus = "error"
)

// DeviceHealth summarizes an individual SMART or NVMe block device.
type DeviceHealth string

const (
	DeviceHealthPassed  DeviceHealth = "passed"
	DeviceHealthWarning DeviceHealth = "warning"
	DeviceHealthFailed  DeviceHealth = "failed"
	DeviceHealthStandby DeviceHealth = "standby"
	DeviceHealthUnknown DeviceHealth = "unknown"
)

// SnapshotPayload is stored in server_storage_snapshots.payload.
type SnapshotPayload struct {
	SchemaVersion int          `json:"schemaVersion"`
	ZFS           ZFSSection   `json:"zfs"`
	Mdadm         MdadmSection `json:"mdadm"`
	SMART         SMARTSection `json:"smart"`
}

// ZFSSection holds ZFS probe capability and discovered pools.
type ZFSSection struct {
	Capability CapabilityState `json:"capability"`
	Error      string          `json:"error,omitempty"`
	Pools      []ZFSPool       `json:"pools"`
}

// ZFSPool represents a single ZFS pool parsed from zpool list and zpool status.
type ZFSPool struct {
	Name         string   `json:"name"`
	Health       string   `json:"health"`
	SizeBytes    int64    `json:"sizeBytes"`
	AllocBytes   int64    `json:"allocBytes"`
	FreeBytes    int64    `json:"freeBytes"`
	CapacityPct  *float64 `json:"capacityPct,omitempty"`
	FragPct      *float64 `json:"fragPct,omitempty"`
	Scan         string   `json:"scan,omitempty"`
	ReadErrors   int64    `json:"readErrors"`
	WriteErrors  int64    `json:"writeErrors"`
	ChecksumErrs int64    `json:"checksumErrors"`
	FaultedVdevs []string `json:"faultedVdevs,omitempty"`
}

// MdadmSection holds mdadm probe capability and discovered arrays.
type MdadmSection struct {
	Capability CapabilityState `json:"capability"`
	Error      string          `json:"error,omitempty"`
	Arrays     []MdadmArray    `json:"arrays"`
}

// MdadmArray represents a single Linux md RAID array from /proc/mdstat.
type MdadmArray struct {
	Name          string   `json:"name"`
	State         string   `json:"state"`
	Level         string   `json:"level"`
	Members       []string `json:"members"`
	TotalDevices  int      `json:"totalDevices"`
	ActiveDevices int      `json:"activeDevices"`
	FailedDevices int      `json:"failedDevices"`
	SpareDevices  int      `json:"spareDevices"`
	Bitmap        string   `json:"bitmap,omitempty"`
	Degraded      bool     `json:"degraded"`
	SyncAction    string   `json:"syncAction,omitempty"`
	SyncPct       *float64 `json:"syncPct,omitempty"`
}

// SMARTSection holds SMART/NVMe probe capability and discovered devices.
type SMARTSection struct {
	Capability CapabilityState `json:"capability"`
	Error      string          `json:"error,omitempty"`
	Devices    []SMARTDevice   `json:"devices"`
}

// SMARTDevice represents SMART or NVMe health telemetry for one disk.
type SMARTDevice struct {
	DevicePath     string       `json:"devicePath"`
	Protocol       string       `json:"protocol,omitempty"`
	Model          string       `json:"model,omitempty"`
	Serial         string       `json:"serial,omitempty"`
	Health         DeviceHealth `json:"health"`
	PowerMode      string       `json:"powerMode,omitempty"`
	TempC          *int         `json:"tempC,omitempty"`
	PowerOnHours   *int64       `json:"powerOnHours,omitempty"`
	Reallocated    *int64       `json:"reallocatedSectors,omitempty"`
	PendingSectors *int64       `json:"pendingSectors,omitempty"`
	Uncorrectable  *int64       `json:"offlineUncorrectable,omitempty"`
	WearPct        *int         `json:"wearPct,omitempty"`
	MediaErrors    *int64       `json:"mediaErrors,omitempty"`
	CriticalWarn   *int         `json:"criticalWarning,omitempty"`
	Warnings       []string     `json:"warnings,omitempty"`
	Source         string       `json:"source,omitempty"`
}

// SnapshotSummary holds denormalized counters and overall status for persistence.
type SnapshotSummary struct {
	OverallStatus      OverallStatus
	ZFSPoolCount       int
	ZFSDegradedCount   int
	MdadmArrayCount    int
	MdadmDegradedCount int
	SMARTDeviceCount   int
	SMARTFailingCount  int
	SMARTStandbyCount  int
}

// ClassifyCapabilityError classifies a non-zero command failure into a stable
// CapabilityState based on stderr keywords across common Linux distributions.
func ClassifyCapabilityError(stderr string, _ int) CapabilityState {
	msg := strings.ToLower(strings.TrimSpace(stderr))
	for _, needle := range []string{
		"permission denied",
		"operation not permitted",
		"sudo: a password is required",
		"must be root",
	} {
		if strings.Contains(msg, needle) {
			return CapabilityPermissionDenied
		}
	}
	for _, needle := range []string{
		"command not found",
		"no such file",
		"no pools available",
		"smart support is: unavailable",
		"unable to detect device type",
	} {
		if strings.Contains(msg, needle) {
			return CapabilityUnsupported
		}
	}
	return CapabilityError
}

// SummarizeSnapshot aggregates denormalized counters and OverallStatus from payload.
// Priority order: failing > degraded > healthy > permission_denied > error > unsupported.
func SummarizeSnapshot(payload SnapshotPayload) SnapshotSummary {
	var sum SnapshotSummary
	hasHealthy := false
	hasDegraded := false
	hasFailing := false

	sum.ZFSPoolCount = len(payload.ZFS.Pools)
	for _, pool := range payload.ZFS.Pools {
		health := strings.ToUpper(strings.TrimSpace(pool.Health))
		switch {
		case health == "FAULTED" || health == "UNAVAIL":
			sum.ZFSDegradedCount++
			hasFailing = true
		case health == "DEGRADED" || health == "OFFLINE" || health == "REMOVED" ||
			len(pool.FaultedVdevs) > 0 || pool.ReadErrors > 0 || pool.WriteErrors > 0 || pool.ChecksumErrs > 0:
			sum.ZFSDegradedCount++
			hasDegraded = true
		case health == "ONLINE":
			hasHealthy = true
		}
	}

	sum.MdadmArrayCount = len(payload.Mdadm.Arrays)
	for _, arr := range payload.Mdadm.Arrays {
		switch {
		case strings.EqualFold(arr.State, "inactive"):
			sum.MdadmDegradedCount++
			hasFailing = true
		case arr.Degraded:
			sum.MdadmDegradedCount++
			hasDegraded = true
		default:
			hasHealthy = true
		}
	}

	sum.SMARTDeviceCount = len(payload.SMART.Devices)
	for _, dev := range payload.SMART.Devices {
		switch dev.Health {
		case DeviceHealthFailed:
			sum.SMARTFailingCount++
			hasFailing = true
		case DeviceHealthWarning:
			hasDegraded = true
		case DeviceHealthStandby:
			sum.SMARTStandbyCount++
			hasHealthy = true
		case DeviceHealthPassed:
			hasHealthy = true
		}
	}

	switch {
	case hasFailing:
		sum.OverallStatus = StatusFailing
	case hasDegraded:
		sum.OverallStatus = StatusDegraded
	case hasHealthy:
		sum.OverallStatus = StatusHealthy
	case payload.ZFS.Capability == CapabilityPermissionDenied ||
		payload.Mdadm.Capability == CapabilityPermissionDenied ||
		payload.SMART.Capability == CapabilityPermissionDenied:
		sum.OverallStatus = StatusPermissionDenied
	case payload.ZFS.Capability == CapabilityError ||
		payload.Mdadm.Capability == CapabilityError ||
		payload.SMART.Capability == CapabilityError:
		sum.OverallStatus = StatusError
	default:
		sum.OverallStatus = StatusUnsupported
	}

	return sum
}
