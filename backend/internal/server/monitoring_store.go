// Database access for the latest per-server monitoring snapshot.
//
// This file implements persistence only. Collector evaluation, error
// classification and patch construction belong to a later phase. The store
// validates patches, applies them mechanically, serializes typed JSON and
// writes one row per server.
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

var (
	// ErrNoSnapshot is returned when a server has no stored snapshot.
	ErrNoSnapshot = errors.New("monitoring snapshot not found")
	// ErrInvalidPatchOperation is returned for an unknown PatchOp.
	ErrInvalidPatchOperation = errors.New("invalid patch operation")
	// ErrInvalidErrorCode is returned when error_code is invalid for its stage.
	ErrInvalidErrorCode = errors.New("invalid snapshot error code")
	// ErrInvalidErrorCodeStage is returned for an unknown ErrorCodeStage.
	ErrInvalidErrorCodeStage = errors.New("invalid error code stage")
	// ErrInvalidDiskData is returned for an invalid DiskData patch value.
	ErrInvalidDiskData = errors.New("invalid disk data")
)

// PatchOp is a three-state patch operation.
type PatchOp uint8

const (
	PatchUnchanged PatchOp = iota
	PatchSet
	PatchClear
)

// Patch carries an explicit operation. Value is ignored unless Op is Set.
type Patch[T any] struct {
	Op    PatchOp
	Value T
}

func Keep[T any]() Patch[T]        { return Patch[T]{Op: PatchUnchanged} }
func SetValue[T any](v T) Patch[T] { return Patch[T]{Op: PatchSet, Value: v} }
func Clear[T any]() Patch[T]       { return Patch[T]{Op: PatchClear} }

func applyPatch[T any](current *T, patch Patch[T]) *T {
	switch patch.Op {
	case PatchUnchanged:
		return current
	case PatchSet:
		value := patch.Value
		return &value
	case PatchClear:
		return nil
	default:
		return current
	}
}

func validatePatchOp[T any](field string, patch Patch[T]) error {
	switch patch.Op {
	case PatchUnchanged, PatchSet, PatchClear:
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrInvalidPatchOperation, field)
	}
}

// ErrorCodeStage identifies which error_code allowlist applies.
type ErrorCodeStage uint8

const (
	ErrorStageSSHFailure ErrorCodeStage = iota + 1
	ErrorStageCollectorEvaluation
	ErrorStageFullSuccess
)

var sshErrorCodes = map[string]struct{}{
	"credential_missing": {},
	"credential_invalid": {},
	"auth_failed":        {},
	"host_key_untrusted": {},
	"host_key_changed":   {},
	"host_key_invalid":   {},
	"dns_failed":         {},
	"connection_refused": {},
	"unreachable":        {},
	"connection_timeout": {},
	"handshake_failed":   {},
	"ssh_timeout":        {},
	"ssh_error":          {},
}

var requiredSummaryCodes = map[string]struct{}{
	"required_collector_failed":      {},
	"required_collector_timeout":     {},
	"collector_not_run":              {},
	"unsupported_required_collector": {},
}

var capabilityIdentifiers = map[string]struct{}{
	"systemctl":  {},
	"docker":     {},
	"podman":     {},
	"journalctl": {},
	"sftp":       {},
	"rpm-ostree": {},
}

var collectorNames = map[string]struct{}{
	"uptime":       {},
	"cpu":          {},
	"memory":       {},
	"load":         {},
	"disk":         {},
	"os_release":   {},
	"uname":        {},
	"hostname":     {},
	"capabilities": {},
	"updates":      {},
	"power":        {},
	"network":      {},
	"temperature":  {},
}

var collectorStates = map[string]struct{}{
	"not_run":     {},
	"ok":          {},
	"unavailable": {},
	"unsupported": {},
	"failed":      {},
	"timeout":     {},
}

var operationalStatuses = map[string]struct{}{
	"unknown":  {},
	"online":   {},
	"degraded": {},
	"offline":  {},
}

// DiskData is the bounded disk snapshot.
//
// Root keeps its original meaning: the filesystem mounted at "/" (nil when
// no such mount was reported). Primary is an optional addition selecting the
// main persistent capacity filesystem; it is never substituted for a missing
// Root. Filesystems carries every relevant mounted filesystem.
type DiskData struct {
	Root            *DiskRoot   `json:"root"`
	Primary         *DiskRoot   `json:"primary,omitempty"`
	Filesystems     []DiskEntry `json:"filesystems,omitempty"`
	MaxInodePercent *float64    `json:"maxInodePercent,omitempty"`
}

// ExtractMaxInodePercent returns the highest valid inode usage percentage and
// its mountpoint from a DiskData snapshot. Returns ok=false when no valid inode
// percentage is present (preventing false positives on legacy snapshots or vfat).
func ExtractMaxInodePercent(d *DiskData) (pct float64, mount string, ok bool) {
	if d == nil {
		return 0, "", false
	}
	for _, e := range d.Filesystems {
		if e.InodesPercent == nil {
			continue
		}
		v := *e.InodesPercent
		if !ok || v > pct {
			pct = v
			mount = e.MountPoint
			ok = true
		}
	}
	if !ok && d.MaxInodePercent != nil {
		return *d.MaxInodePercent, "/", true
	}
	return pct, mount, ok
}

// DiskRoot is one filesystem measurement.
type DiskRoot struct {
	Filesystem     string  `json:"filesystem"`
	Type           string  `json:"type,omitempty"`
	MountPoint     string  `json:"mountPoint"`
	TotalBytes     int64   `json:"totalBytes"`
	UsedBytes      int64   `json:"usedBytes"`
	AvailableBytes int64   `json:"availableBytes"`
	UsedPercent    float64 `json:"usedPercent"`
}

// DiskEntry is one retained mounted filesystem.
type DiskEntry struct {
	Filesystem     string   `json:"filesystem"`
	Type           string   `json:"type,omitempty"`
	MountPoint     string   `json:"mountPoint"`
	TotalBytes     int64    `json:"totalBytes"`
	UsedBytes      int64    `json:"usedBytes"`
	AvailableBytes int64    `json:"availableBytes"`
	UsedPercent    float64  `json:"usedPercent"`
	InodesTotal    *int64   `json:"inodesTotal,omitempty"`
	InodesUsed     *int64   `json:"inodesUsed,omitempty"`
	InodesPercent  *float64 `json:"inodesPercent,omitempty"`
}

// CapabilityEntry is one detected capability.
type CapabilityEntry struct {
	Capability string  `json:"capability"`
	Available  bool    `json:"available"`
	Version    *string `json:"version"`
}

// CapabilityError is one sanitized optional capability failure.
type CapabilityError struct {
	Capability string `json:"capability"`
	Code       string `json:"code"`
}

// CapabilityData is the latest optional capability result.
type CapabilityData struct {
	CollectedAt  string            `json:"collectedAt"`
	Capabilities []CapabilityEntry `json:"capabilities"`
	Errors       []CapabilityError `json:"errors"`
	// CPUCount is the number of logical CPUs reported by /proc/stat. It is a
	// host fact, collected alongside CPU metrics, not a capability verdict.
	CPUCount *int `json:"cpuCount,omitempty"`
}

func (c *CapabilityData) normalize() {
	if c.Capabilities == nil {
		c.Capabilities = []CapabilityEntry{}
	}
	if c.Errors == nil {
		c.Errors = []CapabilityError{}
	}
}

// CollectorResult is one collector outcome.
type CollectorResult struct {
	State      string  `json:"state"`
	DurationMS *int64  `json:"durationMs,omitempty"`
	Code       *string `json:"code,omitempty"`
}

// CollectorStatus maps collector names to their outcome.
type CollectorStatus map[string]CollectorResult

// TempSensor is a single sysfs hardware or thermal zone temperature reading.
type TempSensor struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Label  string   `json:"label"`
	Source string   `json:"source"`
	TempC  float64  `json:"tempC"`
	MaxC   *float64 `json:"maxC,omitempty"`
	CritC  *float64 `json:"critC,omitempty"`
}

func (c *CollectorStatus) normalize() {
	if *c == nil {
		*c = CollectorStatus{}
	}
}

// MonitoringSnapshot is the typed latest snapshot for one server.
type MonitoringSnapshot struct {
	ServerID             int64
	OperationalStatus    string
	CheckedAt            *time.Time
	LastSuccessAt        *time.Time
	LatencyMS            *int64
	DetectedHostname     *string
	OSID                 *string
	OSName               *string
	OSVersion            *string
	KernelVersion        *string
	Architecture         *string
	UptimeSeconds        *int64
	Load1                *float64
	Load5                *float64
	Load15               *float64
	RunqSize             *int
	ProcsTotal           *int
	ProcsBlocked         *int
	CPUPercent           *float64
	CPUUserPct           *float64
	CPUSystemPct         *float64
	CPUIowaitPct         *float64
	CPUIRQPct            *float64
	CPUOtherPct          *float64
	CPUIdlePct           *float64
	CPUCores             *int
	MemoryTotalBytes     *int64
	MemoryAvailableBytes *int64
	MemoryUsedPercent    *float64
	DiskData             *DiskData
	CapabilityData       *CapabilityData
	CollectorStatus      *CollectorStatus
	PendingUpdates       *int
	SecurityUpdates      *int
	RebootRequired       *bool
	PackageManager       *string
	PowerWatts           *float64
	PowerSource          *string
	NetInterface         *string
	NetRXBps             *float64
	NetTXBps             *float64
	NetRXErrors          *int64
	NetTXErrors          *int64
	NetRXBytesRaw        *int64
	NetTXBytesRaw        *int64
	NetSampledAt         *time.Time
	TempCPUC             *float64
	TempMaxC             *float64
	TempSensors          []TempSensor
	ErrorCode            *string
	UpdatedAt            time.Time
}

// MonitoringSnapshotPatch is an explicit set of changes to one snapshot.
// OperationalStatus and CheckedAt are required for every persisted attempt.
type MonitoringSnapshotPatch struct {
	ServerID             int64
	OperationalStatus    string
	CheckedAt            time.Time
	LastSuccessAt        Patch[time.Time]
	LatencyMS            Patch[int64]
	DetectedHostname     Patch[string]
	OSID                 Patch[string]
	OSName               Patch[string]
	OSVersion            Patch[string]
	KernelVersion        Patch[string]
	Architecture         Patch[string]
	UptimeSeconds        Patch[int64]
	Load1                Patch[float64]
	Load5                Patch[float64]
	Load15               Patch[float64]
	RunqSize             Patch[int]
	ProcsTotal           Patch[int]
	ProcsBlocked         Patch[int]
	CPUPercent           Patch[float64]
	CPUUserPct           Patch[float64]
	CPUSystemPct         Patch[float64]
	CPUIowaitPct         Patch[float64]
	CPUIRQPct            Patch[float64]
	CPUOtherPct          Patch[float64]
	CPUIdlePct           Patch[float64]
	CPUCores             Patch[int]
	MemoryTotalBytes     Patch[int64]
	MemoryAvailableBytes Patch[int64]
	MemoryUsedPercent    Patch[float64]
	DiskData             Patch[DiskData]
	CapabilityData       Patch[CapabilityData]
	CollectorStatus      Patch[CollectorStatus]
	PendingUpdates       Patch[int]
	SecurityUpdates      Patch[int]
	RebootRequired       Patch[bool]
	PackageManager       Patch[string]
	PowerWatts           Patch[float64]
	PowerSource          Patch[string]
	NetInterface         Patch[string]
	NetRXBps             Patch[float64]
	NetTXBps             Patch[float64]
	NetRXErrors          Patch[int64]
	NetTXErrors          Patch[int64]
	NetRXBytesRaw        Patch[int64]
	NetTXBytesRaw        Patch[int64]
	NetSampledAt         Patch[time.Time]
	TempCPUC             Patch[float64]
	TempMaxC             Patch[float64]
	TempSensors          Patch[[]TempSensor]
	ErrorCode            Patch[string]
	ErrorCodeStage       ErrorCodeStage
}

// Validate checks every patch before SQL or an internal transaction.
func (p MonitoringSnapshotPatch) Validate() error {
	patches := []struct {
		name string
		op   PatchOp
	}{
		{"lastSuccessAt", p.LastSuccessAt.Op},
		{"latencyMs", p.LatencyMS.Op},
		{"detectedHostname", p.DetectedHostname.Op},
		{"osId", p.OSID.Op},
		{"osName", p.OSName.Op},
		{"osVersion", p.OSVersion.Op},
		{"kernelVersion", p.KernelVersion.Op},
		{"architecture", p.Architecture.Op},
		{"uptimeSeconds", p.UptimeSeconds.Op},
		{"load1", p.Load1.Op},
		{"load5", p.Load5.Op},
		{"load15", p.Load15.Op},
		{"runqSize", p.RunqSize.Op},
		{"procsTotal", p.ProcsTotal.Op},
		{"procsBlocked", p.ProcsBlocked.Op},
		{"cpuPercent", p.CPUPercent.Op},
		{"cpuUserPct", p.CPUUserPct.Op},
		{"cpuSystemPct", p.CPUSystemPct.Op},
		{"cpuIowaitPct", p.CPUIowaitPct.Op},
		{"cpuIrqPct", p.CPUIRQPct.Op},
		{"cpuOtherPct", p.CPUOtherPct.Op},
		{"cpuIdlePct", p.CPUIdlePct.Op},
		{"cpuCores", p.CPUCores.Op},
		{"memoryTotalBytes", p.MemoryTotalBytes.Op},
		{"memoryAvailableBytes", p.MemoryAvailableBytes.Op},
		{"memoryUsedPercent", p.MemoryUsedPercent.Op},
		{"diskData", p.DiskData.Op},
		{"capabilityData", p.CapabilityData.Op},
		{"collectorStatus", p.CollectorStatus.Op},
		{"pendingUpdates", p.PendingUpdates.Op},
		{"securityUpdates", p.SecurityUpdates.Op},
		{"rebootRequired", p.RebootRequired.Op},
		{"packageManager", p.PackageManager.Op},
		{"powerWatts", p.PowerWatts.Op},
		{"powerSource", p.PowerSource.Op},
		{"netInterface", p.NetInterface.Op},
		{"netRxBps", p.NetRXBps.Op},
		{"netTxBps", p.NetTXBps.Op},
		{"netRxErrors", p.NetRXErrors.Op},
		{"netTxErrors", p.NetTXErrors.Op},
		{"netRxBytesRaw", p.NetRXBytesRaw.Op},
		{"netTxBytesRaw", p.NetTXBytesRaw.Op},
		{"netSampledAt", p.NetSampledAt.Op},
		{"tempCpuC", p.TempCPUC.Op},
		{"tempMaxC", p.TempMaxC.Op},
		{"tempSensors", p.TempSensors.Op},
		{"errorCode", p.ErrorCode.Op},
	}
	for _, item := range patches {
		switch item.op {
		case PatchUnchanged, PatchSet, PatchClear:
		default:
			return fmt.Errorf("%w: %s", ErrInvalidPatchOperation, item.name)
		}
	}

	if p.ServerID <= 0 {
		return fmt.Errorf("%w: invalid server id", ErrNoServer)
	}
	if p.CheckedAt.IsZero() {
		return fmt.Errorf("checkedAt is required")
	}
	if _, ok := operationalStatuses[p.OperationalStatus]; !ok {
		return fmt.Errorf("invalid operational status %q", p.OperationalStatus)
	}
	if err := validateErrorCodePatch(p.ErrorCode, p.ErrorCodeStage); err != nil {
		return err
	}
	for _, pct := range []struct {
		name  string
		patch Patch[float64]
	}{
		{"cpuUserPct", p.CPUUserPct},
		{"cpuSystemPct", p.CPUSystemPct},
		{"cpuIowaitPct", p.CPUIowaitPct},
		{"cpuIrqPct", p.CPUIRQPct},
		{"cpuOtherPct", p.CPUOtherPct},
		{"cpuIdlePct", p.CPUIdlePct},
	} {
		if pct.patch.Op == PatchSet {
			if math.IsNaN(pct.patch.Value) || math.IsInf(pct.patch.Value, 0) || pct.patch.Value < 0 || pct.patch.Value > 100 {
				return fmt.Errorf("%s must be between 0 and 100", pct.name)
			}
		}
	}
	for _, cnt := range []struct {
		name  string
		patch Patch[int]
	}{
		{"runqSize", p.RunqSize},
		{"procsTotal", p.ProcsTotal},
		{"procsBlocked", p.ProcsBlocked},
		{"cpuCores", p.CPUCores},
	} {
		if cnt.patch.Op == PatchSet && cnt.patch.Value < 0 {
			return fmt.Errorf("%s must be non-negative", cnt.name)
		}
	}
	for _, rate := range []struct {
		name  string
		patch Patch[float64]
	}{
		{"netRxBps", p.NetRXBps},
		{"netTxBps", p.NetTXBps},
	} {
		if rate.patch.Op == PatchSet {
			if math.IsNaN(rate.patch.Value) || math.IsInf(rate.patch.Value, 0) || rate.patch.Value < 0 {
				return fmt.Errorf("%s must be non-negative", rate.name)
			}
		}
	}
	for _, cnt := range []struct {
		name  string
		patch Patch[int64]
	}{
		{"netRxErrors", p.NetRXErrors},
		{"netTxErrors", p.NetTXErrors},
		{"netRxBytesRaw", p.NetRXBytesRaw},
		{"netTxBytesRaw", p.NetTXBytesRaw},
	} {
		if cnt.patch.Op == PatchSet && cnt.patch.Value < 0 {
			return fmt.Errorf("%s must be non-negative", cnt.name)
		}
	}
	if p.NetSampledAt.Op == PatchSet && p.NetSampledAt.Value.IsZero() {
		return fmt.Errorf("netSampledAt is required when set")
	}
	for _, temp := range []struct {
		name  string
		patch Patch[float64]
	}{
		{"tempCpuC", p.TempCPUC},
		{"tempMaxC", p.TempMaxC},
	} {
		if temp.patch.Op == PatchSet {
			if math.IsNaN(temp.patch.Value) || math.IsInf(temp.patch.Value, 0) || temp.patch.Value <= -50.0 || temp.patch.Value >= 200.0 {
				return fmt.Errorf("%s must be between -50 and 200", temp.name)
			}
		}
	}
	if p.TempSensors.Op == PatchSet {
		if err := validateTempSensors(p.TempSensors.Value); err != nil {
			return err
		}
	}
	if p.DiskData.Op == PatchSet {
		value := p.DiskData.Value
		if err := validateDiskData(&value); err != nil {
			return err
		}
	}
	if p.CapabilityData.Op == PatchSet {
		value := p.CapabilityData.Value
		if err := validateCapabilityData(&value); err != nil {
			return err
		}
	}
	if p.CollectorStatus.Op == PatchSet {
		value := p.CollectorStatus.Value
		if err := validateCollectorStatus(&value); err != nil {
			return err
		}
	}
	return nil
}

func validateErrorCodePatch(patch Patch[string], stage ErrorCodeStage) error {
	switch stage {
	case ErrorStageSSHFailure:
		if patch.Op != PatchSet {
			return ErrInvalidErrorCode
		}
		if _, ok := sshErrorCodes[patch.Value]; !ok {
			return ErrInvalidErrorCode
		}
		return nil
	case ErrorStageCollectorEvaluation:
		if patch.Op == PatchClear {
			return nil
		}
		if patch.Op == PatchSet {
			if _, ok := requiredSummaryCodes[patch.Value]; ok {
				return nil
			}
		}
		return ErrInvalidErrorCode
	case ErrorStageFullSuccess:
		if patch.Op != PatchClear {
			return ErrInvalidErrorCode
		}
		return nil
	default:
		return ErrInvalidErrorCodeStage
	}
}

// IsSummaryErrorCode reports whether code belongs to the collector-evaluation
// summary allowlist. It is additive to the Phase 2 contract.
func IsSummaryErrorCode(code string) bool {
	_, ok := requiredSummaryCodes[code]
	return ok
}

func isSanitizedCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for _, r := range code {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.'
		if !ok {
			return false
		}
	}
	return true
}

func validateDiskData(d *DiskData) error {
	if d == nil {
		return fmt.Errorf("%w: nil disk data", ErrInvalidDiskData)
	}
	// Legacy snapshots carry Root only; new snapshots may lack "/" while
	// still carrying Primary. Both may be absent only if there is no disk
	// information at all, which is invalid.
	if d.Root == nil && d.Primary == nil {
		return fmt.Errorf("%w: disk root or primary is required", ErrInvalidDiskData)
	}
	if d.Root != nil {
		if err := validateDiskMeasurement("disk root", d.Root.MountPoint, d.Root.Filesystem, d.Root.TotalBytes, d.Root.UsedBytes, d.Root.AvailableBytes, d.Root.UsedPercent); err != nil {
			return err
		}
	}
	if d.Primary != nil {
		if err := validateDiskMeasurement("disk primary", d.Primary.MountPoint, d.Primary.Filesystem, d.Primary.TotalBytes, d.Primary.UsedBytes, d.Primary.AvailableBytes, d.Primary.UsedPercent); err != nil {
			return err
		}
	}
	if len(d.Filesystems) > 128 {
		return fmt.Errorf("disk filesystems exceed bound")
	}
	for _, e := range d.Filesystems {
		if err := validateDiskMeasurement("disk filesystem", e.MountPoint, e.Filesystem, e.TotalBytes, e.UsedBytes, e.AvailableBytes, e.UsedPercent); err != nil {
			return err
		}
	}
	return nil
}

func validateDiskMeasurement(label, mount, fs string, total, used, available int64, pct float64) error {
	if mount == "" || fs == "" {
		return fmt.Errorf("%s mountPoint and filesystem are required", label)
	}
	if total < 0 || used < 0 || available < 0 || used > total || available > total {
		return fmt.Errorf("%s byte values are invalid", label)
	}
	if pct < 0 || pct > 100 {
		return fmt.Errorf("%s usedPercent must be between 0 and 100", label)
	}
	return nil
}

func validateCapabilityData(c *CapabilityData) error {
	if c == nil {
		return nil
	}
	c.normalize()
	parsed, err := time.Parse(time.RFC3339, c.CollectedAt)
	if err != nil {
		return fmt.Errorf("capability collectedAt must be RFC3339 UTC")
	}
	if c.CPUCount != nil && (*c.CPUCount < 0 || *c.CPUCount > 1<<16) {
		return fmt.Errorf("capability cpuCount out of range")
	}
	if parsed.Location() != time.UTC {
		return fmt.Errorf("capability collectedAt must be UTC")
	}
	for _, entry := range c.Capabilities {
		if _, ok := capabilityIdentifiers[entry.Capability]; !ok {
			return fmt.Errorf("unknown capability %q", entry.Capability)
		}
	}
	for _, item := range c.Errors {
		if _, ok := capabilityIdentifiers[item.Capability]; !ok {
			return fmt.Errorf("unknown capability %q in errors", item.Capability)
		}
		if !isSanitizedCode(item.Code) {
			return fmt.Errorf("unsanitized capability error code")
		}
	}
	return nil
}

func validateCollectorStatus(status *CollectorStatus) error {
	if status == nil {
		return nil
	}
	status.normalize()
	for name, result := range *status {
		if _, ok := collectorNames[name]; !ok {
			return fmt.Errorf("unknown collector %q", name)
		}
		if _, ok := collectorStates[result.State]; !ok {
			return fmt.Errorf("unknown collector state %q", result.State)
		}
		if result.DurationMS != nil && *result.DurationMS < 0 {
			return fmt.Errorf("collector %s has negative durationMs", name)
		}
		switch result.State {
		case "failed", "timeout":
			if result.Code == nil || !isSanitizedCode(*result.Code) {
				return fmt.Errorf("collector %s requires a sanitized code", name)
			}
		case "unsupported":
			if result.Code != nil && !isSanitizedCode(*result.Code) {
				return fmt.Errorf("collector %s has an unsanitized code", name)
			}
		default:
			if result.Code != nil {
				return fmt.Errorf("collector %s must not carry a code in state %s", name, result.State)
			}
		}
	}
	return nil
}

func validateTempSensors(sensors []TempSensor) error {
	if len(sensors) > 128 {
		return fmt.Errorf("tempSensors exceed bound")
	}
	for _, s := range sensors {
		if s.ID == "" || s.Name == "" {
			return fmt.Errorf("tempSensor id and name are required")
		}
		if s.Source != "" && s.Source != "hwmon" && s.Source != "thermal_zone" {
			return fmt.Errorf("tempSensor invalid source %q", s.Source)
		}
		if math.IsNaN(s.TempC) || math.IsInf(s.TempC, 0) || s.TempC <= -50.0 || s.TempC >= 200.0 {
			return fmt.Errorf("tempSensor tempC out of range")
		}
		if s.MaxC != nil && (math.IsNaN(*s.MaxC) || math.IsInf(*s.MaxC, 0) || *s.MaxC <= -50.0 || *s.MaxC >= 200.0) {
			return fmt.Errorf("tempSensor maxC out of range")
		}
		if s.CritC != nil && (math.IsNaN(*s.CritC) || math.IsInf(*s.CritC, 0) || *s.CritC <= -50.0 || *s.CritC >= 200.0) {
			return fmt.Errorf("tempSensor critC out of range")
		}
	}
	return nil
}

func marshalTempSensors(v []TempSensor) (any, error) {
	if len(v) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(data), nil
}

func marshalDiskData(v *DiskData) (any, error) {
	if v == nil {
		return nil, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(data), nil
}

func marshalCapabilityData(v *CapabilityData) (any, error) {
	if v == nil {
		return nil, nil
	}
	v.normalize()
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(data), nil
}

func marshalCollectorStatus(v *CollectorStatus) (any, error) {
	if v == nil {
		return nil, nil
	}
	v.normalize()
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(data), nil
}

func decodeNullableString(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	v := value.String
	return &v
}

const monitoringSnapshotColumns = `server_id, operational_status, checked_at, last_success_at,
	latency_ms, detected_hostname, os_id, os_name, os_version, kernel_version,
	architecture, uptime_seconds, load_1, load_5, load_15, cpu_percent,
	memory_total_bytes, memory_available_bytes, memory_used_percent,
	disk_data, capability_data, collector_status, error_code, updated_at,
	pending_updates, security_updates, reboot_required, package_manager,
	power_watts, power_source,
	cpu_user_pct, cpu_system_pct, cpu_iowait_pct, cpu_irq_pct, cpu_other_pct, cpu_idle_pct,
	runq_size, procs_total, procs_blocked, cpu_cores,
	net_interface, net_rx_bps, net_tx_bps, net_rx_errors, net_tx_errors,
	net_rx_bytes_raw, net_tx_bytes_raw, net_sampled_at,
	temp_cpu_c, temp_max_c, temp_sensors`

func scanMonitoringSnapshot(row interface{ Scan(...any) error }) (MonitoringSnapshot, error) {
	var s MonitoringSnapshot
	var checked, lastSuccess, netSampledAt sql.NullTime
	var updated time.Time
	var latency, uptime, memoryTotal, memoryAvailable sql.NullInt64
	var load1, load5, load15, cpu, memoryUsed sql.NullFloat64
	var detected, osID, osName, osVersion, kernel, architecture, errorCode sql.NullString
	var diskData, capabilityData, collectorStatus sql.NullString
	var pendingUpdates, securityUpdates sql.NullInt64
	var rebootRequired sql.NullBool
	var packageManager sql.NullString
	var powerWatts sql.NullFloat64
	var powerSource sql.NullString
	var cpuUserPct, cpuSystemPct, cpuIowaitPct, cpuIRQPct, cpuOtherPct, cpuIdlePct sql.NullFloat64
	var runqSize, procsTotal, procsBlocked, cpuCores sql.NullInt64
	var netInterface sql.NullString
	var netRXBps, netTXBps sql.NullFloat64
	var netRXErrors, netTXErrors, netRXBytesRaw, netTXBytesRaw sql.NullInt64
	var tempCPUC, tempMaxC sql.NullFloat64
	var tempSensors sql.NullString

	err := row.Scan(&s.ServerID, &s.OperationalStatus, &checked, &lastSuccess,
		&latency, &detected, &osID, &osName, &osVersion, &kernel,
		&architecture, &uptime, &load1, &load5, &load15, &cpu,
		&memoryTotal, &memoryAvailable, &memoryUsed,
		&diskData, &capabilityData, &collectorStatus, &errorCode, &updated,
		&pendingUpdates, &securityUpdates, &rebootRequired, &packageManager,
		&powerWatts, &powerSource,
		&cpuUserPct, &cpuSystemPct, &cpuIowaitPct, &cpuIRQPct, &cpuOtherPct, &cpuIdlePct,
		&runqSize, &procsTotal, &procsBlocked, &cpuCores,
		&netInterface, &netRXBps, &netTXBps, &netRXErrors, &netTXErrors,
		&netRXBytesRaw, &netTXBytesRaw, &netSampledAt,
		&tempCPUC, &tempMaxC, &tempSensors)
	if err != nil {
		return MonitoringSnapshot{}, err
	}

	if checked.Valid {
		t := checked.Time.UTC()
		s.CheckedAt = &t
	}
	if lastSuccess.Valid {
		t := lastSuccess.Time.UTC()
		s.LastSuccessAt = &t
	}
	if latency.Valid {
		v := latency.Int64
		s.LatencyMS = &v
	}
	if uptime.Valid {
		v := uptime.Int64
		s.UptimeSeconds = &v
	}
	if load1.Valid {
		v := load1.Float64
		s.Load1 = &v
	}
	if load5.Valid {
		v := load5.Float64
		s.Load5 = &v
	}
	if load15.Valid {
		v := load15.Float64
		s.Load15 = &v
	}
	if cpu.Valid {
		v := cpu.Float64
		s.CPUPercent = &v
	}
	if memoryTotal.Valid {
		v := memoryTotal.Int64
		s.MemoryTotalBytes = &v
	}
	if memoryAvailable.Valid {
		v := memoryAvailable.Int64
		s.MemoryAvailableBytes = &v
	}
	if memoryUsed.Valid {
		v := memoryUsed.Float64
		s.MemoryUsedPercent = &v
	}
	s.DetectedHostname = decodeNullableString(detected)
	s.OSID = decodeNullableString(osID)
	s.OSName = decodeNullableString(osName)
	s.OSVersion = decodeNullableString(osVersion)
	s.KernelVersion = decodeNullableString(kernel)
	s.Architecture = decodeNullableString(architecture)
	s.ErrorCode = decodeNullableString(errorCode)
	s.PendingUpdates = intPtrFromNullInt64(pendingUpdates)
	s.SecurityUpdates = intPtrFromNullInt64(securityUpdates)
	s.RebootRequired = boolPtrFromNullBool(rebootRequired)
	s.PackageManager = decodeNullableString(packageManager)
	if powerWatts.Valid {
		v := powerWatts.Float64
		s.PowerWatts = &v
	}
	s.PowerSource = decodeNullableString(powerSource)
	s.CPUUserPct = float64Ptr(cpuUserPct)
	s.CPUSystemPct = float64Ptr(cpuSystemPct)
	s.CPUIowaitPct = float64Ptr(cpuIowaitPct)
	s.CPUIRQPct = float64Ptr(cpuIRQPct)
	s.CPUOtherPct = float64Ptr(cpuOtherPct)
	s.CPUIdlePct = float64Ptr(cpuIdlePct)
	s.RunqSize = intPtrFromNullInt64(runqSize)
	s.ProcsTotal = intPtrFromNullInt64(procsTotal)
	s.ProcsBlocked = intPtrFromNullInt64(procsBlocked)
	s.CPUCores = intPtrFromNullInt64(cpuCores)
	s.NetInterface = decodeNullableString(netInterface)
	s.NetRXBps = float64Ptr(netRXBps)
	s.NetTXBps = float64Ptr(netTXBps)
	s.NetRXErrors = int64PtrFromNullInt64(netRXErrors)
	s.NetTXErrors = int64PtrFromNullInt64(netTXErrors)
	s.NetRXBytesRaw = int64PtrFromNullInt64(netRXBytesRaw)
	s.NetTXBytesRaw = int64PtrFromNullInt64(netTXBytesRaw)
	if netSampledAt.Valid {
		t := netSampledAt.Time.UTC()
		s.NetSampledAt = &t
	}
	s.TempCPUC = float64Ptr(tempCPUC)
	s.TempMaxC = float64Ptr(tempMaxC)
	if tempSensors.Valid && tempSensors.String != "" {
		var sensors []TempSensor
		if err := json.Unmarshal([]byte(tempSensors.String), &sensors); err != nil {
			return MonitoringSnapshot{}, fmt.Errorf("decode temp_sensors: %w", err)
		}
		s.TempSensors = sensors
	}

	if diskData.Valid {
		value := DiskData{}
		if err := json.Unmarshal([]byte(diskData.String), &value); err != nil {
			return MonitoringSnapshot{}, fmt.Errorf("decode disk_data: %w", err)
		}
		s.DiskData = &value
	}
	if capabilityData.Valid {
		value := CapabilityData{}
		if err := json.Unmarshal([]byte(capabilityData.String), &value); err != nil {
			return MonitoringSnapshot{}, fmt.Errorf("decode capability_data: %w", err)
		}
		value.normalize()
		s.CapabilityData = &value
	}
	if collectorStatus.Valid {
		value := CollectorStatus{}
		if err := json.Unmarshal([]byte(collectorStatus.String), &value); err != nil {
			return MonitoringSnapshot{}, fmt.Errorf("decode collector_status: %w", err)
		}
		value.normalize()
		s.CollectorStatus = &value
	}
	s.UpdatedAt = updated.UTC()
	return s, nil
}

func (s *Store) getMonitoringSnapshotExec(ctx context.Context, exec dbExecer, serverID int64) (MonitoringSnapshot, error) {
	snapshot, err := scanMonitoringSnapshot(exec.QueryRowContext(ctx,
		`SELECT `+monitoringSnapshotColumns+` FROM server_monitoring_snapshots WHERE server_id = $1`, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return MonitoringSnapshot{}, ErrNoSnapshot
	}
	return snapshot, err
}

// GetMonitoringSnapshot returns the latest snapshot for one server.
func (s *Store) GetMonitoringSnapshot(ctx context.Context, serverID int64) (MonitoringSnapshot, error) {
	return s.getMonitoringSnapshotExec(ctx, s.db, serverID)
}

func (s *Store) runMonitoringTx(ctx context.Context, tx *sql.Tx, fn func(dbExecer) error) error {
	if tx != nil {
		return fn(tx)
	}
	own, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin monitoring transaction: %w", err)
	}
	defer func() { _ = own.Rollback() }()
	if err := fn(own); err != nil {
		return err
	}
	if err := own.Commit(); err != nil {
		return fmt.Errorf("commit monitoring transaction: %w", err)
	}
	return nil
}

// UpsertMonitoringSnapshot validates the patch, applies it to the current
// snapshot and writes exactly one row for the server.
func (s *Store) UpsertMonitoringSnapshot(ctx context.Context, tx *sql.Tx, patch MonitoringSnapshotPatch) error {
	if err := patch.Validate(); err != nil {
		return err
	}
	return s.runMonitoringTx(ctx, tx, func(exec dbExecer) error {
		if err := s.ensureExists(ctx, exec, "servers", patch.ServerID); err != nil {
			return err
		}
		current, err := s.getMonitoringSnapshotExec(ctx, exec, patch.ServerID)
		if errors.Is(err, ErrNoSnapshot) {
			current = MonitoringSnapshot{ServerID: patch.ServerID}
		} else if err != nil {
			return err
		}

		prevIface := current.NetInterface
		prevRX := current.NetRXBytesRaw
		prevTX := current.NetTXBytesRaw
		prevAt := current.NetSampledAt
		prevRXErr := current.NetRXErrors
		prevTXErr := current.NetTXErrors

		current.OperationalStatus = patch.OperationalStatus
		checkedAt := patch.CheckedAt
		current.CheckedAt = &checkedAt
		current.LastSuccessAt = applyPatch(current.LastSuccessAt, patch.LastSuccessAt)
		current.LatencyMS = applyPatch(current.LatencyMS, patch.LatencyMS)
		current.DetectedHostname = applyPatch(current.DetectedHostname, patch.DetectedHostname)
		current.OSID = applyPatch(current.OSID, patch.OSID)
		current.OSName = applyPatch(current.OSName, patch.OSName)
		current.OSVersion = applyPatch(current.OSVersion, patch.OSVersion)
		current.KernelVersion = applyPatch(current.KernelVersion, patch.KernelVersion)
		current.Architecture = applyPatch(current.Architecture, patch.Architecture)
		current.UptimeSeconds = applyPatch(current.UptimeSeconds, patch.UptimeSeconds)
		current.Load1 = applyPatch(current.Load1, patch.Load1)
		current.Load5 = applyPatch(current.Load5, patch.Load5)
		current.Load15 = applyPatch(current.Load15, patch.Load15)
		current.RunqSize = applyPatch(current.RunqSize, patch.RunqSize)
		current.ProcsTotal = applyPatch(current.ProcsTotal, patch.ProcsTotal)
		current.ProcsBlocked = applyPatch(current.ProcsBlocked, patch.ProcsBlocked)
		current.CPUPercent = applyPatch(current.CPUPercent, patch.CPUPercent)
		current.CPUUserPct = applyPatch(current.CPUUserPct, patch.CPUUserPct)
		current.CPUSystemPct = applyPatch(current.CPUSystemPct, patch.CPUSystemPct)
		current.CPUIowaitPct = applyPatch(current.CPUIowaitPct, patch.CPUIowaitPct)
		current.CPUIRQPct = applyPatch(current.CPUIRQPct, patch.CPUIRQPct)
		current.CPUOtherPct = applyPatch(current.CPUOtherPct, patch.CPUOtherPct)
		current.CPUIdlePct = applyPatch(current.CPUIdlePct, patch.CPUIdlePct)
		current.CPUCores = applyPatch(current.CPUCores, patch.CPUCores)
		current.MemoryTotalBytes = applyPatch(current.MemoryTotalBytes, patch.MemoryTotalBytes)
		current.MemoryAvailableBytes = applyPatch(current.MemoryAvailableBytes, patch.MemoryAvailableBytes)
		current.MemoryUsedPercent = applyPatch(current.MemoryUsedPercent, patch.MemoryUsedPercent)
		current.DiskData = applyPatch(current.DiskData, patch.DiskData)
		current.CapabilityData = applyPatch(current.CapabilityData, patch.CapabilityData)
		current.CollectorStatus = applyPatch(current.CollectorStatus, patch.CollectorStatus)
		current.PendingUpdates = applyPatch(current.PendingUpdates, patch.PendingUpdates)
		current.SecurityUpdates = applyPatch(current.SecurityUpdates, patch.SecurityUpdates)
		current.RebootRequired = applyPatch(current.RebootRequired, patch.RebootRequired)
		current.PackageManager = applyPatch(current.PackageManager, patch.PackageManager)
		current.PowerWatts = applyPatch(current.PowerWatts, patch.PowerWatts)
		current.PowerSource = applyPatch(current.PowerSource, patch.PowerSource)
		current.NetInterface = applyPatch(current.NetInterface, patch.NetInterface)
		current.NetRXBps = applyPatch(current.NetRXBps, patch.NetRXBps)
		current.NetTXBps = applyPatch(current.NetTXBps, patch.NetTXBps)
		current.NetRXErrors = applyPatch(current.NetRXErrors, patch.NetRXErrors)
		current.NetTXErrors = applyPatch(current.NetTXErrors, patch.NetTXErrors)
		current.NetRXBytesRaw = applyPatch(current.NetRXBytesRaw, patch.NetRXBytesRaw)
		current.NetTXBytesRaw = applyPatch(current.NetTXBytesRaw, patch.NetTXBytesRaw)
		current.NetSampledAt = applyPatch(current.NetSampledAt, patch.NetSampledAt)
		current.TempCPUC = applyPatch(current.TempCPUC, patch.TempCPUC)
		current.TempMaxC = applyPatch(current.TempMaxC, patch.TempMaxC)
		switch patch.TempSensors.Op {
		case PatchSet:
			v := make([]TempSensor, len(patch.TempSensors.Value))
			copy(v, patch.TempSensors.Value)
			current.TempSensors = v
		case PatchClear:
			current.TempSensors = nil
		}
		current.ErrorCode = applyPatch(current.ErrorCode, patch.ErrorCode)
		current.UpdatedAt = s.clock()

		var sampleNetRXErrors, sampleNetTXErrors *int64
		if patch.NetRXBytesRaw.Op == PatchSet && patch.NetTXBytesRaw.Op == PatchSet &&
			patch.NetSampledAt.Op == PatchSet && patch.NetInterface.Op == PatchSet {
			newIface := patch.NetInterface.Value
			newRX := patch.NetRXBytesRaw.Value
			newTX := patch.NetTXBytesRaw.Value
			newAt := patch.NetSampledAt.Value

			var computedRXBps, computedTXBps *float64
			if prevIface != nil && *prevIface == newIface && prevRX != nil && prevTX != nil && prevAt != nil {
				dt := newAt.Sub(*prevAt).Seconds()
				if dt >= 1 && dt <= 3600 && newRX >= *prevRX && newTX >= *prevTX {
					rxBps := float64(newRX-*prevRX) / dt
					txBps := float64(newTX-*prevTX) / dt
					computedRXBps = &rxBps
					computedTXBps = &txBps
					if patch.NetRXErrors.Op == PatchSet && prevRXErr != nil && patch.NetRXErrors.Value >= *prevRXErr {
						d := patch.NetRXErrors.Value - *prevRXErr
						sampleNetRXErrors = &d
					}
					if patch.NetTXErrors.Op == PatchSet && prevTXErr != nil && patch.NetTXErrors.Value >= *prevTXErr {
						d := patch.NetTXErrors.Value - *prevTXErr
						sampleNetTXErrors = &d
					}
				}
			}
			if patch.NetRXBps.Op == PatchUnchanged {
				current.NetRXBps = computedRXBps
			}
			if patch.NetTXBps.Op == PatchUnchanged {
				current.NetTXBps = computedTXBps
			}
		} else {
			if patch.NetInterface.Op == PatchClear {
				if patch.NetRXBps.Op == PatchUnchanged {
					current.NetRXBps = nil
				}
				if patch.NetTXBps.Op == PatchUnchanged {
					current.NetTXBps = nil
				}
			}
			if patch.NetRXErrors.Op == PatchSet {
				sampleNetRXErrors = current.NetRXErrors
			}
			if patch.NetTXErrors.Op == PatchSet {
				sampleNetTXErrors = current.NetTXErrors
			}
		}

		diskJSON, err := marshalDiskData(current.DiskData)
		if err != nil {
			return err
		}
		capabilityJSON, err := marshalCapabilityData(current.CapabilityData)
		if err != nil {
			return err
		}
		statusJSON, err := marshalCollectorStatus(current.CollectorStatus)
		if err != nil {
			return err
		}
		tempSensorsJSON, err := marshalTempSensors(current.TempSensors)
		if err != nil {
			return err
		}

		_, err = exec.ExecContext(ctx, `INSERT INTO server_monitoring_snapshots (
			server_id, operational_status, checked_at, last_success_at, latency_ms,
			detected_hostname, os_id, os_name, os_version, kernel_version,
			architecture, uptime_seconds, load_1, load_5, load_15, cpu_percent,
			memory_total_bytes, memory_available_bytes, memory_used_percent,
			disk_data, capability_data, collector_status, error_code, updated_at,
			pending_updates, security_updates, reboot_required, package_manager,
			power_watts, power_source,
			cpu_user_pct, cpu_system_pct, cpu_iowait_pct, cpu_irq_pct, cpu_other_pct, cpu_idle_pct,
			runq_size, procs_total, procs_blocked, cpu_cores,
			net_interface, net_rx_bps, net_tx_bps, net_rx_errors, net_tx_errors,
			net_rx_bytes_raw, net_tx_bytes_raw, net_sampled_at,
			temp_cpu_c, temp_max_c, temp_sensors, max_inode_percent)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40, $41, $42, $43, $44, $45, $46, $47, $48, $49, $50, $51, $52)
			ON CONFLICT(server_id) DO UPDATE SET
			operational_status = excluded.operational_status,
			checked_at = excluded.checked_at,
			last_success_at = excluded.last_success_at,
			latency_ms = excluded.latency_ms,
			detected_hostname = excluded.detected_hostname,
			os_id = excluded.os_id,
			os_name = excluded.os_name,
			os_version = excluded.os_version,
			kernel_version = excluded.kernel_version,
			architecture = excluded.architecture,
			uptime_seconds = excluded.uptime_seconds,
			load_1 = excluded.load_1,
			load_5 = excluded.load_5,
			load_15 = excluded.load_15,
			cpu_percent = excluded.cpu_percent,
			memory_total_bytes = excluded.memory_total_bytes,
			memory_available_bytes = excluded.memory_available_bytes,
			memory_used_percent = excluded.memory_used_percent,
			disk_data = excluded.disk_data,
			capability_data = excluded.capability_data,
			collector_status = excluded.collector_status,
			error_code = excluded.error_code,
			updated_at = excluded.updated_at,
			pending_updates = excluded.pending_updates,
			security_updates = excluded.security_updates,
			reboot_required = excluded.reboot_required,
			package_manager = excluded.package_manager,
			power_watts = excluded.power_watts,
			power_source = excluded.power_source,
			cpu_user_pct = excluded.cpu_user_pct,
			cpu_system_pct = excluded.cpu_system_pct,
			cpu_iowait_pct = excluded.cpu_iowait_pct,
			cpu_irq_pct = excluded.cpu_irq_pct,
			cpu_other_pct = excluded.cpu_other_pct,
			cpu_idle_pct = excluded.cpu_idle_pct,
			runq_size = excluded.runq_size,
			procs_total = excluded.procs_total,
			procs_blocked = excluded.procs_blocked,
			cpu_cores = excluded.cpu_cores,
			net_interface = excluded.net_interface,
			net_rx_bps = excluded.net_rx_bps,
			net_tx_bps = excluded.net_tx_bps,
			net_rx_errors = excluded.net_rx_errors,
			net_tx_errors = excluded.net_tx_errors,
			net_rx_bytes_raw = excluded.net_rx_bytes_raw,
			net_tx_bytes_raw = excluded.net_tx_bytes_raw,
			net_sampled_at = excluded.net_sampled_at,
			temp_cpu_c = excluded.temp_cpu_c,
			temp_max_c = excluded.temp_max_c,
			temp_sensors = excluded.temp_sensors,
			max_inode_percent = excluded.max_inode_percent`,
			current.ServerID, current.OperationalStatus, nullTime(*current.CheckedAt),
			nullTimePtr(current.LastSuccessAt), nullIntPtr(current.LatencyMS),
			nullStringPtr(current.DetectedHostname), nullStringPtr(current.OSID),
			nullStringPtr(current.OSName), nullStringPtr(current.OSVersion),
			nullStringPtr(current.KernelVersion), nullStringPtr(current.Architecture),
			nullIntPtr(current.UptimeSeconds), nullFloatPtr(current.Load1),
			nullFloatPtr(current.Load5), nullFloatPtr(current.Load15),
			nullFloatPtr(current.CPUPercent), nullIntPtr(current.MemoryTotalBytes),
			nullIntPtr(current.MemoryAvailableBytes), nullFloatPtr(current.MemoryUsedPercent),
			diskJSON, capabilityJSON, statusJSON, nullStringPtr(current.ErrorCode),
			current.UpdatedAt.UTC(),
			nullIntValPtr(current.PendingUpdates), nullIntValPtr(current.SecurityUpdates),
			nullBoolPtr(current.RebootRequired), nullStringPtr(current.PackageManager),
			nullFloatPtr(current.PowerWatts), nullStringPtr(current.PowerSource),
			nullFloatPtr(current.CPUUserPct), nullFloatPtr(current.CPUSystemPct),
			nullFloatPtr(current.CPUIowaitPct), nullFloatPtr(current.CPUIRQPct),
			nullFloatPtr(current.CPUOtherPct), nullFloatPtr(current.CPUIdlePct),
			nullIntValPtr(current.RunqSize), nullIntValPtr(current.ProcsTotal),
			nullIntValPtr(current.ProcsBlocked), nullIntValPtr(current.CPUCores),
			nullStringPtr(current.NetInterface), nullFloatPtr(current.NetRXBps),
			nullFloatPtr(current.NetTXBps), nullIntPtr(current.NetRXErrors),
			nullIntPtr(current.NetTXErrors), nullIntPtr(current.NetRXBytesRaw),
			nullIntPtr(current.NetTXBytesRaw), nullMicroTimePtr(current.NetSampledAt),
			nullFloatPtr(current.TempCPUC), nullFloatPtr(current.TempMaxC), tempSensorsJSON,
			nullFloatPtr(extractMaxInodePtr(current.DiskData)))
		if err != nil {
			return err
		}

		if nextConnStatus, ok := connectivityStatusForHealth(current.OperationalStatus); ok {
			if _, err := exec.ExecContext(ctx,
				`UPDATE servers SET status = $2, updated_at = $3 WHERE id = $1`,
				current.ServerID, nextConnStatus, current.UpdatedAt.UTC(),
			); err != nil {
				return err
			}
		}

		// Record uptime incident transitions atomically with the snapshot.
		if err := recordUptimeIncidentTx(ctx, exec, current.ServerID, current.OperationalStatus, current.ErrorCode, current.CheckedAt.UTC()); err != nil {
			return err
		}

		sampledAt := current.CheckedAt.UTC().Truncate(time.Second)
		var cpuPercent, memoryPercent, diskPercent, load1, latencyMS, powerWatts *float64
		var powerSource *string
		var cpuUserPct, cpuSystemPct, cpuIowaitPct, cpuIRQPct, cpuOtherPct, cpuIdlePct *float64
		var load5, load15 *float64
		var runqSize, procsTotal, procsBlocked, cpuCores *int
		var netInterface *string
		var netRXBps, netTXBps *float64
		var netRXErrors, netTXErrors *int64
		var tempCPUC, tempMaxC *float64
		var maxInodePercent *float64
		if current.OperationalStatus == "online" || current.OperationalStatus == "degraded" {
			cpuPercent = current.CPUPercent
			memoryPercent = current.MemoryUsedPercent
			diskPercent = extractDiskPercent(current.DiskData)
			maxInodePercent = extractMaxInodePtr(current.DiskData)
			load1 = current.Load1
			if current.LatencyMS != nil {
				v := float64(*current.LatencyMS)
				latencyMS = &v
			}
			powerWatts = current.PowerWatts
			powerSource = current.PowerSource
			cpuUserPct = current.CPUUserPct
			cpuSystemPct = current.CPUSystemPct
			cpuIowaitPct = current.CPUIowaitPct
			cpuIRQPct = current.CPUIRQPct
			cpuOtherPct = current.CPUOtherPct
			cpuIdlePct = current.CPUIdlePct
			load5 = current.Load5
			load15 = current.Load15
			runqSize = current.RunqSize
			procsTotal = current.ProcsTotal
			procsBlocked = current.ProcsBlocked
			cpuCores = current.CPUCores
			if patch.NetInterface.Op == PatchSet || patch.NetRXBytesRaw.Op == PatchSet ||
				patch.NetRXBps.Op == PatchSet || patch.NetTXBps.Op == PatchSet {
				netInterface = current.NetInterface
				netRXBps = current.NetRXBps
				netTXBps = current.NetTXBps
				netRXErrors = sampleNetRXErrors
				netTXErrors = sampleNetTXErrors
			}
			tempCPUC = current.TempCPUC
			tempMaxC = current.TempMaxC
		}
		_, err = exec.ExecContext(ctx, `INSERT INTO server_metric_samples (
			server_id, sampled_at, status,
			cpu_percent, memory_percent, disk_percent, load_1, latency_ms,
			power_watts, power_source,
			cpu_user_pct, cpu_system_pct, cpu_iowait_pct, cpu_irq_pct, cpu_other_pct, cpu_idle_pct,
			load_5, load_15, runq_size, procs_total, procs_blocked, cpu_cores,
			net_interface, net_rx_bps, net_tx_bps, net_rx_errors, net_tx_errors,
			temp_cpu_c, temp_max_c, max_inode_percent
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30)`,
			current.ServerID, sampledAt, current.OperationalStatus,
			nullFloatPtr(cpuPercent), nullFloatPtr(memoryPercent),
			nullFloatPtr(diskPercent), nullFloatPtr(load1), nullFloatPtr(latencyMS),
			nullFloatPtr(powerWatts), nullStringPtr(powerSource),
			nullFloatPtr(cpuUserPct), nullFloatPtr(cpuSystemPct),
			nullFloatPtr(cpuIowaitPct), nullFloatPtr(cpuIRQPct),
			nullFloatPtr(cpuOtherPct), nullFloatPtr(cpuIdlePct),
			nullFloatPtr(load5), nullFloatPtr(load15),
			nullIntValPtr(runqSize), nullIntValPtr(procsTotal),
			nullIntValPtr(procsBlocked), nullIntValPtr(cpuCores),
			nullStringPtr(netInterface), nullFloatPtr(netRXBps),
			nullFloatPtr(netTXBps), nullIntPtr(netRXErrors), nullIntPtr(netTXErrors),
			nullFloatPtr(tempCPUC), nullFloatPtr(tempMaxC), nullFloatPtr(maxInodePercent))
		return err
	})
}

func nullTimePtr(v *time.Time) any {
	if v == nil {
		return nil
	}
	return v.UTC().Truncate(time.Second)
}

func nullMicroTimePtr(v *time.Time) any {
	if v == nil {
		return nil
	}
	return v.UTC().Truncate(time.Microsecond)
}

func nullIntPtr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullIntValPtr(v *int) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullBoolPtr(v *bool) any {
	if v == nil {
		return nil
	}
	return *v
}

func intPtrFromNullInt64(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

func int64PtrFromNullInt64(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

func boolPtrFromNullBool(v sql.NullBool) *bool {
	if !v.Valid {
		return nil
	}
	b := v.Bool
	return &b
}

func nullFloatPtr(v *float64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullStringPtr(v *string) any {
	if v == nil {
		return nil
	}
	return *v
}

func extractDiskPercent(d *DiskData) *float64 {
	if d == nil {
		return nil
	}
	if d.Root != nil {
		v := d.Root.UsedPercent
		return &v
	}
	if d.Primary != nil {
		v := d.Primary.UsedPercent
		return &v
	}
	if len(d.Filesystems) == 0 {
		return nil
	}
	maxUsed := d.Filesystems[0].UsedPercent
	for _, fs := range d.Filesystems[1:] {
		if fs.UsedPercent > maxUsed {
			maxUsed = fs.UsedPercent
		}
	}
	return &maxUsed
}

func connectivityStatusForHealth(operationalStatus string) (string, bool) {
	switch operationalStatus {
	case HealthOnline, HealthDegraded:
		return StatusReachable, true
	case HealthOffline:
		return StatusUnreachable, true
	default:
		return "", false
	}
}
