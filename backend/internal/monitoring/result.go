package monitoring

import (
	"time"

	"suar/internal/server"
)

// Collector states and summary codes are the agreed Phase 1/2 vocabulary.
const (
	StateOK          = "ok"
	StateUnavailable = "unavailable"
	StateUnsupported = "unsupported"
	StateFailed      = "failed"
	StateTimeout     = "timeout"
	StateNotRun      = "not_run"
)

const (
	SummaryUnsupported = "unsupported_required_collector"
	SummaryNotRun      = "collector_not_run"
	SummaryTimeout     = "required_collector_timeout"
	SummaryFailed      = "required_collector_failed"
)

// EvaluationResult is a pure evaluation: Phase 4 never persists it.
type EvaluationResult struct {
	ServerID          int64
	OperationalStatus string
	CheckedAt         time.Time
	LatencyMS         int64
	LogicalCPUCount   *int

	Hostname     *string
	OSID         *string
	OSName       *string
	OSVersion    *string
	Kernel       *string
	Architecture *string

	UptimeSeconds *int64
	Load1         *float64
	Load5         *float64
	Load15        *float64
	RunqSize      *int
	ProcsTotal    *int
	ProcsBlocked  *int
	CPUPercent    *float64
	CPUUserPct    *float64
	CPUSystemPct  *float64
	CPUIowaitPct  *float64
	CPUIRQPct     *float64
	CPUOtherPct   *float64
	CPUIdlePct    *float64

	MemoryTotalBytes     *int64
	MemoryAvailableBytes *int64
	MemoryUsedPercent    *float64

	DiskData        *server.DiskData
	CapabilityData  *server.CapabilityData
	CollectorStatus server.CollectorStatus

	PendingUpdates  *int
	SecurityUpdates *int
	RebootRequired  *bool
	PackageManager  *string

	PowerWatts  *float64
	PowerSource *string

	NetInterface   *string
	NetRXBytesRaw  *int64
	NetTXBytesRaw  *int64
	NetRXErrorsRaw *int64
	NetTXErrorsRaw *int64
	NetSampledAt   *time.Time

	TempCPUC    *float64
	TempMaxC    *float64
	TempSensors []server.TempSensor

	ErrorCode  *string
	ErrorStage server.ErrorCodeStage
}

func newResult(serverID int64, now time.Time, status string) EvaluationResult {
	collectors := server.CollectorStatus{}
	for _, name := range AllCollectors {
		collectors[string(name)] = server.CollectorResult{State: StateNotRun}
	}
	return EvaluationResult{
		ServerID:          serverID,
		OperationalStatus: status,
		CheckedAt:         now,
		CollectorStatus:   collectors,
		ErrorStage:        server.ErrorStageFullSuccess,
	}
}

func setResult(res *EvaluationResult, name CollectorName, state string, durationMS int64, code string) {
	item := server.CollectorResult{State: state}
	if durationMS >= 0 {
		v := durationMS
		item.DurationMS = &v
	}
	if code != "" {
		c := code
		item.Code = &c
	}
	res.CollectorStatus[string(name)] = item
}
