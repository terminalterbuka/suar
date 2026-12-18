// Historical server telemetry queries and retention pruning.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
)

const (
	defaultTelemetryRangeName  = "24h"
	defaultTelemetryPruneBatch = 5000
	telemetryAlertMarkerLimit  = 50
)

// ErrInvalidTelemetryRange is returned when a requested telemetry window is unsupported.
var ErrInvalidTelemetryRange = errors.New("invalid telemetry range")

// TelemetryRange describes a supported historical window and bucket size.
type TelemetryRange struct {
	Name          string
	Window        time.Duration
	BucketSeconds int64
}

var telemetryRanges = map[string]TelemetryRange{
	"15m": {Name: "15m", Window: 15 * time.Minute, BucketSeconds: 15},
	"30m": {Name: "30m", Window: 30 * time.Minute, BucketSeconds: 30},
	"1h":  {Name: "1h", Window: 1 * time.Hour, BucketSeconds: 60},
	"6h":  {Name: "6h", Window: 6 * time.Hour, BucketSeconds: 300},
	"24h": {Name: "24h", Window: 24 * time.Hour, BucketSeconds: 900},
	"7d":  {Name: "7d", Window: 7 * 24 * time.Hour, BucketSeconds: 3600},
	"30d": {Name: "30d", Window: 30 * 24 * time.Hour, BucketSeconds: 21600},
}

// ParseTelemetryRange resolves a query range string into its window and bucket
// duration. An empty string defaults to "24h".
func ParseTelemetryRange(raw string) (TelemetryRange, error) {
	if raw == "" {
		return telemetryRanges[defaultTelemetryRangeName], nil
	}
	tr, ok := telemetryRanges[raw]
	if !ok {
		return TelemetryRange{}, fmt.Errorf("%w: %w: %q", ErrInvalid, ErrInvalidTelemetryRange, raw)
	}
	return tr, nil
}

// MetricSummaryStats holds min/avg/max/latest aggregates for one metric over a
// telemetry window. Fields are nil when no non-null samples exist.
type MetricSummaryStats struct {
	Min    *float64 `json:"min"`
	Avg    *float64 `json:"avg"`
	Max    *float64 `json:"max"`
	Latest *float64 `json:"latest"`
}

// TelemetrySummary summarizes sample counts, uptime and metric aggregates.
type TelemetrySummary struct {
	TotalSamples  int64               `json:"totalSamples"`
	UptimePercent *float64            `json:"uptimePercent"`
	CPUCores      *int                `json:"cpuCores,omitempty"`
	NetInterface  *string             `json:"netInterface,omitempty"`
	CPUPercent    MetricSummaryStats  `json:"cpuPercent"`
	MemoryPercent MetricSummaryStats  `json:"memoryPercent"`
	DiskPercent   MetricSummaryStats  `json:"diskPercent"`
	Load1         MetricSummaryStats  `json:"load1"`
	LatencyMS     MetricSummaryStats  `json:"latencyMs"`
	PowerWatts    MetricSummaryStats  `json:"powerWatts"`
	NetRXBps      MetricSummaryStats  `json:"netRxBps"`
	NetTXBps      MetricSummaryStats  `json:"netTxBps"`
	TempCPUC      *MetricSummaryStats `json:"tempCpuC,omitempty"`
	TempMaxC      *MetricSummaryStats `json:"tempMaxC,omitempty"`
	EnergyKWh24h  *float64            `json:"energyKwh24h"`
	EnergyKWh7d   *float64            `json:"energyKwh7d"`
	EnergyKWh30d  *float64            `json:"energyKwh30d"`
}

// TelemetryPoint is one downsampled time bucket in a telemetry series.
type TelemetryPoint struct {
	Timestamp        time.Time
	SampleCount      int64
	Status           string
	CPUPercentAvg    *float64
	CPUPercentMax    *float64
	CPUUserPctAvg    *float64
	CPUSystemPctAvg  *float64
	CPUIowaitPctAvg  *float64
	CPUIRQPctAvg     *float64
	CPUOtherPctAvg   *float64
	CPUIdlePctAvg    *float64
	MemoryPercentAvg *float64
	MemoryPercentMax *float64
	DiskPercentAvg   *float64
	DiskPercentMax   *float64
	Load1Avg         *float64
	Load1Max         *float64
	Load5Avg         *float64
	Load15Avg        *float64
	RunqSizeAvg      *float64
	RunqSizeMax      *int
	ProcsTotalAvg    *float64
	ProcsBlockedAvg  *float64
	ProcsBlockedMax  *int
	CPUCores         *int
	LatencyMSAvg     *float64
	LatencyMSMax     *float64
	PowerWattsAvg    *float64
	PowerWattsMax    *float64
	NetRXBpsAvg      *float64
	NetRXBpsMax      *float64
	NetTXBpsAvg      *float64
	NetTXBpsMax      *float64
	NetRXErrorsSum   *int64
	NetTXErrorsSum   *int64
	TempCPUCAvg      *float64
	TempCPUCMax      *float64
	TempMaxCAvg      *float64
	TempMaxCMax      *float64
}

// TelemetryAlertMarker is a deduplicated alert firing/resolved event in the window.
type TelemetryAlertMarker struct {
	ID        int64
	RuleID    *int64
	RuleName  string
	EventType string
	Severity  string
	Summary   string
	Timestamp time.Time
}

// TelemetryHistory is the complete downsampled telemetry response for one server.
type TelemetryHistory struct {
	ServerID      int64
	Range         string
	BucketSeconds int64
	From          time.Time
	To            time.Time
	Summary       TelemetrySummary
	Points        []TelemetryPoint
	Alerts        []TelemetryAlertMarker
}

// QueryTelemetryHistory returns downsampled telemetry, summary statistics, and
// alert markers for serverID within [from, to].
func (s *Store) QueryTelemetryHistory(ctx context.Context, serverID int64, tr TelemetryRange, from, to time.Time) (TelemetryHistory, error) {
	if serverID <= 0 {
		return TelemetryHistory{}, fmt.Errorf("%w: invalid server id", ErrInvalid)
	}
	if tr.BucketSeconds <= 0 || tr.Name == "" {
		return TelemetryHistory{}, fmt.Errorf("%w: %w", ErrInvalid, ErrInvalidTelemetryRange)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TelemetryHistory{}, fmt.Errorf("begin telemetry read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := getServerExec(ctx, tx, serverID); err != nil {
		return TelemetryHistory{}, err
	}
	history, err := s.queryTelemetryHistoryExec(ctx, tx, serverID, tr, from, to)
	if err != nil {
		return TelemetryHistory{}, err
	}
	if err := tx.Commit(); err != nil {
		return TelemetryHistory{}, fmt.Errorf("commit telemetry read: %w", err)
	}
	return history, nil
}

func (s *Store) queryTelemetryHistoryExec(ctx context.Context, exec dbExecer, serverID int64, tr TelemetryRange, from, to time.Time) (TelemetryHistory, error) {
	fromUTC := from.UTC()
	toUTC := to.UTC()

	summary, err := queryTelemetrySummary(ctx, exec, serverID, fromUTC, toUTC)
	if err != nil {
		return TelemetryHistory{}, err
	}
	energyMap, err := queryEnergySummariesExec(ctx, exec, []int64{serverID}, toUTC)
	if err != nil {
		return TelemetryHistory{}, err
	}
	if e, ok := energyMap[serverID]; ok {
		summary.EnergyKWh24h = e.KWh24h
		summary.EnergyKWh7d = e.KWh7d
		summary.EnergyKWh30d = e.KWh30d
	}
	points, err := queryTelemetryPoints(ctx, exec, serverID, fromUTC, toUTC, tr.BucketSeconds)
	if err != nil {
		return TelemetryHistory{}, err
	}
	alerts, err := queryTelemetryAlerts(ctx, exec, serverID, fromUTC, toUTC)
	if err != nil {
		return TelemetryHistory{}, err
	}

	return TelemetryHistory{
		ServerID:      serverID,
		Range:         tr.Name,
		BucketSeconds: tr.BucketSeconds,
		From:          fromUTC,
		To:            toUTC,
		Summary:       summary,
		Points:        points,
		Alerts:        alerts,
	}, nil
}

func queryTelemetrySummary(ctx context.Context, exec dbExecer, serverID int64, from, to time.Time) (TelemetrySummary, error) {
	var totalSamples, upSamples int64
	var cpuCores sql.NullInt64
	var netIface sql.NullString
	var cpuMin, cpuAvg, cpuMax, cpuLatest sql.NullFloat64
	var memMin, memAvg, memMax, memLatest sql.NullFloat64
	var diskMin, diskAvg, diskMax, diskLatest sql.NullFloat64
	var loadMin, loadAvg, loadMax, loadLatest sql.NullFloat64
	var latMin, latAvg, latMax, latLatest sql.NullFloat64
	var pwrMin, pwrAvg, pwrMax, pwrLatest sql.NullFloat64
	var rxMin, rxAvg, rxMax, rxLatest sql.NullFloat64
	var txMin, txAvg, txMax, txLatest sql.NullFloat64
	var tempCPUMin, tempCPUAvg, tempCPUMax, tempCPULatest sql.NullFloat64
	var tempMaxMin, tempMaxAvg, tempMaxMax, tempMaxLatest sql.NullFloat64

	err := exec.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE status IN ('online', 'degraded')),
			(SELECT cpu_cores FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND cpu_cores IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			(SELECT net_interface FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND net_interface IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(cpu_percent), AVG(cpu_percent), MAX(cpu_percent),
			(SELECT cpu_percent FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND cpu_percent IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(memory_percent), AVG(memory_percent), MAX(memory_percent),
			(SELECT memory_percent FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND memory_percent IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(disk_percent), AVG(disk_percent), MAX(disk_percent),
			(SELECT disk_percent FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND disk_percent IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(load_1), AVG(load_1), MAX(load_1),
			(SELECT load_1 FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND load_1 IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(latency_ms), AVG(latency_ms), MAX(latency_ms),
			(SELECT latency_ms FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND latency_ms IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(power_watts), AVG(power_watts), MAX(power_watts),
			(SELECT power_watts FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND power_watts IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(net_rx_bps), AVG(net_rx_bps), MAX(net_rx_bps),
			(SELECT net_rx_bps FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND net_rx_bps IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(net_tx_bps), AVG(net_tx_bps), MAX(net_tx_bps),
			(SELECT net_tx_bps FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND net_tx_bps IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(temp_cpu_c), AVG(temp_cpu_c), MAX(temp_cpu_c),
			(SELECT temp_cpu_c FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND temp_cpu_c IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
			MIN(temp_max_c), AVG(temp_max_c), MAX(temp_max_c),
			(SELECT temp_max_c FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND temp_max_c IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1)
		FROM server_metric_samples
		WHERE server_id = $1
		  AND sampled_at >= $2
		  AND sampled_at <= $3`,
		serverID, from, to,
	).Scan(
		&totalSamples, &upSamples, &cpuCores, &netIface,
		&cpuMin, &cpuAvg, &cpuMax, &cpuLatest,
		&memMin, &memAvg, &memMax, &memLatest,
		&diskMin, &diskAvg, &diskMax, &diskLatest,
		&loadMin, &loadAvg, &loadMax, &loadLatest,
		&latMin, &latAvg, &latMax, &latLatest,
		&pwrMin, &pwrAvg, &pwrMax, &pwrLatest,
		&rxMin, &rxAvg, &rxMax, &rxLatest,
		&txMin, &txAvg, &txMax, &txLatest,
		&tempCPUMin, &tempCPUAvg, &tempCPUMax, &tempCPULatest,
		&tempMaxMin, &tempMaxAvg, &tempMaxMax, &tempMaxLatest,
	)
	if err != nil {
		return TelemetrySummary{}, fmt.Errorf("query telemetry summary: %w", err)
	}

	var uptimePct *float64
	if totalSamples > 0 {
		pct := math.Round((float64(upSamples)/float64(totalSamples))*10000) / 100
		uptimePct = &pct
	}
	var netIfacePtr *string
	if netIface.Valid {
		v := netIface.String
		netIfacePtr = &v
	}

	return TelemetrySummary{
		TotalSamples:  totalSamples,
		UptimePercent: uptimePct,
		CPUCores:      intPtrFromNullInt64(cpuCores),
		NetInterface:  netIfacePtr,
		CPUPercent: MetricSummaryStats{
			Min: float64Ptr(cpuMin), Avg: float64Ptr(cpuAvg), Max: float64Ptr(cpuMax), Latest: float64Ptr(cpuLatest),
		},
		MemoryPercent: MetricSummaryStats{
			Min: float64Ptr(memMin), Avg: float64Ptr(memAvg), Max: float64Ptr(memMax), Latest: float64Ptr(memLatest),
		},
		DiskPercent: MetricSummaryStats{
			Min: float64Ptr(diskMin), Avg: float64Ptr(diskAvg), Max: float64Ptr(diskMax), Latest: float64Ptr(diskLatest),
		},
		Load1: MetricSummaryStats{
			Min: float64Ptr(loadMin), Avg: float64Ptr(loadAvg), Max: float64Ptr(loadMax), Latest: float64Ptr(loadLatest),
		},
		LatencyMS: MetricSummaryStats{
			Min: float64Ptr(latMin), Avg: float64Ptr(latAvg), Max: float64Ptr(latMax), Latest: float64Ptr(latLatest),
		},
		PowerWatts: MetricSummaryStats{
			Min: float64Ptr(pwrMin), Avg: float64Ptr(pwrAvg), Max: float64Ptr(pwrMax), Latest: float64Ptr(pwrLatest),
		},
		NetRXBps: MetricSummaryStats{
			Min: float64Ptr(rxMin), Avg: float64Ptr(rxAvg), Max: float64Ptr(rxMax), Latest: float64Ptr(rxLatest),
		},
		NetTXBps: MetricSummaryStats{
			Min: float64Ptr(txMin), Avg: float64Ptr(txAvg), Max: float64Ptr(txMax), Latest: float64Ptr(txLatest),
		},
		TempCPUC: optionalMetricSummaryStats(tempCPUMin, tempCPUAvg, tempCPUMax, tempCPULatest),
		TempMaxC: optionalMetricSummaryStats(tempMaxMin, tempMaxAvg, tempMaxMax, tempMaxLatest),
	}, nil
}

func optionalMetricSummaryStats(minV, avgV, maxV, latestV sql.NullFloat64) *MetricSummaryStats {
	if !minV.Valid && !avgV.Valid && !maxV.Valid && !latestV.Valid {
		return nil
	}
	return &MetricSummaryStats{
		Min:    float64Ptr(minV),
		Avg:    float64Ptr(avgV),
		Max:    float64Ptr(maxV),
		Latest: float64Ptr(latestV),
	}
}

func queryTelemetryPoints(ctx context.Context, exec dbExecer, serverID int64, from, to time.Time, bucketSeconds int64) ([]TelemetryPoint, error) {
	rows, err := exec.QueryContext(ctx, `
		WITH ordered_samples AS (
			SELECT
				sampled_at, status,
				cpu_percent, cpu_user_pct, cpu_system_pct, cpu_iowait_pct, cpu_irq_pct, cpu_other_pct, cpu_idle_pct,
				memory_percent, disk_percent, load_1, load_5, load_15,
				runq_size, procs_total, procs_blocked, cpu_cores,
				latency_ms, power_watts, net_rx_bps, net_tx_bps,
				net_rx_errors,
				LAG(net_rx_errors) OVER (ORDER BY sampled_at ASC) AS prev_rx_errors,
				net_tx_errors,
				LAG(net_tx_errors) OVER (ORDER BY sampled_at ASC) AS prev_tx_errors,
				temp_cpu_c, temp_max_c
			FROM server_metric_samples
			WHERE server_id = $1
			  AND sampled_at >= $2
			  AND sampled_at <= $3
		),
		delta_samples AS (
			SELECT
				*,
				CASE
					WHEN prev_rx_errors IS NULL OR net_rx_errors IS NULL THEN 0::bigint
					WHEN net_rx_errors >= prev_rx_errors THEN (net_rx_errors - prev_rx_errors)::bigint
					ELSE net_rx_errors::bigint
				END AS rx_err_delta,
				CASE
					WHEN prev_tx_errors IS NULL OR net_tx_errors IS NULL THEN 0::bigint
					WHEN net_tx_errors >= prev_tx_errors THEN (net_tx_errors - prev_tx_errors)::bigint
					ELSE net_tx_errors::bigint
				END AS tx_err_delta
			FROM ordered_samples
		)
		SELECT
			to_timestamp((floor(extract(epoch from sampled_at)::numeric / $4::numeric) * $4::numeric)::double precision) AS bucket_ts,
			COUNT(*) AS sample_count,
			CASE
				WHEN BOOL_OR(status = 'offline') THEN 'offline'
				WHEN BOOL_OR(status = 'degraded') THEN 'degraded'
				WHEN BOOL_OR(status = 'online') THEN 'online'
				ELSE 'unknown'
			END AS status,
			AVG(cpu_percent), MAX(cpu_percent),
			AVG(cpu_user_pct), AVG(cpu_system_pct), AVG(cpu_iowait_pct),
			AVG(cpu_irq_pct), AVG(cpu_other_pct), AVG(cpu_idle_pct),
			AVG(memory_percent), MAX(memory_percent),
			AVG(disk_percent), MAX(disk_percent),
			AVG(load_1), MAX(load_1),
			AVG(load_5), AVG(load_15),
			AVG(runq_size)::double precision, MAX(runq_size),
			AVG(procs_total)::double precision,
			AVG(procs_blocked)::double precision, MAX(procs_blocked),
			MAX(cpu_cores),
			AVG(latency_ms), MAX(latency_ms),
			AVG(power_watts), MAX(power_watts),
			AVG(net_rx_bps), MAX(net_rx_bps),
			AVG(net_tx_bps), MAX(net_tx_bps),
			SUM(rx_err_delta)::bigint, SUM(tx_err_delta)::bigint,
			AVG(temp_cpu_c), MAX(temp_cpu_c),
			AVG(temp_max_c), MAX(temp_max_c)
		FROM delta_samples
		GROUP BY 1
		ORDER BY 1 ASC`,
		serverID, from, to, bucketSeconds,
	)
	if err != nil {
		return nil, fmt.Errorf("query telemetry points: %w", err)
	}
	defer rows.Close()

	points := make([]TelemetryPoint, 0)
	for rows.Next() {
		var bucketTS time.Time
		var pt TelemetryPoint
		var cpuAvg, cpuMax sql.NullFloat64
		var cpuUserAvg, cpuSysAvg, cpuIOAvg, cpuIRQAvg, cpuOtherAvg, cpuIdleAvg sql.NullFloat64
		var memAvg, memMax sql.NullFloat64
		var diskAvg, diskMax sql.NullFloat64
		var loadAvg, loadMax, load5Avg, load15Avg sql.NullFloat64
		var runqAvg, procsTotalAvg, procsBlockedAvg sql.NullFloat64
		var runqMax, procsBlockedMax, cpuCores sql.NullInt64
		var latAvg, latMax sql.NullFloat64
		var pwrAvg, pwrMax sql.NullFloat64
		var rxBpsAvg, rxBpsMax, txBpsAvg, txBpsMax sql.NullFloat64
		var rxErrSum, txErrSum sql.NullInt64
		var tempCPUAvg, tempCPUMax, tempMaxAvg, tempMaxMax sql.NullFloat64

		if err := rows.Scan(
			&bucketTS, &pt.SampleCount, &pt.Status,
			&cpuAvg, &cpuMax,
			&cpuUserAvg, &cpuSysAvg, &cpuIOAvg, &cpuIRQAvg, &cpuOtherAvg, &cpuIdleAvg,
			&memAvg, &memMax,
			&diskAvg, &diskMax,
			&loadAvg, &loadMax,
			&load5Avg, &load15Avg,
			&runqAvg, &runqMax,
			&procsTotalAvg,
			&procsBlockedAvg, &procsBlockedMax,
			&cpuCores,
			&latAvg, &latMax,
			&pwrAvg, &pwrMax,
			&rxBpsAvg, &rxBpsMax, &txBpsAvg, &txBpsMax,
			&rxErrSum, &txErrSum,
			&tempCPUAvg, &tempCPUMax, &tempMaxAvg, &tempMaxMax,
		); err != nil {
			return nil, fmt.Errorf("scan telemetry point: %w", err)
		}
		pt.Timestamp = bucketTS.UTC()
		pt.CPUPercentAvg = float64Ptr(cpuAvg)
		pt.CPUPercentMax = float64Ptr(cpuMax)
		pt.CPUUserPctAvg = float64Ptr(cpuUserAvg)
		pt.CPUSystemPctAvg = float64Ptr(cpuSysAvg)
		pt.CPUIowaitPctAvg = float64Ptr(cpuIOAvg)
		pt.CPUIRQPctAvg = float64Ptr(cpuIRQAvg)
		pt.CPUOtherPctAvg = float64Ptr(cpuOtherAvg)
		pt.CPUIdlePctAvg = float64Ptr(cpuIdleAvg)
		pt.MemoryPercentAvg = float64Ptr(memAvg)
		pt.MemoryPercentMax = float64Ptr(memMax)
		pt.DiskPercentAvg = float64Ptr(diskAvg)
		pt.DiskPercentMax = float64Ptr(diskMax)
		pt.Load1Avg = float64Ptr(loadAvg)
		pt.Load1Max = float64Ptr(loadMax)
		pt.Load5Avg = float64Ptr(load5Avg)
		pt.Load15Avg = float64Ptr(load15Avg)
		pt.RunqSizeAvg = float64Ptr(runqAvg)
		pt.RunqSizeMax = intPtrFromNullInt64(runqMax)
		pt.ProcsTotalAvg = float64Ptr(procsTotalAvg)
		pt.ProcsBlockedAvg = float64Ptr(procsBlockedAvg)
		pt.ProcsBlockedMax = intPtrFromNullInt64(procsBlockedMax)
		pt.CPUCores = intPtrFromNullInt64(cpuCores)
		pt.LatencyMSAvg = float64Ptr(latAvg)
		pt.LatencyMSMax = float64Ptr(latMax)
		pt.PowerWattsAvg = float64Ptr(pwrAvg)
		pt.PowerWattsMax = float64Ptr(pwrMax)
		pt.NetRXBpsAvg = float64Ptr(rxBpsAvg)
		pt.NetRXBpsMax = float64Ptr(rxBpsMax)
		pt.NetTXBpsAvg = float64Ptr(txBpsAvg)
		pt.NetTXBpsMax = float64Ptr(txBpsMax)
		pt.NetRXErrorsSum = int64PtrFromNullInt64(rxErrSum)
		pt.NetTXErrorsSum = int64PtrFromNullInt64(txErrSum)
		pt.TempCPUCAvg = float64Ptr(tempCPUAvg)
		pt.TempCPUCMax = float64Ptr(tempCPUMax)
		pt.TempMaxCAvg = float64Ptr(tempMaxAvg)
		pt.TempMaxCMax = float64Ptr(tempMaxMax)
		points = append(points, pt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate telemetry points: %w", err)
	}
	return points, nil
}

func queryTelemetryAlerts(ctx context.Context, exec dbExecer, serverID int64, from, to time.Time) ([]TelemetryAlertMarker, error) {
	rows, err := exec.QueryContext(ctx, `
		SELECT id, rule_id, rule_name, event_type, severity, summary, created_at
		FROM (
			SELECT DISTINCT ON (COALESCE(rule_id, 0), rule_name, event_type, date_trunc('second', created_at))
				id, rule_id, rule_name, event_type, severity, summary, created_at
			FROM alert_deliveries
			WHERE server_id = $1
			  AND created_at >= $2
			  AND created_at <= $3
			  AND event_type IN ('firing', 'resolved')
			ORDER BY COALESCE(rule_id, 0), rule_name, event_type, date_trunc('second', created_at), created_at DESC, id DESC
		) AS deduped
		ORDER BY created_at DESC, id DESC
		LIMIT $4`,
		serverID, from, to, telemetryAlertMarkerLimit,
	)
	if err != nil {
		return nil, fmt.Errorf("query telemetry alerts: %w", err)
	}
	defer rows.Close()

	alerts := make([]TelemetryAlertMarker, 0)
	for rows.Next() {
		var marker TelemetryAlertMarker
		var ruleID sql.NullInt64
		var createdAt time.Time
		if err := rows.Scan(
			&marker.ID, &ruleID, &marker.RuleName, &marker.EventType,
			&marker.Severity, &marker.Summary, &createdAt,
		); err != nil {
			return nil, fmt.Errorf("scan telemetry alert marker: %w", err)
		}
		if ruleID.Valid {
			v := ruleID.Int64
			marker.RuleID = &v
		}
		marker.Timestamp = createdAt.UTC()
		alerts = append(alerts, marker)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate telemetry alerts: %w", err)
	}
	slices.Reverse(alerts)
	return alerts, nil
}

// PruneMetricSamples deletes samples older than olderThan in bounded batches.
func (s *Store) PruneMetricSamples(ctx context.Context, olderThan time.Time, batchSize int) (int64, error) {
	if batchSize <= 0 {
		batchSize = defaultTelemetryPruneBatch
	}
	cutoff := olderThan.UTC()
	var totalDeleted int64
	for {
		if err := ctx.Err(); err != nil {
			return totalDeleted, err
		}
		res, err := s.db.ExecContext(ctx, `
			DELETE FROM server_metric_samples
			WHERE ctid IN (
				SELECT ctid FROM server_metric_samples
				WHERE sampled_at < $1
				LIMIT $2
			)`, cutoff, batchSize)
		if err != nil {
			return totalDeleted, fmt.Errorf("prune metric samples: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return totalDeleted, fmt.Errorf("prune metric samples rows affected: %w", err)
		}
		totalDeleted += n
		if n < int64(batchSize) {
			return totalDeleted, nil
		}
	}
}

const maxEnergySampleGap = 15 * time.Minute

// PowerSample is one chronological power reading used for kWh integration.
type PowerSample struct {
	SampledAt  time.Time
	PowerWatts *float64
}

// EnergySummary holds accumulated energy consumption in kWh across standard windows.
type EnergySummary struct {
	KWh24h *float64
	KWh7d  *float64
	KWh30d *float64
}

// ComputeEnergyKWh integrates power_watts over time (SUM(Watts * dt_hours / 1000)),
// capping each inter-sample interval at maxGap so downtime or polling gaps do not inflate totals.
// Samples must be ordered chronologically (oldest -> newest). Returns nil if no sample has power_watts.
func ComputeEnergyKWh(samples []PowerSample, maxGap time.Duration) *float64 {
	if maxGap <= 0 {
		maxGap = maxEnergySampleGap
	}
	var totalKWh float64
	var hasPower bool
	for i := range samples {
		if samples[i].PowerWatts == nil || *samples[i].PowerWatts < 0 {
			continue
		}
		hasPower = true
		if i == 0 {
			continue
		}
		dt := samples[i].SampledAt.Sub(samples[i-1].SampledAt)
		if dt <= 0 {
			continue
		}
		if dt > maxGap {
			dt = maxGap
		}
		totalKWh += (*samples[i].PowerWatts) * dt.Hours() / 1000.0
	}
	if !hasPower {
		return nil
	}
	rounded := math.Round(totalKWh*10000) / 10000
	return &rounded
}

func roundKWhPtr(v float64, count int64) *float64 {
	if count <= 0 {
		return nil
	}
	rounded := math.Round(v*10000) / 10000
	return &rounded
}

func queryEnergySummariesExec(ctx context.Context, exec dbExecer, serverIDs []int64, now time.Time) (map[int64]EnergySummary, error) {
	out := make(map[int64]EnergySummary, len(serverIDs))
	if len(serverIDs) == 0 {
		return out, nil
	}
	nowUTC := now.UTC()
	cutoff30d := nowUTC.Add(-30 * 24 * time.Hour)
	cutoff7d := nowUTC.Add(-7 * 24 * time.Hour)
	cutoff24h := nowUTC.Add(-24 * time.Hour)
	maxGapSec := maxEnergySampleGap.Seconds()

	rows, err := exec.QueryContext(ctx, `
		WITH windowed AS (
			SELECT
				server_id,
				sampled_at,
				power_watts,
				LAG(sampled_at) OVER (PARTITION BY server_id ORDER BY sampled_at ASC, id ASC) AS prev_at
			FROM server_metric_samples
			WHERE server_id = ANY($1)
			  AND sampled_at >= $2
			  AND sampled_at <= $3
		)
		SELECT
			server_id,
			COUNT(power_watts) FILTER (WHERE sampled_at >= $4 AND power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN sampled_at >= $4 AND power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $6) / 3600000.0
				ELSE 0 END
			), 0),
			COUNT(power_watts) FILTER (WHERE sampled_at >= $5 AND power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN sampled_at >= $5 AND power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $6) / 3600000.0
				ELSE 0 END
			), 0),
			COUNT(power_watts) FILTER (WHERE power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $6) / 3600000.0
				ELSE 0 END
			), 0)
		FROM windowed
		GROUP BY server_id`,
		serverIDs, cutoff30d, nowUTC, cutoff24h, cutoff7d, maxGapSec,
	)
	if err != nil {
		return nil, fmt.Errorf("query energy summaries: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var serverID int64
		var c24, c7, c30 int64
		var k24, k7, k30 float64
		if err := rows.Scan(&serverID, &c24, &k24, &c7, &k7, &c30, &k30); err != nil {
			return nil, fmt.Errorf("scan energy summary: %w", err)
		}
		out[serverID] = EnergySummary{
			KWh24h: roundKWhPtr(k24, c24),
			KWh7d:  roundKWhPtr(k7, c7),
			KWh30d: roundKWhPtr(k30, c30),
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate energy summaries: %w", err)
	}
	return out, nil
}
