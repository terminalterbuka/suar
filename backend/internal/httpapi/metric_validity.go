package httpapi

import (
	"fmt"

	"suar/internal/server"
)

// metricCheckDTO distinguishes an unavailable metric from a structurally
// invalid one. A nil source value is unavailable, never a zero value.
type metricCheckDTO struct {
	Available bool   `json:"available"`
	Valid     bool   `json:"valid"`
	Critical  bool   `json:"critical"`
	Reason    string `json:"reason,omitempty"`
}

// criticalMetrics is the explicit policy used by Fleet Overview: metrics
// whose invalid values can mislead an operator into thinking a server is
// healthy. Load and uptime are informative context, not health signals.
var criticalMetrics = map[string]bool{
	"cpu":    true,
	"memory": true,
	"disk":   true,
}

// metricValidityDTO is computed at the API boundary from the stored snapshot.
// It reports structural validity only: a valid metric is not a claim that the
// remote host value is operationally correct. CriticalInvalid is set only
// when a metric in criticalMetrics is available but structurally invalid;
// unavailable and non-critical invalid metrics do not set it.
type metricValidityDTO struct {
	Valid           bool                      `json:"valid"`
	CriticalInvalid bool                      `json:"criticalInvalid"`
	Metrics         map[string]metricCheckDTO `json:"metrics"`
	Issues          []string                  `json:"issues,omitempty"`
}

func checkPercent(name string, v *float64, out map[string]metricCheckDTO, issues *[]string) {
	if v == nil {
		out[name] = metricCheckDTO{Available: false, Valid: false, Reason: "unavailable"}
		return
	}
	valid := *v >= 0 && *v <= 100
	check := metricCheckDTO{Available: true, Valid: valid}
	if !valid {
		check.Reason = "percent out of range"
		*issues = append(*issues, fmt.Sprintf("%s: %s", name, check.Reason))
	}
	out[name] = check
}

func checkNonNegative(name string, v *float64, out map[string]metricCheckDTO, issues *[]string) {
	if v == nil {
		out[name] = metricCheckDTO{Available: false, Valid: false, Reason: "unavailable"}
		return
	}
	valid := *v >= 0
	check := metricCheckDTO{Available: true, Valid: valid}
	if !valid {
		check.Reason = "negative value"
		*issues = append(*issues, fmt.Sprintf("%s: %s", name, check.Reason))
	}
	out[name] = check
}

func checkUptime(v *int64, out map[string]metricCheckDTO, issues *[]string) {
	if v == nil {
		out["uptime"] = metricCheckDTO{Available: false, Valid: false, Reason: "unavailable"}
		return
	}
	valid := *v >= 0
	check := metricCheckDTO{Available: true, Valid: valid}
	if !valid {
		check.Reason = "negative value"
		*issues = append(*issues, "uptime: "+check.Reason)
	}
	out["uptime"] = check
}

func checkMemory(s *server.MonitoringSnapshot, out map[string]metricCheckDTO, issues *[]string) {
	total, available, used := s.MemoryTotalBytes, s.MemoryAvailableBytes, s.MemoryUsedPercent
	if total == nil && available == nil && used == nil {
		out["memory"] = metricCheckDTO{Available: false, Valid: false, Reason: "unavailable"}
		return
	}
	valid, reason := true, ""
	switch {
	case total == nil || available == nil || used == nil:
		valid, reason = false, "incomplete metric set"
	case *total <= 0 || *available < 0 || *available > *total:
		valid, reason = false, "byte values inconsistent"
	case *used < 0 || *used > 100:
		valid, reason = false, "used percent out of range"
	}
	if reason != "" {
		*issues = append(*issues, "memory: "+reason)
	}
	out["memory"] = metricCheckDTO{Available: true, Valid: valid, Reason: reason}
}

func checkDisk(d *server.DiskData, out map[string]metricCheckDTO, issues *[]string) {
	if d == nil || (d.Root == nil && d.Primary == nil) {
		out["disk"] = metricCheckDTO{Available: false, Valid: false, Reason: "unavailable"}
		return
	}
	valid, reason := true, ""
	check := func(label string, root *server.DiskRoot) {
		if root == nil {
			return
		}
		if root.TotalBytes <= 0 || root.UsedBytes < 0 || root.AvailableBytes < 0 ||
			root.UsedBytes > root.TotalBytes || root.AvailableBytes > root.TotalBytes ||
			root.UsedPercent < 0 || root.UsedPercent > 100 {
			valid, reason = false, "byte/percent values inconsistent"
			*issues = append(*issues, "disk: "+label+" "+reason)
		}
	}
	check("root", d.Root)
	check("primary", d.Primary)
	for _, e := range d.Filesystems {
		if e.TotalBytes <= 0 || e.UsedBytes < 0 || e.AvailableBytes < 0 ||
			e.UsedBytes > e.TotalBytes || e.AvailableBytes > e.TotalBytes ||
			e.UsedPercent < 0 || e.UsedPercent > 100 {
			valid, reason = false, "filesystem values inconsistent"
			*issues = append(*issues, "disk: "+reason)
			break
		}
	}
	out["disk"] = metricCheckDTO{Available: true, Valid: valid, Reason: reason}
}

// evaluateMetricValidity derives validity from the stored snapshot without
// changing the schema or mutating the snapshot itself.
func evaluateMetricValidity(s *server.MonitoringSnapshot) metricValidityDTO {
	out := metricValidityDTO{Metrics: map[string]metricCheckDTO{}}
	if s == nil {
		out.Valid = false
		out.Metrics["snapshot"] = metricCheckDTO{Available: false, Valid: false, Reason: "unavailable"}
		return out
	}
	checkPercent("cpu", s.CPUPercent, out.Metrics, &out.Issues)
	checkMemory(s, out.Metrics, &out.Issues)
	checkDisk(s.DiskData, out.Metrics, &out.Issues)
	checkNonNegative("load1", s.Load1, out.Metrics, &out.Issues)
	checkNonNegative("load5", s.Load5, out.Metrics, &out.Issues)
	checkNonNegative("load15", s.Load15, out.Metrics, &out.Issues)
	checkUptime(s.UptimeSeconds, out.Metrics, &out.Issues)

	out.Valid = true
	for name, check := range out.Metrics {
		check.Critical = criticalMetrics[name]
		if check.Available && !check.Valid {
			out.Valid = false
			if check.Critical {
				out.CriticalInvalid = true
			}
		}
		out.Metrics[name] = check
	}
	return out
}
