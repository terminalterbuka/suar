package monitoring

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"suar/internal/server"
)

func roundWatts(v float64) float64 {
	return math.Round(v*10) / 10
}

// parseIPMIDCMIPower parses `ipmitool dcmi power reading` output for
// "Instantaneous power reading: <N> Watts".
func parseIPMIDCMIPower(out []byte) (float64, bool) {
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "instantaneous power reading") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		valPart := strings.TrimSpace(line[idx+1:])
		fields := strings.Fields(valPart)
		if len(fields) == 0 {
			continue
		}
		w, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(w) || math.IsInf(w, 0) || w < 0 {
			continue
		}
		return roundWatts(w), true
	}
	return 0, false
}

// parseIPMISDRPower parses `ipmitool sdr` output for power sensors in Watts.
// If a system/total power sensor is present, it is preferred; otherwise PSU power
// sensors are summed.
func parseIPMISDRPower(out []byte) (float64, bool) {
	var totalSum float64
	var totalCount int
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 2 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		reading := strings.TrimSpace(parts[1])
		lowerReading := strings.ToLower(reading)
		if !strings.Contains(lowerReading, "watt") && !strings.HasSuffix(lowerReading, " w") {
			continue
		}
		if len(parts) >= 3 {
			status := strings.ToLower(strings.TrimSpace(parts[2]))
			if status == "ns" || status == "disabled" {
				continue
			}
		}
		fields := strings.Fields(reading)
		if len(fields) == 0 {
			continue
		}
		w, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(w) || math.IsInf(w, 0) || w < 0 {
			continue
		}
		if strings.Contains(name, "total") || strings.Contains(name, "pwr consumption") || strings.Contains(name, "system power") {
			return roundWatts(w), true
		}
		if strings.Contains(name, "pwr") || strings.Contains(name, "power") || strings.Contains(name, "psu") || strings.Contains(name, "ps") {
			totalSum += w
			totalCount++
		}
	}
	if totalCount > 0 {
		return roundWatts(totalSum), true
	}
	return 0, false
}

// parseUPSCNUTPower parses `upsc <ups>` output.
// Prefers `ups.realpower`, falling back to `ups.load * ups.realpower.nominal / 100`.
func parseUPSCNUTPower(out []byte) (float64, bool) {
	var realPower, loadPct, nominalPower float64
	var hasReal, hasLoad, hasNominal bool

	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		valStr := strings.TrimSpace(line[idx+1:])
		fields := strings.Fields(valStr)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
			continue
		}
		switch key {
		case "ups.realpower":
			realPower = val
			hasReal = true
		case "ups.load":
			loadPct = val
			hasLoad = true
		case "ups.realpower.nominal":
			nominalPower = val
			hasNominal = true
		}
	}

	if hasReal {
		return roundWatts(realPower), true
	}
	if hasLoad && hasNominal {
		return roundWatts((loadPct * nominalPower) / 100.0), true
	}
	return 0, false
}

// parseAPCAccessPower parses `apcaccess status` output using LOADPCT * NOMPOWER / 100.
func parseAPCAccessPower(out []byte) (float64, bool) {
	var loadPct, nomPower float64
	var hasLoad, hasNom bool

	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(line[:idx]))
		valStr := strings.TrimSpace(line[idx+1:])
		fields := strings.Fields(valStr)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
			continue
		}
		switch key {
		case "LOADPCT":
			loadPct = val
			hasLoad = true
		case "NOMPOWER":
			nomPower = val
			hasNom = true
		}
	}

	if hasLoad && hasNom {
		return roundWatts((loadPct * nomPower) / 100.0), true
	}
	return 0, false
}

// parseHwmonPower parses sysfs hwmon power*_input / power*_average output in microwatts.
// Accepts either raw microwatt values or `path:value` lines.
func parseHwmonPower(out []byte) (float64, bool) {
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if idx := strings.LastIndexByte(line, ':'); idx >= 0 {
			line = strings.TrimSpace(line[idx+1:])
		}
		uW, err := strconv.ParseFloat(line, 64)
		if err != nil || math.IsNaN(uW) || math.IsInf(uW, 0) || uW <= 0 {
			continue
		}
		return roundWatts(uW / 1_000_000.0), true
	}
	return 0, false
}

// parseRAPLEnergyUJ parses /sys/class/powercap/intel-rapl:0/energy_uj microjoules.
func parseRAPLEnergyUJ(out []byte) (uint64, bool) {
	trimmed := strings.TrimSpace(string(bytes.TrimSpace(out)))
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func computeRAPLWatts(firstUJ, secondUJ uint64, dt time.Duration) (float64, bool) {
	if dt <= 0 || secondUJ < firstUJ {
		return 0, false
	}
	deltaUJ := float64(secondUJ - firstUJ)
	watts := deltaUJ / (dt.Seconds() * 1_000_000.0)
	if math.IsNaN(watts) || math.IsInf(watts, 0) || watts < 0 {
		return 0, false
	}
	return roundWatts(watts), true
}

// estimateTDPPower computes idle + (cpu/100) * (max - idle) when TDP bounds and CPU% are valid.
func estimateTDPPower(cpuPercent, idleWatts, maxWatts *float64) (float64, bool) {
	if cpuPercent == nil || idleWatts == nil || maxWatts == nil {
		return 0, false
	}
	if *idleWatts < 0 || *maxWatts < *idleWatts {
		return 0, false
	}
	cpu := *cpuPercent
	if cpu < 0 {
		cpu = 0
	} else if cpu > 100 {
		cpu = 100
	}
	watts := *idleWatts + (cpu/100.0)*(*maxWatts-*idleWatts)
	return roundWatts(watts), true
}

const raplDefaultSampleGap = 250 * time.Millisecond

func (r *Runner) collectPower(root, ctx context.Context, session server.MonitorSession,
	req server.TestRequest, res *EvaluationResult, start time.Time) (int64, classifiedFailure) {
	mode := req.PowerMode
	if mode == "" {
		mode = server.PowerModeAuto
	}
	if mode == server.PowerModeDisabled {
		setResult(res, CollectorPower, StateUnsupported, durationOf(r.now, start), "power_disabled")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	if mode == server.PowerModeManualEstimate {
		if w, ok := estimateTDPPower(res.CPUPercent, req.IdleWatts, req.MaxWatts); ok {
			src := server.PowerSourceEstimated
			res.PowerWatts = &w
			res.PowerSource = &src
			return durationOf(r.now, start), classifiedFailure{kind: failureNone}
		}
		setResult(res, CollectorPower, StateUnsupported, durationOf(r.now, start), "power_unavailable")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	if w, ok, failure := r.probeIPMIPower(root, ctx, session); failure.kind != failureNone {
		return durationOf(r.now, start), failure
	} else if ok {
		src := server.PowerSourceIPMI
		res.PowerWatts = &w
		res.PowerSource = &src
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	if w, ok, failure := r.probeUPSPower(root, ctx, session); failure.kind != failureNone {
		return durationOf(r.now, start), failure
	} else if ok {
		src := server.PowerSourceUPS
		res.PowerWatts = &w
		res.PowerSource = &src
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	if w, ok, failure := r.probeHwmonPower(root, ctx, session); failure.kind != failureNone {
		return durationOf(r.now, start), failure
	} else if ok {
		src := server.PowerSourceHwmon
		res.PowerWatts = &w
		res.PowerSource = &src
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	if w, ok, failure := r.probeRAPLPower(root, ctx, session); failure.kind != failureNone {
		return durationOf(r.now, start), failure
	} else if ok {
		src := server.PowerSourceRAPL
		res.PowerWatts = &w
		res.PowerSource = &src
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	if w, ok := estimateTDPPower(res.CPUPercent, req.IdleWatts, req.MaxWatts); ok {
		src := server.PowerSourceEstimated
		res.PowerWatts = &w
		res.PowerSource = &src
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	setResult(res, CollectorPower, StateUnsupported, durationOf(r.now, start), "power_unavailable")
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}

func (r *Runner) execPowerCmd(root, ctx context.Context, session server.MonitorSession, cmd FixedCommand) (server.CommandResult, bool, classifiedFailure) {
	result, err := r.exec(ctx, session, cmd, server.NewOutputBudget(r.limits.Output))
	if err != nil {
		if errors.Is(err, ErrOutputLimit) {
			return server.CommandResult{}, false, classifiedFailure{kind: failureNone}
		}
		if root.Err() != nil || errors.Is(err, server.ErrExecConcurrent) || errors.Is(err, context.DeadlineExceeded) {
			return server.CommandResult{}, false, classifyExecutionError(root, ctx, err)
		}
		var sshErr *server.SSHFailure
		if errors.As(err, &sshErr) {
			return server.CommandResult{}, false, classifyExecutionError(root, ctx, err)
		}
		return server.CommandResult{}, false, classifiedFailure{kind: failureNone}
	}
	if result.ExitStatusMissing || result.ExitCode != 0 {
		return result, false, classifiedFailure{kind: failureNone}
	}
	return result, true, classifiedFailure{kind: failureNone}
}

func (r *Runner) probeIPMIPower(root, ctx context.Context, session server.MonitorSession) (float64, bool, classifiedFailure) {
	hasIPMI, err := r.hasRemoteCommand(root, ctx, session, "ipmitool")
	if err != nil {
		return 0, false, classifyExecutionError(root, ctx, err)
	}
	if !hasIPMI {
		return 0, false, classifiedFailure{kind: failureNone}
	}
	if res, ok, failure := r.execPowerCmd(root, ctx, session, FixedCommand{
		Executable: "ipmitool", Args: []string{"dcmi", "power", "reading"},
	}); failure.kind != failureNone {
		return 0, false, failure
	} else if ok {
		if w, parsed := parseIPMIDCMIPower(res.Stdout); parsed {
			return w, true, classifiedFailure{kind: failureNone}
		}
	}

	if res, ok, failure := r.execPowerCmd(root, ctx, session, FixedCommand{
		Executable: "ipmitool", Args: []string{"sdr"},
	}); failure.kind != failureNone {
		return 0, false, failure
	} else if ok {
		if w, parsed := parseIPMISDRPower(res.Stdout); parsed {
			return w, true, classifiedFailure{kind: failureNone}
		}
	}
	return 0, false, classifiedFailure{kind: failureNone}
}

func (r *Runner) probeUPSPower(root, ctx context.Context, session server.MonitorSession) (float64, bool, classifiedFailure) {
	hasUPSC, err := r.hasRemoteCommand(root, ctx, session, "upsc")
	if err != nil {
		return 0, false, classifyExecutionError(root, ctx, err)
	}
	if hasUPSC {
		listRes, ok, failure := r.execPowerCmd(root, ctx, session, FixedCommand{
			Executable: "upsc", Args: []string{"-l"},
		})
		if failure.kind != failureNone {
			return 0, false, failure
		}
		if ok {
			for _, rawLine := range strings.Split(string(listRes.Stdout), "\n") {
				upsName := strings.TrimSpace(rawLine)
				if upsName == "" || validateToken(upsName) != nil {
					continue
				}
				upsRes, ok, failure := r.execPowerCmd(root, ctx, session, FixedCommand{
					Executable: "upsc", Args: []string{upsName},
				})
				if failure.kind != failureNone {
					return 0, false, failure
				}
				if ok {
					if w, parsed := parseUPSCNUTPower(upsRes.Stdout); parsed {
						return w, true, classifiedFailure{kind: failureNone}
					}
				}
				break
			}
		}
	}

	hasAPC, err := r.hasRemoteCommand(root, ctx, session, "apcaccess")
	if err != nil {
		return 0, false, classifyExecutionError(root, ctx, err)
	}
	if hasAPC {
		apcRes, ok, failure := r.execPowerCmd(root, ctx, session, FixedCommand{
			Executable: "apcaccess", Args: []string{"status"},
		})
		if failure.kind != failureNone {
			return 0, false, failure
		}
		if ok {
			if w, parsed := parseAPCAccessPower(apcRes.Stdout); parsed {
				return w, true, classifiedFailure{kind: failureNone}
			}
		}
	}
	return 0, false, classifiedFailure{kind: failureNone}
}

func (r *Runner) probeHwmonPower(root, ctx context.Context, session server.MonitorSession) (float64, bool, classifiedFailure) {
	for _, pattern := range []string{
		"grep -H . /sys/class/hwmon/hwmon*/power*_input 2>/dev/null",
		"grep -H . /sys/class/hwmon/hwmon*/power*_average 2>/dev/null",
	} {
		res, ok, failure := r.execPowerCmd(root, ctx, session, FixedCommand{
			Executable: "sh", Args: []string{"-c", "'" + pattern + "'"},
		})
		if failure.kind != failureNone {
			return 0, false, failure
		}
		if ok {
			if w, parsed := parseHwmonPower(res.Stdout); parsed {
				return w, true, classifiedFailure{kind: failureNone}
			}
		}
	}
	return 0, false, classifiedFailure{kind: failureNone}
}

func (r *Runner) probeRAPLPower(root, ctx context.Context, session server.MonitorSession) (float64, bool, classifiedFailure) {
	cmd := FixedCommand{Executable: "cat", Args: []string{"/sys/class/powercap/intel-rapl:0/energy_uj"}}
	firstRes, ok, failure := r.execPowerCmd(root, ctx, session, cmd)
	if failure.kind != failureNone || !ok {
		return 0, false, failure
	}
	firstUJ, parsed := parseRAPLEnergyUJ(firstRes.Stdout)
	if !parsed {
		return 0, false, classifiedFailure{kind: failureNone}
	}
	t1 := r.now()

	gap := raplDefaultSampleGap
	if r.limits.CPUSampleGap > 0 && r.limits.CPUSampleGap < gap {
		gap = r.limits.CPUSampleGap
	}
	timer := time.NewTimer(gap)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return 0, false, classifyExecutionError(root, ctx, ctx.Err())
	case <-timer.C:
	}

	secondRes, ok, failure := r.execPowerCmd(root, ctx, session, cmd)
	if failure.kind != failureNone || !ok {
		return 0, false, failure
	}
	secondUJ, parsed := parseRAPLEnergyUJ(secondRes.Stdout)
	if !parsed {
		return 0, false, classifiedFailure{kind: failureNone}
	}
	dt := r.now().Sub(t1)
	if dt <= 0 {
		dt = gap
	}
	w, ok := computeRAPLWatts(firstUJ, secondUJ, dt)
	return w, ok, classifiedFailure{kind: failureNone}
}
