package monitoring

import (
	"context"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"suar/internal/server"
)

const (
	maxTempSensors = 128

	// Single read-only sh -c probe covering hwmon and thermal_zone sysfs files.
	// Must not contain single quotes because ssh/monitor.go wraps it in '...'.
	temperatureProbeScript = "grep -H . /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp*_label /sys/class/hwmon/hwmon*/temp*_input /sys/class/hwmon/hwmon*/temp*_max /sys/class/hwmon/hwmon*/temp*_crit /sys/class/thermal/thermal_zone*/type /sys/class/thermal/thermal_zone*/temp 2>/dev/null || true"
)

func roundTempC(v float64) float64 {
	return math.Round(v*10) / 10
}

func parseMilliTempC(raw string) (float64, bool) {
	milli, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(milli) || math.IsInf(milli, 0) {
		return 0, false
	}
	c := milli / 1000.0
	if math.IsNaN(c) || math.IsInf(c, 0) || c <= 0.0 || c >= 200.0 {
		return 0, false
	}
	rounded := roundTempC(c)
	if math.IsNaN(rounded) || math.IsInf(rounded, 0) || rounded <= 0.0 || rounded >= 200.0 {
		return 0, false
	}
	return rounded, true
}

type hwmonChannelRaw struct {
	label    string
	input    float64
	hasInput bool
	max      *float64
	crit     *float64
}

type hwmonChipRaw struct {
	name     string
	channels map[string]*hwmonChannelRaw
}

type thermalZoneRaw struct {
	zoneType string
	temp     float64
	hasTemp  bool
}

func naturalIndexSuffix(s, prefix string) (int, bool) {
	if !strings.HasPrefix(s, prefix) {
		return 0, false
	}
	rest := s[len(prefix):]
	if rest == "" {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func sortWithNumericPrefix(keys []string, prefix string) {
	sort.Slice(keys, func(i, j int) bool {
		ni, oki := naturalIndexSuffix(keys[i], prefix)
		nj, okj := naturalIndexSuffix(keys[j], prefix)
		if oki && okj && ni != nj {
			return ni < nj
		}
		return keys[i] < keys[j]
	})
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseTemperatureProbe parses sysfs grep -H output from hwmon and thermal_zone
// directories. Returns (cpuC, maxC, sensors), preferring hwmon when any valid
// hwmon sensor is found and falling back to thermal_zone otherwise.
func parseTemperatureProbe(out []byte) (*float64, *float64, []server.TempSensor) {
	hwmons := make(map[string]*hwmonChipRaw)
	zones := make(map[string]*thermalZoneRaw)

	getChip := func(dir string) *hwmonChipRaw {
		chip, ok := hwmons[dir]
		if !ok {
			chip = &hwmonChipRaw{channels: make(map[string]*hwmonChannelRaw)}
			hwmons[dir] = chip
		}
		return chip
	}
	getChan := func(chip *hwmonChipRaw, chanName string) *hwmonChannelRaw {
		ch, ok := chip.channels[chanName]
		if !ok {
			ch = &hwmonChannelRaw{}
			chip.channels[chanName] = ch
		}
		return ch
	}
	getZone := func(dir string) *thermalZoneRaw {
		z, ok := zones[dir]
		if !ok {
			z = &thermalZoneRaw{}
			zones[dir] = z
		}
		return z
	}

	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		path := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])

		switch {
		case strings.HasPrefix(path, "/sys/class/hwmon/"):
			rest := strings.TrimPrefix(path, "/sys/class/hwmon/")
			slash := strings.IndexByte(rest, '/')
			if slash <= 0 || slash == len(rest)-1 {
				continue
			}
			hwmonDir := rest[:slash]
			fileName := rest[slash+1:]
			if strings.ContainsRune(fileName, '/') {
				continue
			}
			chip := getChip(hwmonDir)
			if fileName == "name" {
				if val != "" {
					chip.name = val
				}
				continue
			}
			if !strings.HasPrefix(fileName, "temp") {
				continue
			}
			under := strings.IndexByte(fileName, '_')
			if under <= 4 || under == len(fileName)-1 {
				continue
			}
			chanKey := fileName[:under]
			if !isAllDigits(chanKey[4:]) {
				continue
			}
			suffix := fileName[under+1:]
			ch := getChan(chip, chanKey)
			switch suffix {
			case "label":
				ch.label = val
			case "input":
				if c, ok := parseMilliTempC(val); ok {
					ch.input = c
					ch.hasInput = true
				}
			case "max":
				if c, ok := parseMilliTempC(val); ok {
					v := c
					ch.max = &v
				}
			case "crit":
				if c, ok := parseMilliTempC(val); ok {
					v := c
					ch.crit = &v
				}
			}

		case strings.HasPrefix(path, "/sys/class/thermal/"):
			rest := strings.TrimPrefix(path, "/sys/class/thermal/")
			slash := strings.IndexByte(rest, '/')
			if slash <= 0 || slash == len(rest)-1 {
				continue
			}
			zoneDir := rest[:slash]
			fileName := rest[slash+1:]
			if strings.ContainsRune(fileName, '/') {
				continue
			}
			z := getZone(zoneDir)
			switch fileName {
			case "type":
				if val != "" {
					z.zoneType = val
				}
			case "temp":
				if c, ok := parseMilliTempC(val); ok {
					z.temp = c
					z.hasTemp = true
				}
			}
		}
	}

	var sensors []server.TempSensor

	hwmonDirs := make([]string, 0, len(hwmons))
	for dir := range hwmons {
		hwmonDirs = append(hwmonDirs, dir)
	}
	sortWithNumericPrefix(hwmonDirs, "hwmon")

	for _, dir := range hwmonDirs {
		if len(sensors) >= maxTempSensors {
			break
		}
		chip := hwmons[dir]
		chanKeys := make([]string, 0, len(chip.channels))
		for k := range chip.channels {
			chanKeys = append(chanKeys, k)
		}
		sortWithNumericPrefix(chanKeys, "temp")

		chipName := chip.name
		if chipName == "" {
			chipName = dir
		}
		for _, ck := range chanKeys {
			if len(sensors) >= maxTempSensors {
				break
			}
			ch := chip.channels[ck]
			if !ch.hasInput {
				continue
			}
			label := ch.label
			if label == "" {
				label = ck
			}
			sensors = append(sensors, server.TempSensor{
				ID:     dir + ":" + ck,
				Name:   chipName,
				Label:  label,
				Source: "hwmon",
				TempC:  ch.input,
				MaxC:   ch.max,
				CritC:  ch.crit,
			})
		}
	}

	if len(sensors) == 0 {
		zoneDirs := make([]string, 0, len(zones))
		for dir := range zones {
			zoneDirs = append(zoneDirs, dir)
		}
		sortWithNumericPrefix(zoneDirs, "thermal_zone")

		for _, dir := range zoneDirs {
			if len(sensors) >= maxTempSensors {
				break
			}
			z := zones[dir]
			if !z.hasTemp {
				continue
			}
			name := z.zoneType
			if name == "" {
				name = dir
			}
			sensors = append(sensors, server.TempSensor{
				ID:     dir,
				Name:   name,
				Label:  name,
				Source: "thermal_zone",
				TempC:  z.temp,
			})
		}
	}

	if len(sensors) == 0 {
		return nil, nil, nil
	}

	maxVal := sensors[0].TempC
	for _, s := range sensors[1:] {
		if s.TempC > maxVal {
			maxVal = s.TempC
		}
	}
	maxPtr := &maxVal
	cpuPtr := selectCPUTempC(sensors)
	return cpuPtr, maxPtr, sensors
}

func isDedicatedCPUChip(nameLower string) bool {
	switch nameLower {
	case "coretemp", "k10temp", "zenpower", "k8temp",
		"cpu_thermal", "cpu-thermal", "x86_pkg_temp",
		"cputemp", "cpu_therm", "bcm2835_thermal":
		return true
	default:
		return strings.Contains(nameLower, "cpu")
	}
}

func isCPUPackageLabel(labelLower string) bool {
	return strings.Contains(labelLower, "package") ||
		strings.Contains(labelLower, "tdie") ||
		strings.Contains(labelLower, "tctl") ||
		strings.Contains(labelLower, "cpu")
}

func isACPITemperatureFallback(nameLower string) bool {
	switch nameLower {
	case "acpitz", "thinkpad", "dell_smm":
		return true
	default:
		return false
	}
}

func selectCPUTempC(sensors []server.TempSensor) *float64 {
	var tier1PkgMax *float64
	var tier1AnyMax *float64
	var tier2LabelMax *float64
	var tier3ACPIMax *float64

	updateMax := func(dst **float64, v float64) {
		if *dst == nil || v > **dst {
			c := v
			*dst = &c
		}
	}

	for _, s := range sensors {
		nameLower := strings.ToLower(strings.TrimSpace(s.Name))
		labelLower := strings.ToLower(strings.TrimSpace(s.Label))

		if isDedicatedCPUChip(nameLower) {
			updateMax(&tier1AnyMax, s.TempC)
			if isCPUPackageLabel(labelLower) {
				updateMax(&tier1PkgMax, s.TempC)
			}
			continue
		}
		if isCPUPackageLabel(labelLower) {
			updateMax(&tier2LabelMax, s.TempC)
			continue
		}
		if isACPITemperatureFallback(nameLower) {
			updateMax(&tier3ACPIMax, s.TempC)
		}
	}

	switch {
	case tier1PkgMax != nil:
		return tier1PkgMax
	case tier1AnyMax != nil:
		return tier1AnyMax
	case tier2LabelMax != nil:
		return tier2LabelMax
	case tier3ACPIMax != nil:
		return tier3ACPIMax
	default:
		return nil
	}
}

func (r *Runner) collectTemperature(root, ctx context.Context, session server.MonitorSession,
	res *EvaluationResult, start time.Time) (int64, classifiedFailure) {
	cmd := FixedCommand{
		Executable: "sh",
		Args:       []string{"-c", "'" + temperatureProbeScript + "'"},
	}
	result, err := r.exec(ctx, session, cmd, server.NewOutputBudget(r.limits.Output))
	if err != nil {
		if errors.Is(err, ErrOutputLimit) {
			setResult(res, CollectorTemperature, StateUnsupported, durationOf(r.now, start), "temperature_unavailable")
			return durationOf(r.now, start), classifiedFailure{kind: failureNone}
		}
		if root.Err() != nil || errors.Is(err, server.ErrExecConcurrent) || errors.Is(err, context.DeadlineExceeded) {
			return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
		}
		var sshErr *server.SSHFailure
		if errors.As(err, &sshErr) {
			return durationOf(r.now, start), classifyExecutionError(root, ctx, err)
		}
		setResult(res, CollectorTemperature, StateUnsupported, durationOf(r.now, start), "temperature_unavailable")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}
	if result.ExitStatusMissing || result.ExitCode != 0 {
		setResult(res, CollectorTemperature, StateUnsupported, durationOf(r.now, start), "temperature_unavailable")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	cpuC, maxC, sensors := parseTemperatureProbe(result.Stdout)
	if len(sensors) == 0 {
		setResult(res, CollectorTemperature, StateUnsupported, durationOf(r.now, start), "temperature_unavailable")
		return durationOf(r.now, start), classifiedFailure{kind: failureNone}
	}

	res.TempCPUC = cpuC
	res.TempMaxC = maxC
	res.TempSensors = sensors
	return durationOf(r.now, start), classifiedFailure{kind: failureNone}
}
