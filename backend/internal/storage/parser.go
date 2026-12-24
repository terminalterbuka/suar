package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const nvmeWearWarningThreshold = 90

// ParseProcMdstat parses Linux /proc/mdstat contents into structured mdadm arrays.
// Returns an empty slice and nil error when no mdX arrays are present.
func ParseProcMdstat(raw string) ([]MdadmArray, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	arrays := make([]MdadmArray, 0)

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "md") {
			continue
		}
		colonIdx := strings.Index(line, ":")
		if colonIdx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colonIdx])
		fields := strings.Fields(line[colonIdx+1:])
		if len(fields) == 0 {
			continue
		}

		arr := MdadmArray{
			Name:    name,
			State:   strings.ToLower(fields[0]),
			Members: make([]string, 0),
		}
		memberStart := 1
		if len(fields) >= 2 && strings.HasPrefix(fields[1], "raid") || (len(fields) >= 2 && fields[1] == "linear") {
			arr.Level = fields[1]
			memberStart = 2
		}
		for _, tok := range fields[memberStart:] {
			if strings.HasPrefix(tok, "(") {
				continue
			}
			arr.Members = append(arr.Members, tok)
			if strings.Contains(tok, "(F)") {
				arr.FailedDevices++
			} else if strings.Contains(tok, "(S)") {
				arr.SpareDevices++
			}
		}

		// Inspect subsequent indented lines belonging to this array.
		for j := i + 1; j < len(lines); j++ {
			nextRaw := lines[j]
			trimmed := strings.TrimSpace(nextRaw)
			if trimmed == "" || (strings.HasPrefix(trimmed, "md") && strings.Contains(trimmed, ":")) || strings.HasPrefix(trimmed, "Personalities") || strings.HasPrefix(trimmed, "unused devices") {
				i = j - 1
				break
			}
			if total, active, bitmap, ok := parseMdstatCountLine(trimmed); ok {
				arr.TotalDevices = total
				arr.ActiveDevices = active
				arr.Bitmap = bitmap
			}
			if action, pct, ok := parseMdstatSyncLine(trimmed); ok {
				arr.SyncAction = action
				arr.SyncPct = pct
			}
			i = j
		}

		arr.Degraded = arr.State == "inactive" ||
			arr.FailedDevices > 0 ||
			(arr.TotalDevices > 0 && arr.ActiveDevices < arr.TotalDevices) ||
			strings.Contains(arr.Bitmap, "_") ||
			arr.SyncAction == "recovery" ||
			arr.SyncAction == "resync" ||
			arr.SyncAction == "reshape"

		arrays = append(arrays, arr)
	}

	return arrays, nil
}

func parseMdstatCountLine(line string) (total, active int, bitmap string, ok bool) {
	openIdx := strings.Index(line, "[")
	if openIdx < 0 {
		return 0, 0, "", false
	}
	rest := line[openIdx:]
	parts := strings.Fields(rest)
	for _, p := range parts {
		if !strings.HasPrefix(p, "[") || !strings.HasSuffix(p, "]") {
			continue
		}
		inner := p[1 : len(p)-1]
		if slash := strings.Index(inner, "/"); slash > 0 {
			t, err1 := strconv.Atoi(inner[:slash])
			a, err2 := strconv.Atoi(inner[slash+1:])
			if err1 == nil && err2 == nil {
				total = t
				active = a
				ok = true
			}
		} else if isMdBitmap(inner) {
			bitmap = inner
		}
	}
	return total, active, bitmap, ok
}

func isMdBitmap(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r != 'U' && r != '_' {
			return false
		}
	}
	return true
}

func parseMdstatSyncLine(line string) (string, *float64, bool) {
	lower := strings.ToLower(line)
	for _, action := range []string{"recovery", "resync", "reshape", "check"} {
		idx := strings.Index(lower, action)
		if idx < 0 {
			continue
		}
		eqIdx := strings.Index(lower[idx:], "=")
		if eqIdx < 0 {
			continue
		}
		after := strings.TrimSpace(line[idx+eqIdx+1:])
		if pctIdx := strings.Index(after, "%"); pctIdx > 0 {
			if val, err := strconv.ParseFloat(strings.TrimSpace(after[:pctIdx]), 64); err == nil {
				return action, &val, true
			}
		}
		return action, nil, true
	}
	return "", nil, false
}

// ParseZpoolListAndStatus parses `zpool list -Hp -o name,size,alloc,free,cap,frag,health`
// and enriches pools with `zpool status` (or `zpool status -P`) output.
func ParseZpoolListAndStatus(listRaw, statusRaw string) ([]ZFSPool, error) {
	pools := make([]ZFSPool, 0)
	byName := make(map[string]int)

	for _, rawLine := range strings.Split(strings.ReplaceAll(listRaw, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.EqualFold(line, "no pools available") {
			continue
		}
		var cols []string
		if strings.Contains(line, "\t") {
			cols = strings.Split(line, "\t")
		} else {
			cols = strings.Fields(line)
		}
		if len(cols) < 7 {
			continue
		}
		name := strings.TrimSpace(cols[0])
		if name == "" {
			continue
		}
		pool := ZFSPool{
			Name:        name,
			SizeBytes:   parseInt64OrZero(cols[1]),
			AllocBytes:  parseInt64OrZero(cols[2]),
			FreeBytes:   parseInt64OrZero(cols[3]),
			CapacityPct: parseOptionalFloat(strings.TrimSuffix(cols[4], "%")),
			FragPct:     parseOptionalFloat(strings.TrimSuffix(cols[5], "%")),
			Health:      strings.ToUpper(strings.TrimSpace(cols[6])),
		}
		byName[name] = len(pools)
		pools = append(pools, pool)
	}

	if strings.TrimSpace(statusRaw) != "" {
		enrichZpoolStatus(&pools, byName, statusRaw)
	}
	return pools, nil
}

func enrichZpoolStatus(pools *[]ZFSPool, byName map[string]int, statusRaw string) {
	var curIdx = -1
	inConfig := false

	for _, rawLine := range strings.Split(strings.ReplaceAll(statusRaw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.EqualFold(trimmed, "no pools available") {
			continue
		}
		if strings.HasPrefix(trimmed, "pool:") {
			name := strings.TrimSpace(strings.TrimPrefix(trimmed, "pool:"))
			inConfig = false
			if idx, ok := byName[name]; ok {
				curIdx = idx
			} else if name != "" {
				*pools = append(*pools, ZFSPool{Name: name})
				curIdx = len(*pools) - 1
				byName[name] = curIdx
			} else {
				curIdx = -1
			}
			continue
		}
		if curIdx < 0 {
			continue
		}
		p := &(*pools)[curIdx]
		switch {
		case strings.HasPrefix(trimmed, "state:"):
			if p.Health == "" {
				p.Health = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(trimmed, "state:")))
			}
		case strings.HasPrefix(trimmed, "scan:"):
			p.Scan = strings.TrimSpace(strings.TrimPrefix(trimmed, "scan:"))
		case strings.HasPrefix(trimmed, "config:"):
			inConfig = true
		case strings.HasPrefix(trimmed, "errors:"):
			inConfig = false
		case inConfig:
			if strings.HasPrefix(trimmed, "NAME ") || strings.HasPrefix(trimmed, "NAME\t") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 5 {
				continue
			}
			devName := fields[0]
			state := strings.ToUpper(fields[1])
			if isUnhealthyZFSVdevState(state) {
				p.FaultedVdevs = append(p.FaultedVdevs, fmt.Sprintf("%s (%s)", devName, state))
			}
			if devName == p.Name {
				p.ReadErrors += parseZFSCount(fields[2])
				p.WriteErrors += parseZFSCount(fields[3])
				p.ChecksumErrs += parseZFSCount(fields[4])
			}
		}
	}
}

func isUnhealthyZFSVdevState(state string) bool {
	switch state {
	case "DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED":
		return true
	default:
		return false
	}
}

func parseZFSCount(raw string) int64 {
	s := strings.TrimSpace(strings.ToUpper(raw))
	if s == "" || s == "-" {
		return 0
	}
	mult := float64(1)
	switch {
	case strings.HasSuffix(s, "K"):
		mult = 1e3
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		mult = 1e6
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "G"):
		mult = 1e9
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "T"):
		mult = 1e12
		s = strings.TrimSuffix(s, "T")
	}
	val, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(math.Round(val * mult))
}

type smartctlJSONDoc struct {
	ModelName    string `json:"model_name"`
	SerialNumber string `json:"serial_number"`
	Device       struct {
		Protocol string `json:"protocol"`
		Type     string `json:"type"`
	} `json:"device"`
	Smartctl struct {
		ExitStatus int `json:"exit_status"`
		Messages   []struct {
			String string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
	PowerMode   string `json:"power_mode"`
	SmartStatus *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current *int `json:"current"`
	} `json:"temperature"`
	PowerOnTime *struct {
		Hours *int64 `json:"hours"`
	} `json:"power_on_time"`
	ATASmartAttributes *struct {
		Table []struct {
			ID  int `json:"id"`
			Raw struct {
				Value  *int64 `json:"value"`
				String string `json:"string"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NVMeLog *struct {
		CriticalWarning *int   `json:"critical_warning"`
		Temperature     *int   `json:"temperature"`
		PercentageUsed  *int   `json:"percentage_used"`
		MediaErrors     *int64 `json:"media_errors"`
		PowerOnHours    *int64 `json:"power_on_hours"`
	} `json:"nvme_smart_health_information_log"`
}

// ParseSmartctlJSON parses `smartctl -j -n standby -H -A -i` output.
func ParseSmartctlJSON(devicePath string, raw []byte, exitCode int) (SMARTDevice, error) {
	dev := SMARTDevice{
		DevicePath: devicePath,
		Health:     DeviceHealthUnknown,
		Source:     "smartctl-json",
	}
	var doc smartctlJSONDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return dev, err
	}

	dev.Model = strings.TrimSpace(doc.ModelName)
	dev.Serial = strings.TrimSpace(doc.SerialNumber)
	dev.Protocol = strings.TrimSpace(doc.Device.Protocol)
	if dev.Protocol == "" {
		dev.Protocol = strings.TrimSpace(doc.Device.Type)
	}
	if doc.PowerMode != "" {
		dev.PowerMode = strings.ToLower(strings.TrimSpace(doc.PowerMode))
	}

	if isStandbySmartctl(exitCode|doc.Smartctl.ExitStatus, doc.PowerMode, doc.Smartctl.Messages) {
		dev.Health = DeviceHealthStandby
		dev.PowerMode = "standby"
		return dev, nil
	}

	if doc.Temperature != nil && doc.Temperature.Current != nil {
		temp := *doc.Temperature.Current
		dev.TempC = &temp
	}
	if doc.PowerOnTime != nil && doc.PowerOnTime.Hours != nil {
		hrs := *doc.PowerOnTime.Hours
		dev.PowerOnHours = &hrs
	}

	if doc.ATASmartAttributes != nil {
		for _, attr := range doc.ATASmartAttributes.Table {
			var val int64
			if attr.Raw.Value != nil {
				val = *attr.Raw.Value
			} else if attr.Raw.String != "" {
				val = parseLeadingInt64(attr.Raw.String)
			} else {
				continue
			}
			v := val
			switch attr.ID {
			case 5:
				dev.Reallocated = &v
			case 197:
				dev.PendingSectors = &v
			case 198:
				dev.Uncorrectable = &v
			}
		}
	}

	if doc.NVMeLog != nil {
		if doc.NVMeLog.CriticalWarning != nil {
			cw := *doc.NVMeLog.CriticalWarning
			dev.CriticalWarn = &cw
		}
		if doc.NVMeLog.Temperature != nil && dev.TempC == nil {
			temp := normalizeNVMeTempC(*doc.NVMeLog.Temperature)
			dev.TempC = &temp
		}
		if doc.NVMeLog.PercentageUsed != nil {
			wear := *doc.NVMeLog.PercentageUsed
			dev.WearPct = &wear
		}
		if doc.NVMeLog.MediaErrors != nil {
			me := *doc.NVMeLog.MediaErrors
			dev.MediaErrors = &me
		}
		if doc.NVMeLog.PowerOnHours != nil && dev.PowerOnHours == nil {
			hrs := *doc.NVMeLog.PowerOnHours
			dev.PowerOnHours = &hrs
		}
	}

	passedKnown := false
	passed := true
	if doc.SmartStatus != nil && doc.SmartStatus.Passed != nil {
		passedKnown = true
		passed = *doc.SmartStatus.Passed
	}
	finalizeSMARTHealth(&dev, passedKnown, passed)
	return dev, nil
}

func isStandbySmartctl(exitCode int, powerMode string, messages []struct {
	String string `json:"string"`
}) bool {
	if exitCode&2 != 0 {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(powerMode), "standby") {
		return true
	}
	for _, m := range messages {
		if strings.Contains(strings.ToUpper(m.String), "STANDBY") {
			return true
		}
	}
	return false
}

// ParseSmartctlText parses plain-text smartctl output for older smartmontools 6.x distros.
func ParseSmartctlText(devicePath string, raw string, exitCode int) (SMARTDevice, error) {
	dev := SMARTDevice{
		DevicePath: devicePath,
		Health:     DeviceHealthUnknown,
		Source:     "smartctl-text",
	}
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		return dev, errors.New("empty smartctl text output")
	}

	if exitCode&2 != 0 || strings.Contains(strings.ToUpper(text), "IN STANDBY MODE") {
		dev.Health = DeviceHealthStandby
		dev.PowerMode = "standby"
		return dev, nil
	}

	passedKnown := false
	passed := true
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "device model:") || strings.HasPrefix(lower, "model number:"):
			if dev.Model == "" {
				dev.Model = strings.TrimSpace(afterColon(line))
			}
		case strings.HasPrefix(lower, "serial number:"):
			dev.Serial = strings.TrimSpace(afterColon(line))
		case strings.HasPrefix(lower, "smart overall-health self-assessment test result:"):
			passedKnown = true
			res := strings.ToUpper(strings.TrimSpace(afterColon(line)))
			passed = strings.Contains(res, "PASSED")
		case strings.HasPrefix(lower, "smart health status:"):
			passedKnown = true
			res := strings.ToUpper(strings.TrimSpace(afterColon(line)))
			passed = res == "OK"
		case strings.HasPrefix(lower, "critical warning:"):
			if dev.Protocol == "" {
				dev.Protocol = "NVMe"
			}
			cw := parseHexOrDecInt(afterColon(line))
			dev.CriticalWarn = &cw
		case strings.HasPrefix(lower, "percentage used:"):
			pct := int(parseLeadingInt64(strings.TrimSuffix(strings.TrimSpace(afterColon(line)), "%")))
			dev.WearPct = &pct
		case strings.HasPrefix(lower, "media and data integrity errors:"):
			me := parseLeadingInt64(strings.ReplaceAll(afterColon(line), ",", ""))
			dev.MediaErrors = &me
		case strings.HasPrefix(lower, "temperature:"):
			if dev.TempC == nil {
				t := int(parseLeadingInt64(afterColon(line)))
				if t != 0 {
					dev.TempC = &t
				}
			}
		case strings.HasPrefix(lower, "power on hours:"):
			if dev.PowerOnHours == nil {
				h := parseLeadingInt64(strings.ReplaceAll(afterColon(line), ",", ""))
				dev.PowerOnHours = &h
			}
		default:
			parseATAAttributeTextLine(line, &dev)
		}
	}

	finalizeSMARTHealth(&dev, passedKnown, passed)
	return dev, nil
}

func parseATAAttributeTextLine(line string, dev *SMARTDevice) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return
	}
	id, err := strconv.Atoi(fields[0])
	if err != nil {
		return
	}
	val := parseLeadingInt64(fields[9])
	switch id {
	case 5:
		dev.Reallocated = &val
	case 9:
		if dev.PowerOnHours == nil {
			dev.PowerOnHours = &val
		}
	case 194:
		if dev.TempC == nil {
			t := int(val)
			dev.TempC = &t
		}
	case 197:
		dev.PendingSectors = &val
	case 198:
		dev.Uncorrectable = &val
	}
}

// ParseSmartctlAuto dispatches to ParseSmartctlJSON when raw starts with '{',
// otherwise falls back to ParseSmartctlText.
func ParseSmartctlAuto(devicePath string, raw []byte, exitCode int) (SMARTDevice, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return ParseSmartctlJSON(devicePath, trimmed, exitCode)
	}
	return ParseSmartctlText(devicePath, string(raw), exitCode)
}

// ParseNVMeSmartLog parses `nvme smart-log -o json` or plain-text `nvme smart-log`.
// JSON temperature values above 200 are converted from Kelvin to Celsius.
func ParseNVMeSmartLog(devicePath string, raw []byte) (SMARTDevice, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return SMARTDevice{DevicePath: devicePath, Health: DeviceHealthUnknown, Protocol: "NVMe", Source: "nvme-smart-log"}, errors.New("empty nvme smart-log output")
	}

	dev := SMARTDevice{
		DevicePath: devicePath,
		Protocol:   "NVMe",
		Health:     DeviceHealthUnknown,
		Source:     "nvme-smart-log",
	}

	if trimmed[0] == '{' {
		var doc struct {
			CriticalWarning *int   `json:"critical_warning"`
			Temperature     *int   `json:"temperature"`
			PercentUsed     *int   `json:"percent_used"`
			PercentageUsed  *int   `json:"percentage_used"`
			MediaErrors     *int64 `json:"media_errors"`
			PowerOnHours    *int64 `json:"power_on_hours"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return dev, err
		}
		if doc.CriticalWarning != nil {
			cw := *doc.CriticalWarning
			dev.CriticalWarn = &cw
		}
		if doc.Temperature != nil {
			t := normalizeNVMeTempC(*doc.Temperature)
			dev.TempC = &t
		}
		if doc.PercentUsed != nil {
			w := *doc.PercentUsed
			dev.WearPct = &w
		} else if doc.PercentageUsed != nil {
			w := *doc.PercentageUsed
			dev.WearPct = &w
		}
		if doc.MediaErrors != nil {
			me := *doc.MediaErrors
			dev.MediaErrors = &me
		}
		if doc.PowerOnHours != nil {
			h := *doc.PowerOnHours
			dev.PowerOnHours = &h
		}
		finalizeSMARTHealth(&dev, true, true)
		return dev, nil
	}

	for _, rawLine := range strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "critical_warning"):
			cw := parseHexOrDecInt(afterColon(line))
			dev.CriticalWarn = &cw
		case strings.HasPrefix(lower, "temperature"):
			t := normalizeNVMeTempC(int(parseLeadingInt64(afterColon(line))))
			dev.TempC = &t
		case strings.HasPrefix(lower, "percentage_used"):
			w := int(parseLeadingInt64(strings.TrimSuffix(strings.TrimSpace(afterColon(line)), "%")))
			dev.WearPct = &w
		case strings.HasPrefix(lower, "media_errors"):
			me := parseLeadingInt64(strings.ReplaceAll(afterColon(line), ",", ""))
			dev.MediaErrors = &me
		case strings.HasPrefix(lower, "power_on_hours"):
			h := parseLeadingInt64(strings.ReplaceAll(afterColon(line), ",", ""))
			dev.PowerOnHours = &h
		}
	}
	finalizeSMARTHealth(&dev, dev.CriticalWarn != nil || dev.WearPct != nil || dev.MediaErrors != nil, true)
	return dev, nil
}

func finalizeSMARTHealth(dev *SMARTDevice, passedKnown bool, passed bool) {
	warnings := make([]string, 0)
	if dev.Reallocated != nil && *dev.Reallocated > 0 {
		warnings = append(warnings, fmt.Sprintf("reallocated sectors: %d", *dev.Reallocated))
	}
	if dev.PendingSectors != nil && *dev.PendingSectors > 0 {
		warnings = append(warnings, fmt.Sprintf("pending sectors: %d", *dev.PendingSectors))
	}
	if dev.Uncorrectable != nil && *dev.Uncorrectable > 0 {
		warnings = append(warnings, fmt.Sprintf("offline uncorrectable sectors: %d", *dev.Uncorrectable))
	}
	if dev.MediaErrors != nil && *dev.MediaErrors > 0 {
		warnings = append(warnings, fmt.Sprintf("media errors: %d", *dev.MediaErrors))
	}
	if dev.WearPct != nil && *dev.WearPct >= nvmeWearWarningThreshold {
		warnings = append(warnings, fmt.Sprintf("wear level: %d%%", *dev.WearPct))
	}
	if len(warnings) > 0 {
		dev.Warnings = warnings
	}

	switch {
	case (passedKnown && !passed) || (dev.CriticalWarn != nil && *dev.CriticalWarn > 0):
		dev.Health = DeviceHealthFailed
	case len(warnings) > 0:
		dev.Health = DeviceHealthWarning
	case passedKnown:
		dev.Health = DeviceHealthPassed
	default:
		dev.Health = DeviceHealthUnknown
	}
}

func normalizeNVMeTempC(v int) int {
	if v > 200 {
		return v - 273
	}
	return v
}

func afterColon(line string) string {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(line[idx+1:])
}

func parseInt64OrZero(s string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func parseOptionalFloat(s string) *float64 {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || trimmed == "-" {
		return nil
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return nil
	}
	return &v
}

func parseLeadingInt64(s string) int64 {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return 0
	}
	token := strings.TrimSuffix(fields[0], "%")
	v, err := strconv.ParseInt(token, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func parseHexOrDecInt(s string) int {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseInt(fields[0], 0, 32)
	if err != nil {
		return 0
	}
	return int(v)
}
