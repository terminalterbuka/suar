package triage

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const cmdFailedServices = `sh -c 'command -v systemctl >/dev/null 2>&1 || exit 127; systemctl --failed --no-legend --plain 2>&1'`

// FailedUnit describes one failed systemd unit.
type FailedUnit struct {
	Unit        string `json:"unit"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

// FailedServicesCheck inspects systemd for failed units without requiring root.
type FailedServicesCheck struct{}

// NewFailedServicesCheck returns a Check inspecting failed systemd units.
func NewFailedServicesCheck() *FailedServicesCheck {
	return &FailedServicesCheck{}
}

func (c *FailedServicesCheck) Descriptor() CheckDescriptor {
	return CheckDescriptor{
		ID:          CheckFailedServices,
		Label:       "Failed Systemd Services",
		Description: "Checks systemd for failed service units.",
	}
}

func (c *FailedServicesCheck) Run(ctx context.Context, runner CommandRunner, input CheckInput) (CheckResult, error) {
	started := time.Now()
	windowHours := clampWindowHours(input.WindowHours)

	res, err := runner.Run(ctx, cmdFailedServices, defaultCommandTimeout, defaultCommandMaxByte)
	if err != nil {
		return CheckResult{}, err
	}

	combined := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if res.ExitCode == 127 || isNonSystemdHost(combined) {
		return CheckResult{
			CheckID:       CheckFailedServices,
			Label:         c.Descriptor().Label,
			Status:        StatusClean,
			Summary:       "systemd not available on host",
			Details:       map[string]any{"supported": false, "reason": "systemd not available on host"},
			FindingsCount: 0,
			WindowHours:   windowHours,
			DurationMS:    time.Since(started).Milliseconds(),
		}, nil
	}

	if res.ExitCode != 0 && isPermissionDenied(combined) {
		return CheckResult{
			CheckID:     CheckFailedServices,
			Label:       c.Descriptor().Label,
			Status:      StatusRestricted,
			Summary:     "Systemd unit status inspection restricted by host permissions",
			Hint:        "Ensure the SSH monitoring user is permitted to run `systemctl --failed`.",
			Details:     map[string]any{"supported": true, "restricted": true},
			WindowHours: windowHours,
			DurationMS:  time.Since(started).Milliseconds(),
		}, nil
	}

	units := parseFailedUnits(res.Stdout)
	status := StatusClean
	summary := "No failed systemd units detected"
	switch {
	case len(units) >= 3:
		status = StatusCritical
		summary = fmt.Sprintf("%d failed systemd units detected", len(units))
	case len(units) >= 1:
		status = StatusWarning
		summary = fmt.Sprintf("%d failed systemd unit(s) detected", len(units))
	}

	return CheckResult{
		CheckID: CheckFailedServices,
		Label:   c.Descriptor().Label,
		Status:  status,
		Summary: summary,
		Details: map[string]any{
			"supported":   true,
			"failedCount": len(units),
			"units":       units,
			"truncated":   res.Truncated,
		},
		FindingsCount: len(units),
		WindowHours:   windowHours,
		DurationMS:    time.Since(started).Milliseconds(),
	}, nil
}

func isNonSystemdHost(output string) bool {
	lower := strings.ToLower(output)
	for _, marker := range []string{
		"system has not been booted with systemd",
		"not been booted with systemd",
		"failed to connect to bus",
		"systemctl: not found",
		"command not found",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isPermissionDenied(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "operation not permitted")
}

func parseFailedUnits(raw string) []FailedUnit {
	units := []FailedUnit{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimLeft(trimmed, "●×*")
		trimmed = strings.TrimSpace(trimmed)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasSuffix(lower, "loaded units listed.") || strings.HasPrefix(lower, "to show all installed") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 {
			continue
		}
		if strings.ToLower(fields[2]) != "failed" {
			continue
		}
		units = append(units, FailedUnit{
			Unit:        fields[0],
			Load:        fields[1],
			Active:      fields[2],
			Sub:         fields[3],
			Description: strings.Join(fields[4:], " "),
		})
	}
	return units
}
