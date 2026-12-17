package monitoring

import (
	"fmt"
	"strings"
)

// CollectorName is an internal identifier. Values never come from HTTP input.
type CollectorName string

const (
	CollectorUptime       CollectorName = "uptime"
	CollectorCPU          CollectorName = "cpu"
	CollectorMemory       CollectorName = "memory"
	CollectorLoad         CollectorName = "load"
	CollectorDisk         CollectorName = "disk"
	CollectorOSRelease    CollectorName = "os_release"
	CollectorUname        CollectorName = "uname"
	CollectorHostname     CollectorName = "hostname"
	CollectorCapabilities CollectorName = "capabilities"
	CollectorUpdates      CollectorName = "updates"
	CollectorPower        CollectorName = "power"
	CollectorNetwork      CollectorName = "network"
	CollectorTemperature  CollectorName = "temperature"
)

// AllCollectors is the canonical execution order.
var AllCollectors = []CollectorName{
	CollectorUptime, CollectorCPU, CollectorMemory, CollectorLoad,
	CollectorDisk, CollectorOSRelease, CollectorUname, CollectorHostname,
	CollectorCapabilities, CollectorUpdates, CollectorPower, CollectorNetwork,
	CollectorTemperature,
}

// RoutineCollectors are all collectors except capabilities.
var RoutineCollectors = []CollectorName{
	CollectorUptime, CollectorCPU, CollectorMemory, CollectorLoad,
	CollectorDisk, CollectorOSRelease, CollectorUname, CollectorHostname,
	CollectorPower, CollectorNetwork, CollectorTemperature,
}

// RequiredCollectors are the collectors whose state drives the error summary.
// hostname and capabilities are optional.
var RequiredCollectors = []CollectorName{
	CollectorUptime, CollectorCPU, CollectorMemory, CollectorLoad,
	CollectorDisk, CollectorOSRelease, CollectorUname,
}

// FixedCommand is built only from compile-time constants.
type FixedCommand struct {
	Executable string
	Args       []string
}

var fixedCommands = map[CollectorName]FixedCommand{
	CollectorUptime:    {"cat", []string{"/proc/uptime"}},
	CollectorCPU:       {"cat", []string{"/proc/stat"}},
	CollectorMemory:    {"cat", []string{"/proc/meminfo"}},
	CollectorLoad:      {"cat", []string{"/proc/loadavg"}},
	CollectorDisk:      {"df", []string{"-PTk"}},
	CollectorOSRelease: {"cat", []string{"/etc/os-release"}},
	CollectorUname:     {"uname", []string{"-s", "-r", "-m"}},
	CollectorHostname:  {"cat", []string{"/proc/sys/kernel/hostname"}},
}

var (
	networkRouteCommand = FixedCommand{Executable: "cat", Args: []string{"/proc/net/route"}}
	networkDevCommand   = FixedCommand{Executable: "cat", Args: []string{"/proc/net/dev"}}
)

// Capability names mirror the agreed allowlist in internal/server.
var capabilityNames = []string{"systemctl", "docker", "podman", "journalctl", "sftp", "rpm-ostree"}

func init() {
	// Programmer-error guard: fixed commands must never contain shell
	// metacharacters. This is validated at init, not per request.
	for name, cmd := range fixedCommands {
		if err := validateCommand(cmd); err != nil {
			panic(fmt.Sprintf("monitoring: invalid fixed command %q: %v", name, err))
		}
	}
	for name, cmd := range map[string]FixedCommand{"network_route": networkRouteCommand, "network_dev": networkDevCommand} {
		if err := validateCommand(cmd); err != nil {
			panic(fmt.Sprintf("monitoring: invalid network command %q: %v", name, err))
		}
	}
	for _, name := range capabilityNames {
		if err := validateToken(name); err != nil {
			panic(fmt.Sprintf("monitoring: invalid capability %q: %v", name, err))
		}
	}
}

func validateCommand(cmd FixedCommand) error {
	if err := validateToken(cmd.Executable); err != nil {
		return err
	}
	for _, arg := range cmd.Args {
		if err := validateToken(arg); err != nil {
			return err
		}
	}
	return nil
}

func validateToken(s string) error {
	if s == "" {
		return fmt.Errorf("empty token")
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || strings.ContainsRune("_./:=+-", r)
		if !ok {
			return fmt.Errorf("unsafe character %q", r)
		}
	}
	return nil
}

// validateSelection rejects unknown and duplicate names and returns the
// canonical order, independent of caller order.
func validateSelection(selected []CollectorName) ([]CollectorName, error) {
	seen := make(map[CollectorName]struct{}, len(selected))
	want := make(map[CollectorName]struct{}, len(selected))
	valid := make(map[CollectorName]struct{}, len(AllCollectors))
	for _, name := range AllCollectors {
		valid[name] = struct{}{}
	}
	for _, name := range selected {
		if _, ok := valid[name]; !ok {
			return nil, fmt.Errorf("unknown collector %q", name)
		}
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("duplicate collector %q", name)
		}
		seen[name] = struct{}{}
		want[name] = struct{}{}
	}
	out := make([]CollectorName, 0, len(want))
	for _, name := range AllCollectors {
		if _, ok := want[name]; ok {
			out = append(out, name)
		}
	}
	return out, nil
}
