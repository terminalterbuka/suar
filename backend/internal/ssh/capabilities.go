package ssh

import (
	"context"
	"fmt"
	"strings"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/server"
)

// Capability names as stored in the capabilities table.
const (
	CapSystemctl  = "systemctl"
	CapDocker     = "docker"
	CapPodman     = "podman"
	CapJournalctl = "journalctl"
	CapSFTP       = "sftp"
	CapRpmOstree  = "rpm-ostree"
)

// detect runs the read-only detection command set sequentially on one
// connection. Per-command failures are non-fatal: a partial result is
// still useful. All commands are fixed strings; nothing from request
// input is ever executed remotely.
func (m *Manager) detect(ctx context.Context, client *cryptossh.Client) (server.SystemInfo, []server.Capability, error) {
	sys := server.SystemInfo{}
	var caps []server.Capability

	// System identity: uname -s -r -m (kernel, arch) and hostname.
	if out, err := m.runCommand(ctx, client, "uname -s -r -m"); err == nil {
		fields := strings.Fields(out)
		if len(fields) >= 3 {
			sys.Kernel = fields[1]
			sys.Arch = fields[2]
		}
	}
	if out, err := m.runCommand(ctx, client, "hostname"); err == nil {
		sys.Hostname = strings.TrimSpace(out)
	}
	// /etc/os-release PRETTY_NAME is the friendliest OS label; the uname
	// system name is the fallback.
	osName := ""
	if out, err := m.runCommand(ctx, client, "cat /etc/os-release"); err == nil {
		osName = osReleasePrettyName(out)
	}
	if osName == "" {
		if out, err := m.runCommand(ctx, client, "uname -s"); err == nil {
			osName = strings.TrimSpace(out)
		}
	}
	sys.OS = osName

	// Tool availability, one command each, always read-only. A missing
	// tool answers with a non-zero exit and empty stdout.
	for _, c := range []struct {
		name string
		path string
	}{
		{CapSystemctl, "systemctl"}, {CapDocker, "docker"}, {CapPodman, "podman"},
		{CapJournalctl, "journalctl"}, {CapSFTP, "sftp"}, {CapRpmOstree, "rpm-ostree"},
	} {
		out, err := m.runCommand(ctx, client, fmt.Sprintf("command -v %s", c.path))
		caps = append(caps, server.Capability{
			Capability: c.name,
			Available:  err == nil && strings.TrimSpace(out) != "",
		})
	}

	// Versions only where the probe is safe and the tool exists.
	for _, c := range []struct{ name, cmd string }{
		{CapDocker, "docker --version"},
		{CapPodman, "podman --version"},
	} {
		if capAvailable(caps, c.name) {
			if out, err := m.runCommand(ctx, client, c.cmd); err == nil {
				setVersion(caps, c.name, strings.TrimSpace(out))
			}
		}
	}

	return sys, caps, nil
}

// capAvailable reports whether the named capability was detected as
// available.
func capAvailable(caps []server.Capability, name string) bool {
	for _, c := range caps {
		if c.Capability == name {
			return c.Available
		}
	}
	return false
}

// setVersion attaches a version to the named capability.
func setVersion(caps []server.Capability, name, version string) {
	for i := range caps {
		if caps[i].Capability == name {
			caps[i].Version = version
			return
		}
	}
}

// osReleasePrettyName extracts PRETTY_NAME from /etc/os-release content.
func osReleasePrettyName(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := stringsCutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(rest, `"'`)
		}
	}
	return ""
}
