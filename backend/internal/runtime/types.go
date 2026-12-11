// Package runtime implements bounded, agentless systemd and container runtime
// inspection, lifecycle actions, and container log snapshots over SSH.
package runtime

import (
	"errors"
	"time"
)

var (
	// ErrInvalidInput indicates a malformed unit name, container reference,
	// runtime, action, or log tail count.
	ErrInvalidInput = errors.New("invalid runtime input")

	// ErrAuditFailed indicates the mandatory audit record for a runtime control
	// action could not be persisted (fail-closed).
	ErrAuditFailed = errors.New("runtime audit logging failed")

	// ErrActionFailed indicates a remote runtime command exited non-zero or
	// without an exit status.
	ErrActionFailed = errors.New("runtime action failed")
)

// ActionError carries sanitized remote failure context while unwrapping to
// ErrActionFailed.
type ActionError struct {
	Message string
}

func (e *ActionError) Error() string {
	if e.Message == "" {
		return ErrActionFailed.Error()
	}
	return e.Message
}

func (e *ActionError) Unwrap() error { return ErrActionFailed }

// Overview is the combined systemd service and container inventory snapshot
// for one managed server.
type Overview struct {
	ServerID    int64              `json:"serverId"`
	CollectedAt time.Time          `json:"collectedAt"`
	Systemd     SystemdOverview    `json:"systemd"`
	Containers  ContainersOverview `json:"containers"`
}

// SystemdOverview describes systemd service units on the target host.
type SystemdOverview struct {
	Available bool          `json:"available"`
	Services  []ServiceInfo `json:"services"`
	Truncated bool          `json:"truncated"`
	Error     string        `json:"error,omitempty"`
}

// ServiceInfo describes one systemd service unit.
type ServiceInfo struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"loadState"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
	Description string `json:"description"`
}

// ContainersOverview describes discovered container runtimes and containers.
type ContainersOverview struct {
	Runtimes  []string        `json:"runtimes"`
	Items     []ContainerInfo `json:"items"`
	Truncated bool            `json:"truncated"`
	Error     string          `json:"error,omitempty"`
}

// ContainerInfo describes one container reported by docker or podman.
type ContainerInfo struct {
	ID        string `json:"id"`
	ShortID   string `json:"shortId"`
	Name      string `json:"name"`
	Image     string `json:"image"`
	Runtime   string `json:"runtime"`
	State     string `json:"state"`
	Status    string `json:"status"`
	Ports     string `json:"ports"`
	CreatedAt string `json:"createdAt"`
}

// ServiceActionRequest requests a lifecycle action on a systemd service unit.
type ServiceActionRequest struct {
	Unit   string `json:"unit"`
	Action string `json:"action"`
}

// ServiceActionResult reports the outcome of a systemd service action.
type ServiceActionResult struct {
	Unit   string `json:"unit"`
	Action string `json:"action"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

// ContainerActionRequest requests a lifecycle action on a container.
type ContainerActionRequest struct {
	Runtime   string `json:"runtime"`
	Container string `json:"container"`
	Action    string `json:"action"`
}

// ContainerActionResult reports the outcome of a container lifecycle action.
type ContainerActionResult struct {
	Runtime   string `json:"runtime"`
	Container string `json:"container"`
	Action    string `json:"action"`
	OK        bool   `json:"ok"`
	Output    string `json:"output"`
}

// ContainerLogsResult holds bounded log lines from a single container.
type ContainerLogsResult struct {
	Runtime   string   `json:"runtime"`
	Container string   `json:"container"`
	Tail      int      `json:"tail"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated"`
}
