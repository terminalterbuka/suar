// Package network provides pure Go parsers, IP scope classification,
// firewall status extraction, and baseline drift evaluation for agentless
// network exposure & firewall visibility (Suar v2.8.0).
package network

// SchemaVersion identifies the persisted SnapshotPayload JSON schema.
const SchemaVersion = 1

// CapabilityState reports whether a network probe subsystem could run on a host.
type CapabilityState string

const (
	CapabilityAvailable        CapabilityState = "available"
	CapabilityUnsupported      CapabilityState = "unsupported"
	CapabilityPermissionDenied CapabilityState = "permission_denied"
	CapabilityError            CapabilityState = "error"
)

// BindScope classifies the exposure scope of a listening socket bind address.
type BindScope string

const (
	BindScopeWildcard BindScope = "wildcard"
	BindScopePublic   BindScope = "public"
	BindScopePrivate  BindScope = "private"
	BindScopeLoopback BindScope = "loopback"
)

// FirewallBackend identifies the detected Linux host firewall implementation.
type FirewallBackend string

const (
	FirewallBackendUFW       FirewallBackend = "ufw"
	FirewallBackendFirewalld FirewallBackend = "firewalld"
	FirewallBackendNftables  FirewallBackend = "nftables"
	FirewallBackendIptables  FirewallBackend = "iptables"
	FirewallBackendNone      FirewallBackend = "none"
)

// FirewallStatus summarizes whether the detected firewall is actively filtering traffic.
type FirewallStatus string

const (
	FirewallStatusActive           FirewallStatus = "active"
	FirewallStatusInactive         FirewallStatus = "inactive"
	FirewallStatusUnsupported      FirewallStatus = "unsupported"
	FirewallStatusPermissionDenied FirewallStatus = "permission_denied"
	FirewallStatusError            FirewallStatus = "error"
	FirewallStatusUnknown          FirewallStatus = "unknown"
)

// OverallStatus summarizes the combined network exposure and firewall posture of a server.
type OverallStatus string

const (
	StatusUnknown          OverallStatus = "unknown"
	StatusHealthy          OverallStatus = "healthy"
	StatusDrift            OverallStatus = "drift"
	StatusFirewallInactive OverallStatus = "firewall_inactive"
	StatusPermissionDenied OverallStatus = "permission_denied"
	StatusUnsupported      OverallStatus = "unsupported"
	StatusError            OverallStatus = "error"
)

// ListeningSocket represents one parsed TCP or UDP listening socket.
type ListeningSocket struct {
	Protocol       string    `json:"protocol"`
	Address        string    `json:"address"`
	Interface      string    `json:"interface,omitempty"`
	Port           int       `json:"port"`
	Scope          BindScope `json:"scope"`
	Process        string    `json:"process,omitempty"`
	PID            int       `json:"pid,omitempty"`
	SensitiveLabel string    `json:"sensitiveLabel,omitempty"`
	Unacknowledged bool      `json:"unacknowledged"`
}

// FirewallInfo holds the parsed status and metadata of the host firewall.
type FirewallInfo struct {
	Capability      CapabilityState `json:"capability"`
	Backend         FirewallBackend `json:"backend"`
	Status          FirewallStatus  `json:"status"`
	DefaultIncoming string          `json:"defaultIncoming,omitempty"`
	RuleCount       int             `json:"ruleCount"`
	Detail          string          `json:"detail,omitempty"`
}

// BaselineEntry represents one acknowledged (protocol, port) pair.
type BaselineEntry struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Note     string `json:"note,omitempty"`
}

// DriftPort describes a wildcard/public listening port absent from the baseline.
type DriftPort struct {
	Protocol       string    `json:"protocol"`
	Port           int       `json:"port"`
	Scope          BindScope `json:"scope"`
	Address        string    `json:"address"`
	Process        string    `json:"process,omitempty"`
	SensitiveLabel string    `json:"sensitiveLabel,omitempty"`
}

// SnapshotPayload is stored in server_network_snapshots.payload_json.
type SnapshotPayload struct {
	SchemaVersion               int               `json:"schemaVersion"`
	SocketsCapability           CapabilityState   `json:"socketsCapability"`
	ProcessAttributionAvailable bool              `json:"processAttributionAvailable"`
	Sockets                     []ListeningSocket `json:"sockets"`
	DriftPorts                  []DriftPort       `json:"driftPorts"`
	Firewall                    FirewallInfo      `json:"firewall"`
}

// EvaluatedSnapshot holds the computed counters, status, payload, and optional
// auto-captured baseline produced by EvaluateSnapshot.
type EvaluatedSnapshot struct {
	OverallStatus         OverallStatus
	SocketsCapability     CapabilityState
	FirewallCapability    CapabilityState
	FirewallBackend       FirewallBackend
	FirewallStatus        FirewallStatus
	TotalListeningCount   int
	WildcardPortCount     int
	PublicPortCount       int
	PrivatePortCount      int
	LoopbackPortCount     int
	DriftPortCount        int
	SensitiveExposedCount int
	ErrorSummary          string
	Payload               SnapshotPayload
	AutoBaselineToSave    []BaselineEntry
}
