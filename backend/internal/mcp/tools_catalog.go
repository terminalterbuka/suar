package mcp

import (
	"strings"

	"suar/internal/auth"
	"suar/internal/authz"
)

// ToolAnnotations carries standard MCP safety hints for clients.
type ToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

// ToolDefinition describes one MCP tool with its safety hints and required scope/permission.
type ToolDefinition struct {
	Name               string           `json:"name"`
	Description        string           `json:"description"`
	InputSchema        map[string]any   `json:"inputSchema"`
	Annotations        ToolAnnotations  `json:"annotations"`
	RequiredScope      string           `json:"-"`
	RequiredPermission authz.Permission `json:"-"`
}

var readOnlyAnnotations = ToolAnnotations{
	ReadOnlyHint:    true,
	DestructiveHint: false,
	IdempotentHint:  true,
	OpenWorldHint:   false,
}

var mutatingAnnotations = ToolAnnotations{
	ReadOnlyHint:    false,
	DestructiveHint: false,
	IdempotentHint:  false,
	OpenWorldHint:   false,
}

var destructiveAnnotations = ToolAnnotations{
	ReadOnlyHint:    false,
	DestructiveHint: true,
	IdempotentHint:  false,
	OpenWorldHint:   false,
}

var serverIDProperty = map[string]any{
	"description": "Target server ID (positive integer or numeric string).",
	"oneOf": []map[string]any{
		{"type": "integer", "minimum": 1},
		{"type": "string", "pattern": "^[0-9]+$"},
	},
}

var canonicalTools = []ToolDefinition{
	{
		Name:               "list_servers",
		Description:        "List servers visible to your account from the inventory cache with health, OS, and group/tag metadata (read-only).",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"group": map[string]any{
					"type":        "string",
					"description": "Optional group name or numeric group ID filter.",
					"maxLength":   128,
				},
				"status": map[string]any{
					"type":        "string",
					"description": "Optional monitoring operational status filter.",
					"enum":        []string{"online", "degraded", "offline", "unknown"},
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of servers to return (1..100, default 50).",
					"minimum":     1,
					"maximum":     100,
				},
			},
		},
	},
	{
		Name:               "get_server_overview",
		Description:        "Get detailed read-only inventory, monitoring snapshot, OS update counts, and power summary (Watt/kWh) for one server.",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": map[string]any{
					"description": "Target server ID (positive integer or numeric string).",
					"oneOf": []map[string]any{
						{"type": "integer", "minimum": 1},
						{"type": "string", "pattern": "^[0-9]+$"},
					},
				},
			},
		},
	},
	{
		Name:               "get_server_metrics_history",
		Description:        "Get downsampled historical CPU, memory, disk, load, latency, and power (Watt) time-series samples for a server (up to ~120 points).",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": map[string]any{
					"description": "Target server ID (positive integer or numeric string).",
					"oneOf": []map[string]any{
						{"type": "integer", "minimum": 1},
						{"type": "string", "pattern": "^[0-9]+$"},
					},
				},
				"range": map[string]any{
					"type":        "string",
					"description": "Lookback window (default 24h).",
					"enum":        []string{"1h", "6h", "24h", "7d"},
				},
			},
		},
	},
	{
		Name:               "get_power_telemetry",
		Description:        "Get read-only power draw (Watt) and accumulated energy (kWh) telemetry with sensor source and is_estimated indicator.",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"server_id": map[string]any{
					"description": "Optional server ID to inspect a single server; omit for scoped fleet power/energy summary.",
					"oneOf": []map[string]any{
						{"type": "integer", "minimum": 1},
						{"type": "string", "pattern": "^[0-9]+$"},
					},
				},
				"range": map[string]any{
					"type":        "string",
					"description": "Energy integration window (default 24h).",
					"enum":        []string{"1h", "24h", "7d", "30d"},
				},
			},
		},
	},
	{
		Name:               "get_os_updates",
		Description:        "Get cached OS package update counts, security update counts, and reboot-required flags without contacting target hosts.",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"server_id": map[string]any{
					"description": "Optional server ID filter.",
					"oneOf": []map[string]any{
						{"type": "integer", "minimum": 1},
						{"type": "string", "pattern": "^[0-9]+$"},
					},
				},
				"only_actionable": map[string]any{
					"type":        "boolean",
					"description": "When true, return only servers with pending updates, security updates, or reboot required.",
				},
			},
		},
	},
	{
		Name:               "list_tls_certificates",
		Description:        "List monitored TLS certificate metadata, expiry status, and days remaining (no private keys or PEM bodies).",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"expiring_within_days": map[string]any{
					"type":        "integer",
					"description": "Filter certificates with days_remaining <= this threshold (0..3650).",
					"minimum":     0,
					"maximum":     3650,
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of certificates to return (1..100, default 50).",
					"minimum":     1,
					"maximum":     100,
				},
			},
		},
	},
	{
		Name:               "list_audit_events",
		Description:        "List recent Suar audit trail metadata entries (requires audit.read permission).",
		RequiredPermission: authz.AuditRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"action": map[string]any{
					"type":        "string",
					"description": "Optional exact action (e.g. mcp.tool.call) or category prefix (e.g. mcp).",
					"maxLength":   128,
				},
				"source": map[string]any{
					"type":        "string",
					"description": "Optional audit origin filter.",
					"enum":        []string{"web", "mcp"},
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of audit events to return (1..50, default 25).",
					"minimum":     1,
					"maximum":     50,
				},
			},
		},
	},
	TriageSummaryToolDefinition(),
	// --- MCP v2 observability:read tools (v2.x + v3.0.0) ---
	{
		Name:               "get_storage_health",
		Description:        "Get cached ZFS, mdadm RAID, and SMART/NVMe storage health snapshot for an in-scope server (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": serverIDProperty,
			},
		},
	},
	{
		Name:               "get_network_exposure",
		Description:        "Get cached listening ports, firewall posture, and baseline drift snapshot for an in-scope server (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": serverIDProperty,
			},
		},
	},
	{
		Name:               "list_probes",
		Description:        "List active HTTP/HTTPS/TLS/TCP endpoint probes and their latest status and TLS expiry (scoped, read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"server_id": serverIDProperty,
				"status": map[string]any{
					"type": "string",
					"enum": []string{"up", "degraded", "down", "unknown"},
				},
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
			},
		},
	},
	{
		Name:               "get_watchlist",
		Description:        "Get service and container watchlist statuses for an in-scope server (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": serverIDProperty,
			},
		},
	},
	{
		Name:               "get_uptime_sla",
		Description:        "Get disk inode posture and 24h/7d/30d Uptime SLA metrics (including maintenance_excluded_seconds) for an in-scope server (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": serverIDProperty,
				"days":      map[string]any{"type": "integer", "minimum": 1, "maximum": 90},
			},
		},
	},
	{
		Name:               "list_alerts_and_incidents",
		Description:        "List currently firing alerts, recorded incident events, active snoozes, and recent scoped notifications (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.AlertsRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"server_id": serverIDProperty,
				"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
			},
		},
	},
	{
		Name:               "list_maintenance_windows",
		Description:        "List scheduled and currently active maintenance windows visible to your scope (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.AlertsRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"active_only": map[string]any{"type": "boolean"},
			},
		},
	},
	{
		Name:               "get_incident_forensics",
		Description:        "Get the auto-forensics snapshot and incident postmortem for an in-scope alert event ID (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.AlertsRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"event_id"},
			"properties": map[string]any{
				"event_id": map[string]any{"type": "integer", "minimum": 1},
			},
		},
	},
	{
		Name:               "list_runbooks",
		Description:        "List available fleet runbooks including their mcp_allowed execution eligibility flag (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.RunbooksRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"mcp_allowed_only": map[string]any{"type": "boolean"},
			},
		},
	},
	{
		Name:               "list_runbook_executions",
		Description:        "List recent fleet runbook execution history visible to your scope (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.RunbooksRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"runbook_id": map[string]any{"type": "integer", "minimum": 1},
				"limit":      map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
			},
		},
	},
	// --- MCP v2 opt-in scoped tools ---
	{
		Name:               "get_runtime_logs",
		Description:        "Fetch bounded read-only systemd, Docker, Podman, or log-file snapshot from an in-scope server (requires logs:read scope).",
		RequiredScope:      ScopeLogsRead,
		RequiredPermission: authz.LogsRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id", "source"},
			"properties": map[string]any{
				"server_id": serverIDProperty,
				"source":    map[string]any{"type": "string", "enum": []string{"journald", "docker", "podman", "file"}},
				"target":    map[string]any{"type": "string", "maxLength": 256},
				"lines":     map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			},
		},
	},
	{
		Name:               "run_server_triage",
		Description:        "Execute Suar's read-only diagnostic triage checks on an in-scope server (requires triage:run scope).",
		RequiredScope:      ScopeTriageRun,
		RequiredPermission: authz.MonitoringRefresh,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id":    serverIDProperty,
				"window_hours": map[string]any{"type": "integer", "minimum": 1, "maximum": 168},
				"checks": map[string]any{
					"type":  "array",
					"items": map[string]any{"type": "string"},
				},
			},
		},
	},
	{
		Name:               "snooze_alert",
		Description:        "Create a temporary alert snooze for an in-scope server or group (requires alerts:manage scope).",
		RequiredScope:      ScopeAlertsManage,
		RequiredPermission: authz.AlertsManage,
		Annotations:        mutatingAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"scope_type", "target_id", "duration_minutes"},
			"properties": map[string]any{
				"scope_type":       map[string]any{"type": "string", "enum": []string{"server", "group"}},
				"target_id":        map[string]any{"type": "integer", "minimum": 1},
				"duration_minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 10080},
				"reason":           map[string]any{"type": "string", "maxLength": 240},
			},
		},
	},
	{
		Name:               "unsnooze_alert",
		Description:        "Clear an active alert snooze by ID within caller scope (requires alerts:manage scope).",
		RequiredScope:      ScopeAlertsManage,
		RequiredPermission: authz.AlertsManage,
		Annotations:        mutatingAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"snooze_id"},
			"properties": map[string]any{
				"snooze_id": map[string]any{"type": "integer", "minimum": 1},
			},
		},
	},
	{
		Name:               "update_incident_postmortem",
		Description:        "Create or update the incident postmortem for an in-scope alert event ID (requires alerts:manage scope).",
		RequiredScope:      ScopeAlertsManage,
		RequiredPermission: authz.AlertsManage,
		Annotations:        mutatingAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"event_id"},
			"properties": map[string]any{
				"event_id":    map[string]any{"type": "integer", "minimum": 1},
				"status":      map[string]any{"type": "string", "enum": []string{"draft", "final"}},
				"summary":     map[string]any{"type": "string", "maxLength": 8192},
				"root_cause":  map[string]any{"type": "string", "maxLength": 8192},
				"impact":      map[string]any{"type": "string", "maxLength": 8192},
				"remediation": map[string]any{"type": "string", "maxLength": 8192},
				"notes":       map[string]any{"type": "string", "maxLength": 16384},
			},
		},
	},
	{
		Name:               "create_maintenance_window",
		Description:        "Create a scheduled one-time or recurring maintenance window within caller scope (requires maintenance:manage scope).",
		RequiredScope:      ScopeMaintenanceManage,
		RequiredPermission: authz.AlertsManage,
		Annotations:        mutatingAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"name", "schedule_type", "target_type"},
			"properties": map[string]any{
				"name":             map[string]any{"type": "string", "maxLength": 120},
				"description":      map[string]any{"type": "string", "maxLength": 1000},
				"enabled":          map[string]any{"type": "boolean"},
				"schedule_type":    map[string]any{"type": "string", "enum": []string{"one_time", "recurring"}},
				"starts_at":        map[string]any{"type": "string"},
				"ends_at":          map[string]any{"type": "string"},
				"cron_expr":        map[string]any{"type": "string"},
				"duration_minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 10080},
				"timezone":         map[string]any{"type": "string"},
				"target_type":      map[string]any{"type": "string", "enum": []string{"all", "group", "tag", "server"}},
				"target_id":        map[string]any{"type": "integer", "minimum": 1},
				"suppress_alerts":  map[string]any{"type": "boolean"},
				"exclude_from_sla": map[string]any{"type": "boolean"},
			},
		},
	},
	{
		Name:               "update_maintenance_window",
		Description:        "Update an existing scheduled maintenance window within caller scope (requires maintenance:manage scope).",
		RequiredScope:      ScopeMaintenanceManage,
		RequiredPermission: authz.AlertsManage,
		Annotations:        mutatingAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"window_id", "name", "schedule_type", "target_type"},
			"properties": map[string]any{
				"window_id":        map[string]any{"type": "integer", "minimum": 1},
				"name":             map[string]any{"type": "string", "maxLength": 120},
				"description":      map[string]any{"type": "string", "maxLength": 1000},
				"enabled":          map[string]any{"type": "boolean"},
				"schedule_type":    map[string]any{"type": "string", "enum": []string{"one_time", "recurring"}},
				"starts_at":        map[string]any{"type": "string"},
				"ends_at":          map[string]any{"type": "string"},
				"cron_expr":        map[string]any{"type": "string"},
				"duration_minutes": map[string]any{"type": "integer", "minimum": 1, "maximum": 10080},
				"timezone":         map[string]any{"type": "string"},
				"target_type":      map[string]any{"type": "string", "enum": []string{"all", "group", "tag", "server"}},
				"target_id":        map[string]any{"type": "integer", "minimum": 1},
				"suppress_alerts":  map[string]any{"type": "boolean"},
				"exclude_from_sla": map[string]any{"type": "boolean"},
			},
		},
	},
	{
		Name:               "delete_maintenance_window",
		Description:        "Delete a scheduled maintenance window within caller scope (requires maintenance:manage scope).",
		RequiredScope:      ScopeMaintenanceManage,
		RequiredPermission: authz.AlertsManage,
		Annotations:        destructiveAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"window_id"},
			"properties": map[string]any{
				"window_id": map[string]any{"type": "integer", "minimum": 1},
			},
		},
	},
	{
		Name:               "execute_runbook",
		Description:        "Execute an existing runbook marked mcp_allowed = true against an in-scope target (requires runbooks:execute scope; no inline script overrides).",
		RequiredScope:      ScopeRunbooksExecute,
		RequiredPermission: authz.RunbooksExecute,
		Annotations:        mutatingAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"runbook_id"},
			"properties": map[string]any{
				"runbook_id": map[string]any{"type": "integer", "minimum": 1},
				"scope_type": map[string]any{"type": "string", "enum": []string{"all", "group", "tag", "server", "custom"}},
				"scope_id":   map[string]any{"type": "integer", "minimum": 1},
				"server_ids": map[string]any{
					"type":  "array",
					"items": map[string]any{"type": "integer", "minimum": 1},
				},
				"parameters": map[string]any{
					"type":                 "object",
					"additionalProperties": map[string]any{"type": "string"},
				},
			},
		},
	},
	{
		Name:               "get_approval_status",
		Description:        "Check the approval status and execution outcome of an approval request submitted by this MCP token (read-only).",
		RequiredScope:      ScopeObservabilityRead,
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"request_id"},
			"properties": map[string]any{
				"request_id": map[string]any{"type": "integer", "minimum": 1},
			},
		},
	},
}

var canonicalToolIndex = func() map[string]ToolDefinition {
	m := make(map[string]ToolDefinition, len(canonicalTools))
	for i := range canonicalTools {
		if canonicalTools[i].RequiredScope == "" {
			canonicalTools[i].RequiredScope = ScopeObservabilityRead
		}
		m[canonicalTools[i].Name] = canonicalTools[i]
	}
	return m
}()

// CanonicalTools returns a copy of the canonical MCP v2 tool definitions.
func CanonicalTools() []ToolDefinition {
	out := make([]ToolDefinition, len(canonicalTools))
	copy(out, canonicalTools)
	return out
}

// LookupTool finds a canonical tool definition by normalized name.
func LookupTool(name string) (ToolDefinition, bool) {
	def, ok := canonicalToolIndex[strings.ToLower(strings.TrimSpace(name))]
	return def, ok
}

// FilterAvailableTools returns the ordered subset of canonical tools permitted
// by global config, user role RBAC, token scopes, and optional token tool allowlist.
func FilterAvailableTools(role auth.Role, disabledTools map[string]struct{}, tokenScopes []string, tokenAllowed []string) []ToolDefinition {
	var tokenSet map[string]struct{}
	if len(tokenAllowed) > 0 {
		tokenSet = make(map[string]struct{}, len(tokenAllowed))
		for _, name := range tokenAllowed {
			tokenSet[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
		}
	}
	out := make([]ToolDefinition, 0, len(canonicalTools))
	for _, tool := range canonicalTools {
		if _, disabled := disabledTools[tool.Name]; disabled {
			continue
		}
		if !authz.HasPermission(role, tool.RequiredPermission) {
			continue
		}
		if !TokenHasScope(tokenScopes, tool.RequiredScope) {
			continue
		}
		if tokenSet != nil {
			if _, ok := tokenSet[tool.Name]; !ok {
				continue
			}
		}
		out = append(out, tool)
	}
	return out
}

// CanonicalToolNames returns the ordered slice of all canonical tool names.
func CanonicalToolNames() []string {
	names := make([]string, len(canonicalTools))
	for i, tool := range canonicalTools {
		names[i] = tool.Name
	}
	return names
}
