package mcp

import (
	"slices"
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

// ToolDefinition describes one read-only MCP tool.
type ToolDefinition struct {
	Name               string           `json:"name"`
	Description        string           `json:"description"`
	InputSchema        map[string]any   `json:"inputSchema"`
	Annotations        ToolAnnotations  `json:"annotations"`
	RequiredPermission authz.Permission `json:"-"`
}

var readOnlyAnnotations = ToolAnnotations{
	ReadOnlyHint:    true,
	DestructiveHint: false,
	IdempotentHint:  true,
	OpenWorldHint:   false,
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
}

var canonicalToolIndex = func() map[string]ToolDefinition {
	m := make(map[string]ToolDefinition, len(canonicalTools))
	for _, t := range canonicalTools {
		m[t.Name] = t
	}
	return m
}()

// CanonicalTools returns a copy of the canonical read-only tool definitions.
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
// by global config, user role RBAC, and optional token allowlist.
func FilterAvailableTools(role auth.Role, disabledTools map[string]struct{}, tokenAllowed []string) []ToolDefinition {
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

func isCanonicalTool(name string) bool {
	return slices.Contains(CanonicalToolNames(), name)
}
