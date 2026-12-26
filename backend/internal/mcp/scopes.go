package mcp

import (
	"fmt"
	"slices"
	"strings"

	"suar/internal/auth"
	"suar/internal/authz"
)

const (
	// ScopeObservabilityRead is the default baseline read-only scope (backward-compatible).
	ScopeObservabilityRead = "observability:read"
	// ScopeLogsRead allows bounded read-only runtime/container/systemd log snapshots.
	ScopeLogsRead = "logs:read"
	// ScopeTriageRun allows executing read-only diagnostics triage runs on in-scope servers.
	ScopeTriageRun = "triage:run"
	// ScopeAlertsManage allows quick alert snoozing/unsnoozing and incident postmortem updates.
	ScopeAlertsManage = "alerts:manage"
	// ScopeMaintenanceManage allows creating, updating, and deleting scheduled maintenance windows.
	ScopeMaintenanceManage = "maintenance:manage"
	// ScopeRunbooksExecute allows executing runbooks explicitly marked mcp_allowed = true.
	ScopeRunbooksExecute = "runbooks:execute"
)

// ScopeDescriptor describes one canonical MCP v2 token scope for UI and status responses.
type ScopeDescriptor struct {
	Scope              string           `json:"scope"`
	Label              string           `json:"label"`
	Description        string           `json:"description"`
	Default            bool             `json:"default"`
	Mutating           bool             `json:"mutating"`
	RequiredPermission authz.Permission `json:"-"`
}

var canonicalScopes = []ScopeDescriptor{
	{
		Scope:              ScopeObservabilityRead,
		Label:              "Observability Read",
		Description:        "Read-only access to fleet inventory, metrics, storage, network exposure, probes, watchlist, uptime SLA, alerts, maintenance windows, forensics, and runbook listings.",
		Default:            true,
		Mutating:           false,
		RequiredPermission: authz.ServersRead,
	},
	{
		Scope:              ScopeLogsRead,
		Label:              "Logs Read",
		Description:        "Read bounded runtime, systemd, Docker, and Podman log snapshots from in-scope servers.",
		Default:            false,
		Mutating:           false,
		RequiredPermission: authz.LogsRead,
	},
	{
		Scope:              ScopeTriageRun,
		Label:              "Run Diagnostics Triage",
		Description:        "Run read-only diagnostic triage checks on in-scope servers.",
		Default:            false,
		Mutating:           false,
		RequiredPermission: authz.MonitoringRefresh,
	},
	{
		Scope:              ScopeAlertsManage,
		Label:              "Manage Alerts & Postmortems",
		Description:        "Snooze or unsnooze alerts and update incident postmortem notes for in-scope targets.",
		Default:            false,
		Mutating:           true,
		RequiredPermission: authz.AlertsManage,
	},
	{
		Scope:              ScopeMaintenanceManage,
		Label:              "Manage Maintenance Windows",
		Description:        "Create, update, and delete scheduled maintenance windows within caller access scope.",
		Default:            false,
		Mutating:           true,
		RequiredPermission: authz.AlertsManage,
	},
	{
		Scope:              ScopeRunbooksExecute,
		Label:              "Execute MCP-Allowed Runbooks",
		Description:        "Execute runbooks explicitly enabled with mcp_allowed = true against in-scope targets.",
		Default:            false,
		Mutating:           true,
		RequiredPermission: authz.RunbooksExecute,
	},
}

var canonicalScopeIndex = func() map[string]ScopeDescriptor {
	m := make(map[string]ScopeDescriptor, len(canonicalScopes))
	for _, sc := range canonicalScopes {
		m[sc.Scope] = sc
	}
	return m
}()

// CanonicalScopes returns a copy of all 6 canonical MCP v2 scope descriptors.
func CanonicalScopes() []ScopeDescriptor {
	out := make([]ScopeDescriptor, len(canonicalScopes))
	copy(out, canonicalScopes)
	return out
}

// IsValidScope reports whether scope is one of the 6 canonical MCP v2 scopes.
func IsValidScope(scope string) bool {
	_, ok := canonicalScopeIndex[strings.ToLower(strings.TrimSpace(scope))]
	return ok
}

// AvailableScopesForRole returns the canonical scopes that role is authorized to hold.
func AvailableScopesForRole(role auth.Role) []ScopeDescriptor {
	out := make([]ScopeDescriptor, 0, len(canonicalScopes))
	for _, sc := range canonicalScopes {
		if authz.HasPermission(role, sc.RequiredPermission) {
			out = append(out, sc)
		}
	}
	return out
}

// NormalizeTokenScopes normalizes a persisted or caller-supplied scope list,
// defaulting empty lists to [ScopeObservabilityRead] for backward compatibility.
func NormalizeTokenScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return []string{ScopeObservabilityRead}
	}
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || slices.Contains(out, s) {
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return []string{ScopeObservabilityRead}
	}
	return out
}

// TokenHasScope reports whether the token's granted scopes include requiredScope.
func TokenHasScope(tokenScopes []string, requiredScope string) bool {
	req := strings.ToLower(strings.TrimSpace(requiredScope))
	if req == "" {
		return false
	}
	effective := NormalizeTokenScopes(tokenScopes)
	return slices.Contains(effective, req)
}

// ValidateRequestedScopes validates requested token scopes against the 6 allowed
// scopes and the token creator's underlying RBAC role. Empty input defaults to
// [ScopeObservabilityRead].
func ValidateRequestedScopes(role auth.Role, requested []string) ([]string, error) {
	if len(requested) == 0 {
		if !authz.HasPermission(role, authz.ServersRead) {
			return nil, fmt.Errorf("%w: role %q cannot request scope %q", ErrForbidden, role, ScopeObservabilityRead)
		}
		return []string{ScopeObservabilityRead}, nil
	}

	seen := make(map[string]struct{}, len(requested))
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			return nil, fmt.Errorf("%w: empty scope value", ErrInvalidInput)
		}
		desc, ok := canonicalScopeIndex[s]
		if !ok {
			return nil, fmt.Errorf("%w: unknown mcp scope %q", ErrInvalidInput, raw)
		}
		if !authz.HasPermission(role, desc.RequiredPermission) {
			return nil, fmt.Errorf("%w: role %q cannot grant scope %q", ErrForbidden, role, desc.Scope)
		}
		if _, dup := seen[desc.Scope]; dup {
			continue
		}
		seen[desc.Scope] = struct{}{}
		out = append(out, desc.Scope)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one scope is required", ErrInvalidInput)
	}
	return out, nil
}
