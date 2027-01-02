// Package mcp implements Suar's Model Context Protocol (MCP) v2 server:
// token lifecycle with granular least-privilege scopes, dual RBAC + AccessScope
// enforcement, rate limiting, and fail-closed audit logging (source="mcp").
// It never imports ssh or vault packages directly.
package mcp

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"suar/internal/alerts"
	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/forensics"
	"suar/internal/logs"
	"suar/internal/maintenance"
	"suar/internal/runbooks"
	"suar/internal/server"
	"suar/internal/triage"
)

const (
	// TokenPrefix identifies Suar MCP bearer tokens.
	TokenPrefix = "suar_mcp_"
	// tokenRandomBytes provides 256 bits of entropy via crypto/rand.
	tokenRandomBytes = 32
	// storedPrefixLen is the non-secret prefix persisted for display/audit.
	storedPrefixLen = 16

	MinTokenNameRunes = 1
	MaxTokenNameRunes = 80
	MinExpiresInDays  = 1
	MaxExpiresInDays  = 365
)

var (
	ErrMCPDisabled      = errors.New("mcp server is disabled")
	ErrInvalidInput     = errors.New("invalid mcp input")
	ErrTokenNotFound    = errors.New("mcp token not found")
	ErrUnauthorized     = errors.New("invalid or expired mcp token")
	ErrForbidden        = errors.New("insufficient mcp permissions")
	ErrNotFound         = errors.New("resource not found")
	ErrAuditUnavailable = errors.New("audit logging unavailable")
	ErrVaultUnavailable = errors.New("credential encryption key not available")
)

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// LogsProvider fetches bounded read-only log snapshots from target servers.
type LogsProvider interface {
	GetSnapshot(ctx context.Context, userID, serverID int64, req logs.SnapshotRequest) (logs.SnapshotResult, error)
}

// TriageProvider executes read-only diagnostic triage runs on target servers.
type TriageProvider interface {
	RunServerTriage(ctx context.Context, actorID *int64, serverID int64, triggerSource string, scheduleID *int64, req triage.RunServerRequest) (triage.TriageRun, error)
}

// SnoozeProvider manages quick alert snoozes.
type SnoozeProvider interface {
	CreateSnooze(ctx context.Context, in alerts.CreateSnoozeInput) (alerts.AlertSnooze, error)
	GetSnooze(ctx context.Context, id int64) (alerts.AlertSnooze, error)
	ClearSnooze(ctx context.Context, id int64, clearedBy *int64) (alerts.AlertSnooze, error)
}

// MaintenanceProvider manages scheduled maintenance windows.
type MaintenanceProvider interface {
	List(ctx context.Context) ([]maintenance.WindowView, error)
	Get(ctx context.Context, id int64) (maintenance.WindowView, error)
	Create(ctx context.Context, actorID *int64, in maintenance.UpsertInput) (maintenance.WindowView, error)
	Update(ctx context.Context, actorID *int64, id int64, in maintenance.UpsertInput) (maintenance.WindowView, error)
	Delete(ctx context.Context, actorID *int64, id int64) error
}

// ForensicsProvider reads forensic snapshots and manages incident postmortems.
type ForensicsProvider interface {
	GetEvent(ctx context.Context, eventID int64) (forensics.AlertEvent, error)
	GetSnapshotByEventID(ctx context.Context, eventID int64) (forensics.Snapshot, error)
	GetPostmortemByEventID(ctx context.Context, eventID int64) (forensics.Postmortem, error)
	UpsertPostmortem(ctx context.Context, eventID, serverID int64, actorID *int64, in forensics.UpsertPostmortemInput) (forensics.Postmortem, error)
}

// RunbooksProvider reads and executes existing runbooks.
type RunbooksProvider interface {
	Get(ctx context.Context, id int64) (runbooks.Runbook, error)
	Execute(ctx context.Context, actor runbooks.Actor, runbookID int64, req runbooks.ExecuteRequest) (runbooks.RunDetail, error)
}

// UptimeProvider computes server Uptime SLA (24h/7d/30d) with maintenance exclusions.
type UptimeProvider interface {
	GetServerUptime(ctx context.Context, serverID int64, days, limit int) (server.UptimeSummary, error)
}

// Options configures the MCP v2 service.
type Options struct {
	DB            *sql.DB
	AuthStore     *auth.Store
	Audit         auditWriter
	Enabled       bool
	RateLimitRPM  int
	DisabledTools []string
	Clock         func() time.Time

	Logs        LogsProvider
	Triage      TriageProvider
	Snoozes     SnoozeProvider
	Maintenance MaintenanceProvider
	Forensics   ForensicsProvider
	Runbooks    RunbooksProvider
	Uptime      UptimeProvider
	Approvals   *approvals.Store
	Cipher      approvals.PayloadCipher
	// OnApprovalRequested is invoked asynchronously/non-blockingly after an
	// MCP tool call is queued for human approval (e.g. in-app SSE notification).
	OnApprovalRequested func(ctx context.Context, req approvals.ApprovalRequest)
}

// Token is the safe persisted representation of an MCP access token.
// TokenHash and raw token values are intentionally absent from this struct.
type Token struct {
	ID             int64      `json:"id"`
	UserID         int64      `json:"user_id"`
	Name           string     `json:"name"`
	TokenPrefix    string     `json:"token_prefix"`
	Scopes         []string   `json:"scopes"`
	AllowedTools   []string   `json:"allowed_tools,omitempty"`
	ApprovalMode   string     `json:"approval_mode"`
	MaxBlastRadius int        `json:"max_blast_radius"`
	ExpiresAt      time.Time  `json:"expires_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP     *string    `json:"last_used_ip,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// CreateTokenInput describes a request to issue a new MCP token.
type CreateTokenInput struct {
	Name           string
	ExpiresInDays  int
	Scopes         []string
	AllowedTools   []string
	ApprovalMode   string
	MaxBlastRadius *int
}

// UpdateTokenPolicyInput updates HITL guardrail policy fields on an existing MCP token.
type UpdateTokenPolicyInput struct {
	ApprovalMode   *string
	MaxBlastRadius *int
}

// CreateTokenResult returns the newly minted token once along with its metadata.
type CreateTokenResult struct {
	Token     string `json:"token"`
	TokenInfo Token  `json:"token_info"`
}

// ToolSummary describes an available tool for status responses.
type ToolSummary struct {
	Name        string `json:"name"`
	Scope       string `json:"scope"`
	Description string `json:"description"`
	Mutating    bool   `json:"mutating"`
}

// StatusInfo reports effective MCP availability, permitted scopes, and permitted tools for a user.
type StatusInfo struct {
	Enabled         bool              `json:"enabled"`
	RateLimitRPM    int               `json:"rate_limit_rpm"`
	AvailableScopes []ScopeDescriptor `json:"available_scopes"`
	AvailableTools  []string          `json:"available_tools"`
	ToolDetails     []ToolSummary     `json:"tool_details"`
}

// AuthenticatedToken pairs a validated active token with the live reloaded user identity.
type AuthenticatedToken struct {
	Token    Token
	Identity auth.Identity
}
