// Package mcp implements Suar's read-only Model Context Protocol (MCP)
// token lifecycle, authorization filtering, rate limiting, and PostgreSQL-only
// read tool execution. It never imports ssh or vault packages.
package mcp

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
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
)

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Options configures the MCP service.
type Options struct {
	DB            *sql.DB
	AuthStore     *auth.Store
	Audit         auditWriter
	Enabled       bool
	RateLimitRPM  int
	DisabledTools []string
	Clock         func() time.Time
}

// Token is the safe persisted representation of an MCP access token.
// TokenHash and raw token values are intentionally absent from this struct.
type Token struct {
	ID           int64      `json:"id"`
	UserID       int64      `json:"user_id"`
	Name         string     `json:"name"`
	TokenPrefix  string     `json:"token_prefix"`
	AllowedTools []string   `json:"allowed_tools,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP   *string    `json:"last_used_ip,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// CreateTokenInput describes a request to issue a new MCP token.
type CreateTokenInput struct {
	Name          string
	ExpiresInDays int
	AllowedTools  []string
}

// CreateTokenResult returns the newly minted token once along with its metadata.
type CreateTokenResult struct {
	Token     string `json:"token"`
	TokenInfo Token  `json:"token_info"`
}

// ToolSummary describes an available read-only tool for status responses.
type ToolSummary struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// StatusInfo reports effective MCP availability and permitted tools for a user.
type StatusInfo struct {
	Enabled        bool          `json:"enabled"`
	RateLimitRPM   int           `json:"rate_limit_rpm"`
	AvailableTools []string      `json:"available_tools"`
	ToolDetails    []ToolSummary `json:"tool_details"`
}

// AuthenticatedToken pairs a validated active token with the live reloaded user identity.
type AuthenticatedToken struct {
	Token    Token
	Identity auth.Identity
}
