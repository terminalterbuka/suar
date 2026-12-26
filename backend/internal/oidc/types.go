// Package oidc implements OpenID Connect (OIDC) / SSO authentication for Suar
// with PKCE S256, single-use state/nonce verification, fail-closed group-to-role
// and AccessScope mapping, and anti-SSRF SafeDialer outbound HTTP enforcement.
package oidc

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
)

const (
	// ScopeModeUnrestricted grants access to all servers permitted by role.
	ScopeModeUnrestricted = "unrestricted"
	// ScopeModeScoped restricts access to explicitly mapped group/tag IDs.
	ScopeModeScoped = "scoped"

	defaultProviderName  = "SSO"
	defaultScopes        = "openid profile email groups"
	defaultGroupsClaim   = "groups"
	defaultUsernameClaim = "preferred_username"

	defaultHTTPTimeout = 10 * time.Second
	authStateTTL       = 10 * time.Minute
	maxResponseBytes   = 1 << 20 // 1 MiB cap on OIDC discovery/JWKS/token responses
)

var (
	// ErrDisabled is returned when OIDC authentication is not enabled.
	ErrDisabled = errors.New("oidc authentication is disabled")
	// ErrInvalidConfig is returned when OIDC settings or mappings fail validation.
	ErrInvalidConfig = errors.New("invalid oidc configuration")
	// ErrInvalidState is returned when the OIDC state is missing, unknown, expired, or replayed.
	ErrInvalidState = errors.New("invalid or expired oidc state")
	// ErrInvalidNonce is returned when the ID token nonce does not match the state nonce.
	ErrInvalidNonce = errors.New("oidc nonce mismatch")
	// ErrTokenVerify is returned when code exchange or ID token verification fails.
	ErrTokenVerify = errors.New("oidc token verification failed")
	// ErrAccessDenied is returned when zero OIDC group mappings match the user's groups (fail-closed).
	ErrAccessDenied = errors.New("no oidc group mapping grants access")
	// ErrUserDisabled is returned when the linked Suar user account is disabled.
	ErrUserDisabled = errors.New("user account is disabled")
	// ErrVaultUnavailable is returned when the credential encryption vault is not configured.
	ErrVaultUnavailable = errors.New("credential encryption key not configured")
	// ErrAuditUnavailable is returned when fail-closed audit logging is unavailable.
	ErrAuditUnavailable = errors.New("audit logging unavailable")
	// ErrDiscoveryFailed is returned when live OIDC discovery fails.
	ErrDiscoveryFailed = errors.New("oidc discovery failed")
)

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Config is the API-safe OIDC configuration projection (never contains plaintext secrets).
type Config struct {
	Enabled           bool       `json:"enabled"`
	ProviderName      string     `json:"provider_name"`
	IssuerURL         string     `json:"issuer_url"`
	ClientID          string     `json:"client_id"`
	HasClientSecret   bool       `json:"has_client_secret"`
	Scopes            string     `json:"scopes"`
	GroupsClaim       string     `json:"groups_claim"`
	UsernameClaim     string     `json:"username_claim"`
	RedirectURI       string     `json:"redirect_uri"`
	DisableLocalLogin bool       `json:"disable_local_login"`
	UpdatedBy         *int64     `json:"updated_by"`
	UpdatedAt         *time.Time `json:"updated_at"`
}

// PublicStatus is the unauthenticated login-screen OIDC discovery payload.
type PublicStatus struct {
	Enabled           bool   `json:"enabled"`
	ProviderName      string `json:"provider_name"`
	DisableLocalLogin bool   `json:"disable_local_login"`
}

// GroupMapping maps an exact OIDC group string to a Suar role and server AccessScope.
type GroupMapping struct {
	ID             int64     `json:"id"`
	GroupName      string    `json:"group_name"`
	Priority       int       `json:"priority"`
	Role           auth.Role `json:"role"`
	ScopeMode      string    `json:"scope_mode"`
	TargetGroupIDs []int64   `json:"target_group_ids"`
	TargetTagIDs   []int64   `json:"target_tag_ids"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// GroupMappingInput is the write payload for a single OIDC group mapping rule.
type GroupMappingInput struct {
	GroupName      string  `json:"group_name"`
	Priority       int     `json:"priority"`
	Role           string  `json:"role"`
	ScopeMode      string  `json:"scope_mode"`
	TargetGroupIDs []int64 `json:"target_group_ids"`
	TargetTagIDs   []int64 `json:"target_tag_ids"`
}

// UpdateConfigInput is the admin write payload for PUT /api/v1/settings/oidc.
type UpdateConfigInput struct {
	Enabled           bool                `json:"enabled"`
	ProviderName      string              `json:"provider_name"`
	IssuerURL         string              `json:"issuer_url"`
	ClientID          string              `json:"client_id"`
	ClientSecret      string              `json:"client_secret,omitempty"`
	ClearClientSecret bool                `json:"clear_client_secret,omitempty"`
	Scopes            string              `json:"scopes"`
	GroupsClaim       string              `json:"groups_claim"`
	UsernameClaim     string              `json:"username_claim"`
	RedirectURI       string              `json:"redirect_uri"`
	DisableLocalLogin bool                `json:"disable_local_login"`
	Mappings          []GroupMappingInput `json:"mappings"`
}

// SettingsResponse combines the OIDC config and its ordered group mappings.
type SettingsResponse struct {
	Config   Config         `json:"config"`
	Mappings []GroupMapping `json:"mappings"`
}

// DiscoveryTestResult reports the sanitized outcome of a live OIDC discovery check.
type DiscoveryTestResult struct {
	OK                    bool   `json:"ok"`
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	Error                 string `json:"error,omitempty"`
}

// AuthStartResult carries the authorization redirect URL and state binding hash.
type AuthStartResult struct {
	AuthURL   string
	StateHash string
	ExpiresAt time.Time
}

// CallbackResult carries the authenticated Suar user ID and sanitized redirect target.
type CallbackResult struct {
	UserID        int64
	Username      string
	Role          auth.Role
	RedirectAfter string
}

// EffectiveAccess is the deterministic result of evaluating OIDC group mappings.
type EffectiveAccess struct {
	Role          auth.Role
	Unrestricted  bool
	GroupIDs      []int64
	TagIDs        []int64
	MatchedGroups []string
}
