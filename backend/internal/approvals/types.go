// Package approvals provides Just-in-Time (JIT) access grants, Human-in-the-Loop
// (HITL) approval workflows for Runbooks and MCP actions, anti-TOCTOU payload
// digest verification, policy evaluation, active WebSSH session revocation,
// and atomic PostgreSQL persistence.
package approvals

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/secposture"
)

const (
	KindJITAccess   = "jit_access"
	KindRunbookExec = "runbook_exec"
	KindMCPAction   = "mcp_action"

	StatusPending   = "pending"
	StatusApproved  = "approved"
	StatusRejected  = "rejected"
	StatusExpired   = "expired"
	StatusRevoked   = "revoked"
	StatusCancelled = "cancelled"

	CapabilityWebSSH    = "webssh"
	CapabilitySFTPWrite = "sftp_write"
	CapabilityRunbook   = "runbook"

	ApprovalModeNone         = "none"
	ApprovalModeMutatingOnly = "mutating_only"
	ApprovalModeAllExec      = "all_exec"

	DefaultPendingTTL      = 30 * time.Minute
	DefaultJITDurationMins = 60
	MinJITDurationMins     = 5
	MaxJITDurationMins     = 480
	MinReasonLength        = 10
	MaxReasonLength        = 500
	MaxDecisionNoteLength  = 500
	DefaultMaxBlastRadius  = 5
	MaxAllowedBlastRadius  = 500
)

// Sentinel errors returned by approvals policy, digest, and store layers.
var (
	ErrNotFound              = errors.New("approval request not found")
	ErrInvalidInput          = errors.New("invalid approval request input")
	ErrSelfApprovalForbidden = errors.New("four-eyes policy forbids deciding your own approval request")
	ErrNotPending            = errors.New("approval request is no longer pending")
	ErrNotRevocable          = errors.New("approval grant is not active or revocable")
	ErrForbidden             = errors.New("forbidden approval action")
	ErrPayloadModified       = errors.New("approved payload digest mismatch (TOCTOU protection)")
	ErrSoloAdminLockout      = errors.New("cannot enforce JIT for admins with fewer than 2 active admins")
	ErrJITApprovalRequired   = errors.New("just-in-time approval grant required")
	ErrBlastRadiusExceeded   = errors.New("target server count exceeds MCP token max_blast_radius")
)

// PayloadCipher encrypts and decrypts sensitive approval execution payloads
// using authenticated encryption with domain-separated AAD.
type PayloadCipher interface {
	Available() bool
	Encrypt(plaintext, aad []byte) (string, error)
	Decrypt(ciphertext string, aad []byte) ([]byte, error)
}

// ApprovalRequest mirrors one persisted approval_requests row.
type ApprovalRequest struct {
	ID                       int64          `json:"id"`
	Kind                     string         `json:"kind"`
	Status                   string         `json:"status"`
	RequesterUserID          *int64         `json:"requester_user_id,omitempty"`
	RequesterMCPTokenID      *int64         `json:"requester_mcp_token_id,omitempty"`
	TargetServerIDs          []int64        `json:"target_server_ids"`
	Capabilities             []string       `json:"capabilities"`
	Reason                   string         `json:"reason"`
	PayloadSummary           map[string]any `json:"payload_summary"`
	PayloadDigest            string         `json:"payload_digest"`
	PayloadEnc               string         `json:"-"`
	RequestedDurationMinutes int            `json:"requested_duration_minutes"`
	PendingExpiresAt         time.Time      `json:"pending_expires_at"`
	DecidedBy                *int64         `json:"decided_by,omitempty"`
	DecidedAt                *time.Time     `json:"decided_at,omitempty"`
	DecisionNote             string         `json:"decision_note"`
	GrantExpiresAt           *time.Time     `json:"grant_expires_at,omitempty"`
	RevokedBy                *int64         `json:"revoked_by,omitempty"`
	RevokedAt                *time.Time     `json:"revoked_at,omitempty"`
	ExecutionRefID           string         `json:"execution_ref_id"`
	CreatedAt                time.Time      `json:"created_at"`
	UpdatedAt                time.Time      `json:"updated_at"`
}

// CreateRequestInput carries fields for creating a new pending approval request.
type CreateRequestInput struct {
	Kind                     string
	RequesterUserID          *int64
	RequesterMCPTokenID      *int64
	TargetServerIDs          []int64
	Capabilities             []string
	Reason                   string
	PayloadSummary           map[string]any
	PayloadDigest            string
	PayloadEnc               string
	RequestedDurationMinutes int
	PendingTTL               time.Duration
}

// ListFilter scopes and filters approval request queries.
type ListFilter struct {
	RequesterOnlyUserID *int64
	AllowedServerIDs    []int64 // nil = unrestricted; non-nil empty slice = 0 results
	Status              string
	Kind                string
	ServerID            *int64
	ActiveGrantsOnly    bool
	Limit               int
	Offset              int
}

// SummaryCounts holds aggregate pending and active JIT grant counters for the
// approvals inbox without transferring full JSONB request payloads.
type SummaryCounts struct {
	PendingCount      int
	ActiveGrantsCount int
}

// ServerJITPolicy describes a server's Just-in-Time approval configuration.
type ServerJITPolicy struct {
	JITApprovalRequired   bool `json:"jit_approval_required"`
	JITMaxDurationMinutes int  `json:"jit_max_duration_minutes"`
	JITEnforceForAdmins   bool `json:"jit_enforce_for_admins"`
}

// MCPGuardrailDecision describes the outcome of evaluating an MCP token's
// approval_mode and max_blast_radius guardrail against a tool invocation.
type MCPGuardrailDecision struct {
	RequiresApproval        bool   `json:"requires_approval"`
	ExceedsBlastRadius      bool   `json:"exceeds_blast_radius"`
	EffectiveMaxBlastRadius int    `json:"effective_max_blast_radius"`
	Reason                  string `json:"reason,omitempty"`
}

// IsValidKind reports whether kind is one of the 3 canonical approval kinds.
func IsValidKind(kind string) bool {
	switch kind {
	case KindJITAccess, KindRunbookExec, KindMCPAction:
		return true
	default:
		return false
	}
}

// IsValidStatus reports whether status is one of the 6 canonical statuses.
func IsValidStatus(status string) bool {
	switch status {
	case StatusPending, StatusApproved, StatusRejected, StatusExpired, StatusRevoked, StatusCancelled:
		return true
	default:
		return false
	}
}

// ValidateReason sanitizes and checks that reason is 10..500 runes.
func ValidateReason(raw string) (string, error) {
	clean := secposture.SanitizeSingleLine(raw, 2000)
	n := utf8.RuneCountInString(clean)
	if n < MinReasonLength || n > MaxReasonLength {
		return "", fmt.Errorf("%w: reason must be between %d and %d characters", ErrInvalidInput, MinReasonLength, MaxReasonLength)
	}
	return clean, nil
}

// ValidateDecisionNote sanitizes and checks that an optional note is <= 500 runes.
func ValidateDecisionNote(raw string) (string, error) {
	clean := secposture.SanitizeSingleLine(raw, 2000)
	if utf8.RuneCountInString(clean) > MaxDecisionNoteLength {
		return "", fmt.Errorf("%w: decision_note must be at most %d characters", ErrInvalidInput, MaxDecisionNoteLength)
	}
	return clean, nil
}

// NormalizeCapabilities validates, deduplicates, and sorts JIT capabilities.
func NormalizeCapabilities(raw []string) ([]string, error) {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, c := range raw {
		v := strings.ToLower(strings.TrimSpace(c))
		switch v {
		case CapabilityWebSSH, CapabilitySFTPWrite, CapabilityRunbook:
		default:
			return nil, fmt.Errorf("%w: unsupported capability %q", ErrInvalidInput, c)
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}

// NormalizeServerIDs validates (> 0), deduplicates, and sorts server IDs ascending.
func NormalizeServerIDs(raw []int64) ([]int64, error) {
	seen := make(map[int64]struct{}, len(raw))
	out := make([]int64, 0, len(raw))
	for _, id := range raw {
		if id <= 0 {
			return nil, fmt.Errorf("%w: target server ID must be positive", ErrInvalidInput)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// ValidateMCPPolicy validates an MCP token's approval_mode and max_blast_radius.
func ValidateMCPPolicy(approvalMode string, maxBlastRadius int) (string, int, error) {
	mode := strings.ToLower(strings.TrimSpace(approvalMode))
	switch mode {
	case ApprovalModeNone, ApprovalModeMutatingOnly, ApprovalModeAllExec:
	default:
		return "", 0, fmt.Errorf("%w: approval_mode must be none, mutating_only, or all_exec", ErrInvalidInput)
	}
	if maxBlastRadius < 1 || maxBlastRadius > MaxAllowedBlastRadius {
		return "", 0, fmt.Errorf("%w: max_blast_radius must be between 1 and %d", ErrInvalidInput, MaxAllowedBlastRadius)
	}
	return mode, maxBlastRadius, nil
}
