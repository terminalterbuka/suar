package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"suar/internal/auth"
	"suar/internal/mcp"
)

// MCPService is the application contract for MCP token management and status.
type MCPService interface {
	Enabled() bool
	Status(actor auth.Identity) mcp.StatusInfo
	CreateToken(ctx context.Context, actor auth.Identity, in mcp.CreateTokenInput) (mcp.CreateTokenResult, error)
	ListTokens(ctx context.Context, actor auth.Identity) ([]mcp.Token, error)
	RevokeToken(ctx context.Context, actor auth.Identity, tokenID int64) error
}

const maxMCPTokenBody = 8 << 10

type mcpTokenPolicyUpdater interface {
	UpdateTokenPolicy(ctx context.Context, actor auth.Identity, tokenID int64, in mcp.UpdateTokenPolicyInput) (mcp.Token, error)
}

type createMCPTokenRequest struct {
	Name           string   `json:"name"`
	ExpiresInDays  int      `json:"expires_in_days"`
	Scopes         []string `json:"scopes"`
	AllowedTools   []string `json:"allowed_tools"`
	ApprovalMode   string   `json:"approval_mode"`
	MaxBlastRadius *int     `json:"max_blast_radius"`
}

type updateMCPTokenPolicyRequest struct {
	ApprovalMode   *string `json:"approval_mode"`
	MaxBlastRadius *int    `json:"max_blast_radius"`
}

func registerMCPTokenRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/mcp/status", requireAuth(d.Auth, handleMCPStatus(d)))
	mux.HandleFunc("GET /api/mcp/tokens", requireAuth(d.Auth, handleListMCPTokens(d)))
	mux.HandleFunc("POST /api/mcp/tokens", requireAuth(d.Auth, handleCreateMCPToken(d)))
	mux.HandleFunc("PATCH /api/mcp/tokens/{id}", requireAuth(d.Auth, handleUpdateMCPTokenPolicy(d)))
	mux.HandleFunc("DELETE /api/mcp/tokens/{id}", requireAuth(d.Auth, handleRevokeMCPToken(d)))
}

func handleMCPStatus(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		writeJSON(w, http.StatusOK, d.MCP.Status(id))
	}
}

func handleListMCPTokens(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		tokens, err := d.MCP.ListTokens(r.Context(), id)
		if writeMCPTokenError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
	}
}

func handleCreateMCPToken(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		var req createMCPTokenRequest
		if !decodeBody(w, r, maxMCPTokenBody, &req) {
			return
		}
		res, err := d.MCP.CreateToken(r.Context(), id, mcp.CreateTokenInput{
			Name:           req.Name,
			ExpiresInDays:  req.ExpiresInDays,
			Scopes:         req.Scopes,
			AllowedTools:   req.AllowedTools,
			ApprovalMode:   req.ApprovalMode,
			MaxBlastRadius: req.MaxBlastRadius,
		})
		if writeMCPTokenError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusCreated, res)
	}
}

func handleUpdateMCPTokenPolicy(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		updater, ok := d.MCP.(mcpTokenPolicyUpdater)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "mcp token policy updates unavailable")
			return
		}
		tokenID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || tokenID <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid token id")
			return
		}
		var req updateMCPTokenPolicyRequest
		if !decodeBody(w, r, maxMCPTokenBody, &req) {
			return
		}
		tok, err := updater.UpdateTokenPolicy(r.Context(), id, tokenID, mcp.UpdateTokenPolicyInput{
			ApprovalMode:   req.ApprovalMode,
			MaxBlastRadius: req.MaxBlastRadius,
		})
		if writeMCPTokenError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": tok})
	}
}

func handleRevokeMCPToken(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		tokenID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || tokenID <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid token id")
			return
		}
		if err := d.MCP.RevokeToken(r.Context(), id, tokenID); writeMCPTokenError(w, d, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func writeMCPTokenError(w http.ResponseWriter, d Deps, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, mcp.ErrMCPDisabled):
		writeError(w, http.StatusForbidden, "mcp_disabled", "MCP server is disabled")
	case errors.Is(err, mcp.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, mcp.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions")
	case errors.Is(err, mcp.ErrTokenNotFound):
		writeError(w, http.StatusNotFound, "not_found", "mcp token not found")
	case errors.Is(err, mcp.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
	case errors.Is(err, mcp.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, mcp.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
	default:
		if d.Log != nil {
			d.Log.Error("mcp token error", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}
