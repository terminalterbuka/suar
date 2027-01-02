package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"suar/internal/mcp"
	"suar/internal/version"
)

const maxMCPJSONRPCBody = 64 << 10

type mcpTransport interface {
	Enabled() bool
	AuthenticateToken(ctx context.Context, rawToken string) (mcp.AuthenticatedToken, error)
	CheckRateLimit(tokenID int64) (allowed bool, retryAfterSeconds int)
	TouchTokenUsage(ctx context.Context, tokenID int64, ip string) error
	AvailableToolsForToken(authTok mcp.AuthenticatedToken) []mcp.ToolDefinition
	CallTool(ctx context.Context, authTok mcp.AuthenticatedToken, toolName string, rawArgs json.RawMessage, remoteIP string) (any, error)
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func registerMCPEndpoint(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("/api/mcp", handleMCP(d))
}

func handleMCP(d Deps) http.HandlerFunc {
	transport, _ := d.MCP.(mcpTransport)
	return func(w http.ResponseWriter, r *http.Request) {
		if transport == nil || !transport.Enabled() {
			writeError(w, http.StatusNotFound, "not_found", "resource not found")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
			return
		}

		rawToken, ok := extractMCPBearerToken(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="suar-mcp"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "valid MCP bearer token required")
			return
		}

		authTok, err := transport.AuthenticateToken(r.Context(), rawToken)
		if err != nil {
			switch {
			case errors.Is(err, mcp.ErrMCPDisabled):
				writeError(w, http.StatusNotFound, "not_found", "resource not found")
			case errors.Is(err, mcp.ErrUnauthorized):
				w.Header().Set("WWW-Authenticate", `Bearer realm="suar-mcp"`)
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired MCP token")
			default:
				if d.Log != nil {
					d.Log.Error("mcp token authentication error", "error", err)
				}
				writeError(w, http.StatusServiceUnavailable, "service_unavailable", "authentication unavailable")
			}
			return
		}

		if allowed, retryAfter := transport.CheckRateLimit(authTok.Token.ID); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "MCP token rate limit exceeded", retryAfter)
			return
		}

		ip := clientKeyFor(d, r)
		if err := transport.TouchTokenUsage(r.Context(), authTok.Token.ID, ip); err != nil && d.Log != nil {
			d.Log.Warn("update mcp token usage failed", "token_id", authTok.Token.ID, "error", err)
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxMCPJSONRPCBody)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONRPCError(w, http.StatusRequestEntityTooLarge, json.RawMessage("null"), -32600, "request body too large")
				return
			}
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32700, "unable to read request body")
			return
		}

		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32700, "empty JSON-RPC payload")
			return
		}
		if trimmed[0] == '[' {
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32600, "JSON-RPC batch requests are not supported")
			return
		}
		if trimmed[0] != '{' {
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32600, "JSON-RPC request must be a JSON object")
			return
		}

		var req jsonRPCRequest
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32700, "invalid JSON-RPC payload")
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32600, "multiple JSON values are not supported")
			return
		}

		idRaw := normalizeRPCID(req.ID)
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			writeJSONRPCError(w, http.StatusBadRequest, idRaw, -32600, "invalid JSON-RPC 2.0 request")
			return
		}
		if !isValidRPCID(req.ID) {
			writeJSONRPCError(w, http.StatusBadRequest, json.RawMessage("null"), -32600, "invalid JSON-RPC id")
			return
		}

		switch req.Method {
		case "notifications/initialized":
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusAccepted)
			return

		case "initialize":
			writeJSONRPCResult(w, http.StatusOK, idRaw, map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    "suar",
					"version": version.Get().Version,
				},
			})

		case "ping":
			writeJSONRPCResult(w, http.StatusOK, idRaw, map[string]any{})

		case "tools/list":
			tools := transport.AvailableToolsForToken(authTok)
			writeJSONRPCResult(w, http.StatusOK, idRaw, map[string]any{
				"tools": tools,
			})

		case "tools/call":
			var params mcpToolCallParams
			if err := decodeStrictRPCParams(req.Params, &params); err != nil {
				writeJSONRPCError(w, http.StatusOK, idRaw, -32602, err.Error())
				return
			}
			result, err := transport.CallTool(r.Context(), authTok, params.Name, params.Arguments, ip)
			if err != nil {
				switch {
				case errors.Is(err, mcp.ErrMCPDisabled):
					writeError(w, http.StatusNotFound, "not_found", "resource not found")
				case errors.Is(err, mcp.ErrAuditUnavailable):
					writeJSONRPCError(w, http.StatusServiceUnavailable, idRaw, -32000, "audit logging unavailable")
				case errors.Is(err, mcp.ErrVaultUnavailable):
					writeJSONRPCError(w, http.StatusServiceUnavailable, idRaw, -32000, "credential encryption key not available")
				case errors.Is(err, mcp.ErrInvalidInput):
					writeJSONRPCError(w, http.StatusOK, idRaw, -32602, err.Error())
				case errors.Is(err, mcp.ErrForbidden):
					writeJSONRPCError(w, http.StatusOK, idRaw, -32003, err.Error())
				case errors.Is(err, mcp.ErrNotFound):
					writeJSONRPCError(w, http.StatusOK, idRaw, -32004, err.Error())
				default:
					if d.Log != nil {
						d.Log.Error("mcp tool execution error", "tool", params.Name, "error", err)
					}
					writeJSONRPCError(w, http.StatusInternalServerError, idRaw, -32603, "internal tool error")
				}
				return
			}

			encoded, err := json.Marshal(result)
			if err != nil {
				writeJSONRPCError(w, http.StatusInternalServerError, idRaw, -32603, "failed to encode tool result")
				return
			}
			writeJSONRPCResult(w, http.StatusOK, idRaw, map[string]any{
				"content": []map[string]any{
					{
						"type": "text",
						"text": string(encoded),
					},
				},
				"structuredContent": result,
				"isError":           false,
			})

		default:
			writeJSONRPCError(w, http.StatusOK, idRaw, -32601, "method not found")
		}
	}
}

func extractMCPBearerToken(r *http.Request) (string, bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < len("Bearer ") || !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(header[len("Bearer "):])
	if !strings.HasPrefix(token, mcp.TokenPrefix) {
		return "", false
	}
	return token, true
}

func decodeStrictRPCParams(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return errors.New("params object is required")
	}
	if trimmed[0] != '{' {
		return errors.New("params must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid params")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("invalid params")
	}
	return nil
}

func normalizeRPCID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return trimmed
}

func isValidRPCID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return true
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		return true
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil && trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != 't' && trimmed[0] != 'f' {
		return true
	}
	return false
}

func writeJSONRPCResult(w http.ResponseWriter, status int, id json.RawMessage, result any) {
	writeJSON(w, status, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeJSONRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeJSON(w, status, jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &jsonRPCError{
			Code:    code,
			Message: message,
		},
	})
}
