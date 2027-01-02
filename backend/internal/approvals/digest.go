package approvals

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	runbookDigestDomain    = "suar.approval.runbook.v1\n"
	mcpDigestDomain        = "suar.approval.mcp.v1\n"
	mcpRunbookDigestDomain = "suar.approval.mcp.runbook.v1\n"
)

// PayloadAAD builds a domain-separated Additional Authenticated Data tag
// binding an encrypted approval payload to its kind and payload digest.
func PayloadAAD(kind, payloadDigest string) []byte {
	return []byte("suar.approval." + strings.TrimSpace(kind) + ".v1:" + strings.TrimSpace(payloadDigest))
}

// ComputeRunbookDigest computes a deterministic SHA-256 hex digest over the
// exact runbook ID, script body, sorted unique target server IDs, and sorted
// parameters so any post-request modification is caught before execution
// (anti-TOCTOU protection).
func ComputeRunbookDigest(runbookID int64, script string, targetServerIDs []int64, params map[string]string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(runbookDigestDomain))
	_, _ = fmt.Fprintf(h, "runbook_id:%d\n", runbookID)

	ids := normalizeIDsForDigest(targetServerIDs)
	_, _ = fmt.Fprintf(h, "targets:%d\n", len(ids))
	for _, id := range ids {
		_, _ = fmt.Fprintf(h, "%d\n", id)
	}

	_, _ = fmt.Fprintf(h, "script:%d\n", len(script))
	_, _ = h.Write([]byte(script))
	_, _ = h.Write([]byte("\n"))

	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	_, _ = fmt.Fprintf(h, "params:%d\n", len(keys))
	for _, k := range keys {
		v := params[k]
		_, _ = fmt.Fprintf(h, "%d:%s=%d:%s\n", len(k), k, len(v), v)
	}

	return hex.EncodeToString(h.Sum(nil))
}

// ComputeMCPActionDigest computes a deterministic SHA-256 hex digest over an
// MCP tool name, sorted unique target server IDs, and canonicalized JSON
// arguments (re-marshaled with sorted object keys).
func ComputeMCPActionDigest(toolName string, targetServerIDs []int64, canonicalArgs []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(mcpDigestDomain))

	tool := strings.TrimSpace(toolName)
	_, _ = fmt.Fprintf(h, "tool:%d:%s\n", len(tool), tool)

	ids := normalizeIDsForDigest(targetServerIDs)
	_, _ = fmt.Fprintf(h, "targets:%d\n", len(ids))
	for _, id := range ids {
		_, _ = fmt.Fprintf(h, "%d\n", id)
	}

	argsBytes := canonicalizeJSONBytes(canonicalArgs)
	_, _ = fmt.Fprintf(h, "args:%d\n", len(argsBytes))
	_, _ = h.Write(argsBytes)
	_, _ = h.Write([]byte("\n"))

	return hex.EncodeToString(h.Sum(nil))
}

// ComputeMCPRunbookActionDigest binds an MCP execute_runbook approval request
// to the tool name, locked target server IDs, canonical arguments, and the
// runbook's script, interpreter, and mcp_allowed flag (anti-TOCTOU).
func ComputeMCPRunbookActionDigest(
	toolName string,
	targetServerIDs []int64,
	canonicalArgs []byte,
	runbookID int64,
	script string,
	interpreter string,
	mcpAllowed bool,
) string {
	h := sha256.New()
	_, _ = h.Write([]byte(mcpRunbookDigestDomain))

	tool := strings.TrimSpace(toolName)
	_, _ = fmt.Fprintf(h, "tool:%d:%s\n", len(tool), tool)
	_, _ = fmt.Fprintf(h, "runbook_id:%d\n", runbookID)
	_, _ = fmt.Fprintf(h, "interpreter:%d:%s\n", len(interpreter), interpreter)
	_, _ = fmt.Fprintf(h, "mcp_allowed:%t\n", mcpAllowed)
	_, _ = fmt.Fprintf(h, "script:%d\n", len(script))
	_, _ = h.Write([]byte(script))
	_, _ = h.Write([]byte("\n"))

	ids := normalizeIDsForDigest(targetServerIDs)
	_, _ = fmt.Fprintf(h, "targets:%d\n", len(ids))
	for _, id := range ids {
		_, _ = fmt.Fprintf(h, "%d\n", id)
	}

	argsBytes := canonicalizeJSONBytes(canonicalArgs)
	_, _ = fmt.Fprintf(h, "args:%d\n", len(argsBytes))
	_, _ = h.Write(argsBytes)
	_, _ = h.Write([]byte("\n"))

	return hex.EncodeToString(h.Sum(nil))
}

// VerifyDigest compares two digests in constant time, rejecting empty strings
// or length mismatches.
func VerifyDigest(expected, actual string) bool {
	exp := strings.TrimSpace(expected)
	act := strings.TrimSpace(actual)
	if exp == "" || act == "" || len(exp) != len(act) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(exp), []byte(act)) == 1
}

func normalizeIDsForDigest(raw []int64) []int64 {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(raw))
	out := make([]int64, 0, len(raw))
	for _, id := range raw {
		if id <= 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func canonicalizeJSONBytes(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return trimmed
	}
	encoded, err := json.Marshal(parsed)
	if err != nil {
		return trimmed
	}
	return encoded
}
