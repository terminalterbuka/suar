package runbooks

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var paramNamePattern = regexp.MustCompile(`\A[A-Z][A-Z0-9_]{0,63}\z`)

func validateName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(name) > MaxNameRunes {
		return "", fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, MaxNameRunes)
	}
	return name, nil
}

func validateParameters(params []ParameterDef) ([]ParameterDef, error) {
	out := make([]ParameterDef, 0, len(params))
	seen := make(map[string]struct{}, len(params))

	for _, p := range params {
		if !paramNamePattern.MatchString(p.Name) {
			return nil, fmt.Errorf("%w: invalid parameter name %q", ErrInvalidInput, p.Name)
		}
		if strings.HasPrefix(p.Name, "SUAR_") || strings.HasPrefix(p.Name, "LD_") || p.Name == "PATH" || p.Name == "IFS" {
			return nil, fmt.Errorf("%w: parameter name %q is reserved", ErrInvalidInput, p.Name)
		}
		if _, dup := seen[p.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate parameter %q", ErrInvalidInput, p.Name)
		}
		seen[p.Name] = struct{}{}

		label := strings.TrimSpace(p.Label)
		labelRunes := utf8.RuneCountInString(label)
		if labelRunes < 1 || labelRunes > MaxLabelRunes {
			return nil, fmt.Errorf("%w: label for parameter %q must be 1..%d characters", ErrInvalidInput, p.Name, MaxLabelRunes)
		}
		if len(p.DefaultValue) > MaxDefaultValueBytes {
			return nil, fmt.Errorf("%w: defaultValue for parameter %q exceeds %d bytes", ErrInvalidInput, p.Name, MaxDefaultValueBytes)
		}

		out = append(out, ParameterDef{
			Name:         p.Name,
			Label:        label,
			DefaultValue: p.DefaultValue,
			Required:     p.Required,
			Secret:       p.Secret,
		})
	}
	return out, nil
}

func validateRunbookCreate(in CreateRequest) (CreateRequest, error) {
	name, err := validateName(in.Name)
	if err != nil {
		return CreateRequest{}, err
	}

	if strings.TrimSpace(in.Script) == "" {
		return CreateRequest{}, fmt.Errorf("%w: script is required", ErrInvalidInput)
	}
	if len(in.Script) > MaxScriptBytes {
		return CreateRequest{}, fmt.Errorf("%w: script exceeds %d bytes", ErrInvalidInput, MaxScriptBytes)
	}

	interp := strings.TrimSpace(in.Interpreter)
	if interp != InterpreterSH && interp != InterpreterBash {
		return CreateRequest{}, fmt.Errorf("%w: interpreter must be sh or bash", ErrInvalidInput)
	}

	timeout := in.TimeoutSeconds
	if timeout == 0 {
		timeout = DefaultTimeoutSeconds
	}
	if timeout < MinTimeoutSeconds || timeout > MaxTimeoutSeconds {
		return CreateRequest{}, fmt.Errorf("%w: timeoutSeconds must be between %d and %d", ErrInvalidInput, MinTimeoutSeconds, MaxTimeoutSeconds)
	}

	concurrency := in.MaxConcurrency
	if concurrency == 0 {
		concurrency = DefaultMaxConcurrency
	}
	if concurrency < MinMaxConcurrency || concurrency > MaxMaxConcurrency {
		return CreateRequest{}, fmt.Errorf("%w: maxConcurrency must be between %d and %d", ErrInvalidInput, MinMaxConcurrency, MaxMaxConcurrency)
	}

	scopeType := strings.TrimSpace(in.DefaultScopeType)
	var scopeID *int64
	switch scopeType {
	case ScopeAll:
		if in.DefaultScopeID != nil {
			return CreateRequest{}, fmt.Errorf("%w: defaultScopeId must be omitted when defaultScopeType is all", ErrInvalidInput)
		}
	case ScopeGroup, ScopeTag, ScopeServer:
		if in.DefaultScopeID == nil || *in.DefaultScopeID <= 0 {
			return CreateRequest{}, fmt.Errorf("%w: defaultScopeId must be a positive integer", ErrInvalidInput)
		}
		v := *in.DefaultScopeID
		scopeID = &v
	default:
		return CreateRequest{}, fmt.Errorf("%w: invalid defaultScopeType", ErrInvalidInput)
	}

	params, err := validateParameters(in.Parameters)
	if err != nil {
		return CreateRequest{}, err
	}

	return CreateRequest{
		Name:             name,
		Description:      strings.TrimSpace(in.Description),
		Script:           in.Script,
		Interpreter:      interp,
		TimeoutSeconds:   timeout,
		MaxConcurrency:   concurrency,
		DefaultScopeType: scopeType,
		DefaultScopeID:   scopeID,
		Parameters:       params,
		MCPAllowed:       in.MCPAllowed,
		RequireApproval:  in.RequireApproval,
	}, nil
}

type validatedExecute struct {
	ScopeType      string
	ScopeID        *int64
	ServerIDs      []int64
	ExecEnv        map[string]string
	RedactedParams map[string]string
}

func validateExecuteRequest(rb Runbook, req ExecuteRequest) (validatedExecute, error) {
	scopeType := strings.TrimSpace(req.ScopeType)
	var scopeID *int64
	var serverIDs []int64

	switch scopeType {
	case ScopeAll:
		if req.ScopeID != nil {
			return validatedExecute{}, fmt.Errorf("%w: scopeId must be omitted when scopeType is all", ErrInvalidInput)
		}
		if len(req.ServerIDs) > 0 {
			return validatedExecute{}, fmt.Errorf("%w: serverIds must be omitted when scopeType is all", ErrInvalidInput)
		}
	case ScopeGroup, ScopeTag, ScopeServer:
		if req.ScopeID == nil || *req.ScopeID <= 0 {
			return validatedExecute{}, fmt.Errorf("%w: scopeId must be a positive integer", ErrInvalidInput)
		}
		if len(req.ServerIDs) > 0 {
			return validatedExecute{}, fmt.Errorf("%w: serverIds must be omitted for %s scope", ErrInvalidInput, scopeType)
		}
		v := *req.ScopeID
		scopeID = &v
	case ScopeCustom:
		if req.ScopeID != nil {
			return validatedExecute{}, fmt.Errorf("%w: scopeId must be omitted for custom scope", ErrInvalidInput)
		}
		if len(req.ServerIDs) == 0 || len(req.ServerIDs) > MaxCustomServerIDs {
			return validatedExecute{}, fmt.Errorf("%w: serverIds must contain 1..%d server IDs", ErrInvalidInput, MaxCustomServerIDs)
		}
		seen := make(map[int64]struct{}, len(req.ServerIDs))
		serverIDs = make([]int64, 0, len(req.ServerIDs))
		for _, id := range req.ServerIDs {
			if id <= 0 {
				return validatedExecute{}, fmt.Errorf("%w: serverIds must contain positive integers", ErrInvalidInput)
			}
			if _, dup := seen[id]; dup {
				return validatedExecute{}, fmt.Errorf("%w: duplicate serverId %d", ErrInvalidInput, id)
			}
			seen[id] = struct{}{}
			serverIDs = append(serverIDs, id)
		}
	default:
		return validatedExecute{}, fmt.Errorf("%w: invalid scopeType", ErrInvalidInput)
	}

	paramDefs := make(map[string]ParameterDef, len(rb.Parameters))
	for _, p := range rb.Parameters {
		paramDefs[p.Name] = p
	}
	for k, v := range req.ParameterValues {
		if _, ok := paramDefs[k]; !ok {
			return validatedExecute{}, fmt.Errorf("%w: unknown parameter %q", ErrInvalidInput, k)
		}
		if len(v) > MaxParamValueBytes {
			return validatedExecute{}, fmt.Errorf("%w: parameter %q value exceeds %d bytes", ErrInvalidInput, k, MaxParamValueBytes)
		}
	}

	execEnv := make(map[string]string, len(rb.Parameters))
	redacted := make(map[string]string, len(rb.Parameters))
	for _, p := range rb.Parameters {
		suppliedVal, supplied := req.ParameterValues[p.Name]
		val := suppliedVal
		usedDefault := false
		if !supplied || val == "" {
			val = p.DefaultValue
			usedDefault = p.DefaultValue != ""
		}
		if p.Required && val == "" {
			return validatedExecute{}, fmt.Errorf("%w: missing required parameter %q", ErrInvalidInput, p.Name)
		}
		if len(val) > MaxParamValueBytes {
			return validatedExecute{}, fmt.Errorf("%w: parameter %q value exceeds %d bytes", ErrInvalidInput, p.Name, MaxParamValueBytes)
		}
		if supplied || usedDefault {
			execEnv[p.Name] = val
			if p.Secret {
				redacted[p.Name] = RedactedParamValue
			} else {
				redacted[p.Name] = val
			}
		}
	}

	return validatedExecute{
		ScopeType:      scopeType,
		ScopeID:        scopeID,
		ServerIDs:      serverIDs,
		ExecEnv:        execEnv,
		RedactedParams: redacted,
	}, nil
}

// NormalizeRunListFilter fills default pagination values for run history queries.
func NormalizeRunListFilter(f RunListFilter) RunListFilter {
	f.Status = strings.TrimSpace(f.Status)
	if f.Page == 0 {
		f.Page = DefaultRunPage
	}
	if f.PageSize == 0 {
		f.PageSize = DefaultRunPageSize
	}
	return f
}

// ValidateRunListFilter validates filter and pagination bounds for run queries.
func ValidateRunListFilter(f RunListFilter) error {
	if f.Status != "" {
		switch f.Status {
		case RunStatusRunning, RunStatusCompleted, RunStatusPartialFailed, RunStatusFailed, RunStatusCanceled,
			RunStatusTimedOut, RunStatusSkippedOverlap, RunStatusSkippedMisfire:
		default:
			return fmt.Errorf("%w: invalid status filter", ErrInvalidInput)
		}
	}
	if f.RunbookID < 0 {
		return fmt.Errorf("%w: invalid runbookId filter", ErrInvalidInput)
	}
	if f.Page < 1 || f.Page > MaxRunPage {
		return fmt.Errorf("%w: invalid page", ErrInvalidInput)
	}
	if f.PageSize < 1 || f.PageSize > MaxRunPageSize {
		return fmt.Errorf("%w: invalid pageSize", ErrInvalidInput)
	}
	return nil
}
