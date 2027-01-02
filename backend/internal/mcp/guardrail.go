package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/alerts"
	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/forensics"
	"suar/internal/maintenance"
	"suar/internal/runbooks"
	"suar/internal/secposture"
)

const (
	sqlSelectServerNamesByIDs = `
		SELECT id, name
		FROM servers
		WHERE id = ANY($1)
		ORDER BY id ASC`

	sqlSelectServersByGroup = `
		SELECT s.id, s.name
		FROM servers s
		INNER JOIN server_group_members m ON m.server_id = s.id
		WHERE m.group_id = $1
		ORDER BY s.id ASC`

	sqlSelectServersByTag = `
		SELECT s.id, s.name
		FROM servers s
		INNER JOIN server_tag_members m ON m.server_id = s.id
		WHERE m.tag_id = $1
		ORDER BY s.id ASC`

	sqlSelectAllServers = `
		SELECT id, name
		FROM servers
		ORDER BY id ASC`

	sqlSelectScopedServers = `
		SELECT DISTINCT s.id, s.name
		FROM servers s
		WHERE EXISTS (SELECT 1 FROM server_group_members m WHERE m.server_id = s.id AND m.group_id = ANY($1))
		   OR EXISTS (SELECT 1 FROM server_tag_members m WHERE m.server_id = s.id AND m.tag_id = ANY($2))
		ORDER BY s.id ASC`

	sqlSelectMCPTokenByID = `
		SELECT id, user_id, name, token_prefix, scopes, allowed_tools, approval_mode, max_blast_radius, expires_at, last_used_at, last_used_ip, revoked_at, created_at
		FROM mcp_tokens
		WHERE id = $1`

	sqlSelectServersJITPolicy = `
		SELECT id, jit_approval_required, jit_max_duration_minutes, jit_enforce_for_admins
		FROM servers
		WHERE id = ANY($1)`
)

type approvedActionCtxKey struct{}

func withApprovedAction(ctx context.Context) context.Context {
	return context.WithValue(ctx, approvedActionCtxKey{}, true)
}

func isApprovedAction(ctx context.Context) bool {
	v, _ := ctx.Value(approvedActionCtxKey{}).(bool)
	return v
}

func scopesRequireApprovalDefault(scopes []string) bool {
	for _, sc := range scopes {
		if sc == ScopeTriageRun {
			return true
		}
		if desc, ok := canonicalScopeIndex[sc]; ok && desc.Mutating {
			return true
		}
	}
	return false
}

type guardrailClassification struct {
	isMutating          bool
	isExec              bool
	forceApproval       bool
	forceApprovalReason string
	runbook             *runbooks.Runbook
	targetServerIDs     []int64
	targetServerNames   []string
	reason              string
	sanitizedArgs       map[string]any
	canonicalArgs       []byte
}

func (s *Service) targetsRequireRunbookJIT(ctx context.Context, actorID int64, actorRole auth.Role, serverIDs []int64) (bool, error) {
	if len(serverIDs) == 0 {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx, sqlSelectServersJITPolicy, serverIDs)
	if err != nil {
		return false, fmt.Errorf("load server jit policy: %w", err)
	}
	defer rows.Close()

	var jitServerIDs []int64
	for rows.Next() {
		var sid int64
		var pol approvals.ServerJITPolicy
		if err := rows.Scan(&sid, &pol.JITApprovalRequired, &pol.JITMaxDurationMinutes, &pol.JITEnforceForAdmins); err != nil {
			return false, err
		}
		if approvals.RequiresJITForActor(pol, string(actorRole)) {
			jitServerIDs = append(jitServerIDs, sid)
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(jitServerIDs) == 0 {
		return false, nil
	}
	if s.approvals == nil {
		// Fail closed: cannot verify an active JIT grant without the approvals store.
		return true, nil
	}
	for _, sid := range jitServerIDs {
		hasGrant, _, err := s.approvals.HasActiveJITGrant(ctx, actorID, sid, approvals.CapabilityRunbook)
		if err != nil {
			return false, err
		}
		if !hasGrant {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) evaluateAndEnforceGuardrail(
	ctx context.Context,
	authTok AuthenticatedToken,
	def ToolDefinition,
	rawArgs json.RawMessage,
	remoteIP string,
	recordAudit func(outcome string, extra map[string]any) error,
) (any, bool, error) {
	cls, preErr := s.classifyToolForGuardrail(ctx, authTok, def, rawArgs)
	if preErr != nil {
		outcome := audit.OutcomeFailed
		if errors.Is(preErr, ErrForbidden) {
			outcome = audit.OutcomeDenied
		}
		if auditErr := recordAudit(outcome, map[string]any{"reason": classifyAuditReason(preErr)}); auditErr != nil {
			return nil, true, auditErr
		}
		return nil, true, preErr
	}
	if !cls.isMutating && !cls.isExec {
		return nil, false, nil
	}

	decision := approvals.EvaluateMCPGuardrail(
		authTok.Token.ApprovalMode,
		authTok.Token.MaxBlastRadius,
		cls.isMutating,
		cls.isExec,
		len(cls.targetServerIDs),
	)

	if decision.ExceedsBlastRadius {
		if auditErr := recordAudit(audit.OutcomeDenied, map[string]any{
			"reason":           "blast_radius_exceeded",
			"target_count":     len(cls.targetServerIDs),
			"max_blast_radius": decision.EffectiveMaxBlastRadius,
		}); auditErr != nil {
			return nil, true, auditErr
		}
		return nil, true, fmt.Errorf(
			"%w: blast_radius_exceeded: action targets %d servers, exceeding token max_blast_radius of %d",
			ErrForbidden, len(cls.targetServerIDs), decision.EffectiveMaxBlastRadius,
		)
	}

	if cls.forceApproval {
		decision.RequiresApproval = true
		if decision.Reason == "" {
			decision.Reason = cls.forceApprovalReason
		}
	}

	if !decision.RequiresApproval {
		return nil, false, nil
	}

	if s.approvals == nil {
		return nil, true, fmt.Errorf("approval guardrail required but approvals store is unavailable")
	}
	if s.cipher == nil || !s.cipher.Available() {
		return nil, true, ErrVaultUnavailable
	}

	res, err := s.queueMCPApproval(ctx, authTok, def, cls, remoteIP)
	return res, true, err
}

func (s *Service) classifyToolForGuardrail(
	ctx context.Context,
	authTok AuthenticatedToken,
	def ToolDefinition,
	rawArgs json.RawMessage,
) (guardrailClassification, error) {
	isMutating := !def.Annotations.ReadOnlyHint
	isExec := def.Name == "run_server_triage" || def.Name == "execute_runbook"
	if !isMutating && !isExec {
		return guardrailClassification{}, nil
	}

	canonicalArgs := canonicalizeRawJSON(rawArgs)
	sanitizedArgs := sanitizeArgumentsMap(canonicalArgs)

	var (
		ids                 []int64
		names               []string
		reason              string
		forceApproval       bool
		forceApprovalReason string
		matchedRunbook      *runbooks.Runbook
		err                 error
	)

	switch def.Name {
	case "run_server_triage":
		var args runServerTriageArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		if args.ServerID == nil || *args.ServerID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
		}
		sid := int64(*args.ServerID)
		if err = s.withReadTx(ctx, func(tx *sql.Tx) error {
			return checkServerAccessTx(ctx, tx, authTok.Identity.ScopeFilter(), sid)
		}); err != nil {
			return guardrailClassification{}, err
		}
		ids, names, err = s.resolveServerNamesByIDs(ctx, []int64{sid})
		reason = fmt.Sprintf("MCP token %s requests run_server_triage on server #%d", authTok.Token.Name, sid)

	case "snooze_alert":
		var args snoozeAlertArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		scopeType := strings.ToLower(strings.TrimSpace(args.ScopeType))
		if scopeType != alerts.SnoozeScopeServer && scopeType != alerts.SnoozeScopeGroup {
			return guardrailClassification{}, fmt.Errorf("%w: scope_type must be server or group", ErrInvalidInput)
		}
		if args.TargetID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: target_id must be positive", ErrInvalidInput)
		}
		if args.DurationMinutes < 1 || args.DurationMinutes > 10080 {
			return guardrailClassification{}, fmt.Errorf("%w: duration_minutes must be between 1 and 10080", ErrInvalidInput)
		}
		if scopeType == alerts.SnoozeScopeServer {
			if err = s.withReadTx(ctx, func(tx *sql.Tx) error {
				return checkServerAccessTx(ctx, tx, authTok.Identity.ScopeFilter(), args.TargetID)
			}); err != nil {
				return guardrailClassification{}, err
			}
			ids, names, err = s.resolveServerNamesByIDs(ctx, []int64{args.TargetID})
		} else {
			if !authTok.Identity.ScopeFilter().Unrestricted && !authTok.Identity.ScopeFilter().HasGroup(args.TargetID) {
				return guardrailClassification{}, ErrForbidden
			}
			ids, names, err = s.resolveServersByGroup(ctx, args.TargetID)
		}
		reason = fmt.Sprintf("MCP token %s requests snooze_alert (%s #%d for %dm)", authTok.Token.Name, scopeType, args.TargetID, args.DurationMinutes)

	case "unsnooze_alert":
		var args unsnoozeAlertArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		if args.SnoozeID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: snooze_id must be positive", ErrInvalidInput)
		}
		if s.snoozes != nil {
			existing, sErr := s.snoozes.GetSnooze(ctx, args.SnoozeID)
			if errors.Is(sErr, alerts.ErrSnoozeNotFound) {
				return guardrailClassification{}, ErrNotFound
			}
			if sErr != nil {
				return guardrailClassification{}, sErr
			}
			if existing.ScopeType == alerts.SnoozeScopeServer {
				ids, names, err = s.resolveServerNamesByIDs(ctx, []int64{existing.TargetID})
			} else if existing.ScopeType == alerts.SnoozeScopeGroup {
				ids, names, err = s.resolveServersByGroup(ctx, existing.TargetID)
			}
		}
		reason = fmt.Sprintf("MCP token %s requests unsnooze_alert #%d", authTok.Token.Name, args.SnoozeID)

	case "update_incident_postmortem":
		var args updatePostmortemArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		if args.EventID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: event_id must be positive", ErrInvalidInput)
		}
		if s.forensics != nil {
			ev, fErr := s.forensics.GetEvent(ctx, args.EventID)
			if errors.Is(fErr, forensics.ErrNotFound) {
				return guardrailClassification{}, ErrNotFound
			}
			if fErr != nil {
				return guardrailClassification{}, fErr
			}
			ids, names, err = s.resolveServerNamesByIDs(ctx, []int64{ev.ServerID})
		}
		reason = fmt.Sprintf("MCP token %s requests update_incident_postmortem for event #%d", authTok.Token.Name, args.EventID)

	case "create_maintenance_window", "update_maintenance_window":
		var args maintenanceUpsertArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		if def.Name == "update_maintenance_window" && args.WindowID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: window_id must be positive", ErrInvalidInput)
		}
		if _, pErr := parseMaintenanceUpsertArgs(args); pErr != nil {
			return guardrailClassification{}, pErr
		}
		ids, names, err = s.resolveTargetServersForScope(ctx, authTok.Identity.ScopeFilter(), args.TargetType, args.TargetID, nil)
		reason = fmt.Sprintf("MCP token %s requests %s (%s)", authTok.Token.Name, def.Name, secposture.SanitizeSingleLine(args.Name, 80))

	case "delete_maintenance_window":
		var args deleteMaintenanceArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		if args.WindowID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: window_id must be positive", ErrInvalidInput)
		}
		if s.maintenance != nil {
			existing, mErr := s.maintenance.Get(ctx, args.WindowID)
			if mErr != nil {
				return guardrailClassification{}, mapMaintenanceErr(mErr)
			}
			ids, names, err = s.resolveTargetServersForScope(ctx, authTok.Identity.ScopeFilter(), existing.TargetType, existing.TargetID, nil)
		}
		reason = fmt.Sprintf("MCP token %s requests delete_maintenance_window #%d", authTok.Token.Name, args.WindowID)

	case "execute_runbook":
		var args executeRunbookArgs
		if err = decodeStrictArgs(rawArgs, &args); err != nil {
			return guardrailClassification{}, err
		}
		if args.RunbookID <= 0 {
			return guardrailClassification{}, fmt.Errorf("%w: runbook_id must be positive", ErrInvalidInput)
		}
		if s.runbooks == nil {
			return guardrailClassification{}, fmt.Errorf("runbooks service is not configured")
		}
		rb, rbErr := s.runbooks.Get(ctx, args.RunbookID)
		if errors.Is(rbErr, runbooks.ErrNotFound) {
			return guardrailClassification{}, ErrNotFound
		}
		if rbErr != nil {
			return guardrailClassification{}, rbErr
		}
		if !rb.MCPAllowed {
			return guardrailClassification{}, fmt.Errorf("%w: mcp_not_allowed: runbook %d is not enabled for MCP execution", ErrForbidden, rb.ID)
		}
		scopeType := strings.TrimSpace(args.ScopeType)
		scopeID := args.ScopeID
		if scopeType == "" {
			scopeType = rb.DefaultScopeType
			scopeID = rb.DefaultScopeID
		}
		ids, names, err = s.resolveTargetServersForScope(ctx, authTok.Identity.ScopeFilter(), scopeType, scopeID, args.ServerIDs)
		if err != nil {
			return guardrailClassification{}, err
		}
		rbCopy := rb
		matchedRunbook = &rbCopy
		if rb.RequireApproval {
			forceApproval = true
			forceApprovalReason = "runbook requires human approval"
		} else {
			needsJIT, jitErr := s.targetsRequireRunbookJIT(ctx, authTok.Identity.ID, authTok.Identity.Role, ids)
			if jitErr != nil {
				return guardrailClassification{}, jitErr
			}
			if needsJIT {
				forceApproval = true
				forceApprovalReason = "target server requires JIT approval"
			}
		}
		reason = fmt.Sprintf("MCP token %s requests execute_runbook #%d (%s)", authTok.Token.Name, rb.ID, secposture.SanitizeSingleLine(rb.Name, 80))
		// Redact secret runbook parameter values from display arguments.
		redactRunbookSecretArgs(sanitizedArgs, rb.Parameters)
	default:
		reason = fmt.Sprintf("MCP token %s requests tool %s", authTok.Token.Name, def.Name)
	}
	if err != nil {
		return guardrailClassification{}, err
	}

	cleanReason := secposture.SanitizeSingleLine(reason, approvals.MaxReasonLength)
	if len(cleanReason) < approvals.MinReasonLength {
		cleanReason = "MCP action approval requested"
	}

	return guardrailClassification{
		isMutating:          isMutating,
		isExec:              isExec,
		forceApproval:       forceApproval,
		forceApprovalReason: forceApprovalReason,
		runbook:             matchedRunbook,
		targetServerIDs:     ids,
		targetServerNames:   names,
		reason:              cleanReason,
		sanitizedArgs:       sanitizedArgs,
		canonicalArgs:       canonicalArgs,
	}, nil
}

func (s *Service) queueMCPApproval(
	ctx context.Context,
	authTok AuthenticatedToken,
	def ToolDefinition,
	cls guardrailClassification,
	remoteIP string,
) (map[string]any, error) {
	if s.cipher == nil || !s.cipher.Available() {
		return nil, ErrVaultUnavailable
	}
	var digest string
	if def.Name == "execute_runbook" && cls.runbook != nil {
		digest = approvals.ComputeMCPRunbookActionDigest(
			def.Name,
			cls.targetServerIDs,
			cls.canonicalArgs,
			cls.runbook.ID,
			cls.runbook.Script,
			cls.runbook.Interpreter,
			cls.runbook.MCPAllowed,
		)
	} else {
		digest = approvals.ComputeMCPActionDigest(def.Name, cls.targetServerIDs, cls.canonicalArgs)
	}
	payloadEnc, err := s.cipher.Encrypt(cls.canonicalArgs, approvals.PayloadAAD(approvals.KindMCPAction, digest))
	if err != nil {
		return nil, fmt.Errorf("encrypt mcp approval payload: %w", err)
	}
	tokID := authTok.Token.ID

	summary := map[string]any{
		"tool_name":           def.Name,
		"token_id":            authTok.Token.ID,
		"token_name":          authTok.Token.Name,
		"token_owner_user_id": authTok.Identity.ID,
		"target_server_names": cls.targetServerNames,
		"arguments":           cls.sanitizedArgs,
	}

	var created approvals.ApprovalRequest
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		req, err := approvals.CreateRequestTx(ctx, tx, approvals.CreateRequestInput{
			Kind:                approvals.KindMCPAction,
			RequesterUserID:     nil, // nil so solo admin can approve their own AI agent via human session
			RequesterMCPTokenID: &tokID,
			TargetServerIDs:     cls.targetServerIDs,
			Reason:              cls.reason,
			PayloadSummary:      summary,
			PayloadDigest:       digest,
			PayloadEnc:          payloadEnc,
		}, s.clock())
		if err != nil {
			return fmt.Errorf("create mcp approval request: %w", err)
		}
		created = req

		reqID := req.ID
		auditMeta := map[string]any{
			"approval_request_id": req.ID,
			"kind":                approvals.KindMCPAction,
			"mcp_token_id":        authTok.Token.ID,
			"mcp_token_prefix":    authTok.Token.TokenPrefix,
			"tool":                def.Name,
			"target_server_ids":   cls.targetServerIDs,
		}
		if remoteIP != "" {
			auditMeta["remote_ip"] = remoteIP
		}
		if err := s.writeApprovalAuditTx(ctx, tx, authTok.Identity.ID, audit.ActionApprovalRequested, &reqID, audit.OutcomeSuccess, audit.SourceMCP, auditMeta); err != nil {
			return err
		}
		if err := s.writeAuditTx(ctx, tx, authTok.Identity.ID, audit.ActionMCPToolCall, firstServerIDPtr(cls.targetServerIDs), audit.OutcomeSuccess, audit.SourceMCP, map[string]any{
			"mcp_token_id":        authTok.Token.ID,
			"mcp_token_prefix":    authTok.Token.TokenPrefix,
			"tool":                def.Name,
			"status":              "pending_approval",
			"approval_request_id": req.ID,
		}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if s.onApproval != nil {
		s.onApproval(ctx, created)
	}

	return map[string]any{
		"status":     "pending_approval",
		"request_id": created.ID,
		"expires_at": created.PendingExpiresAt.UTC().Format(time.RFC3339),
		"review_url": fmt.Sprintf("/security?tab=approvals&request=%d", created.ID),
	}, nil
}

func (s *Service) writeApprovalAuditTx(ctx context.Context, tx *sql.Tx, actorID int64, action string, resourceID *int64, outcome, source string, metadata map[string]any) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}
	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	var uid *int64
	if actorID > 0 {
		v := actorID
		uid = &v
	}
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        uid,
		Action:        action,
		ResourceType:  audit.ResourceTypeApprovalRequest,
		ResourceID:    resourceID,
		Outcome:       outcome,
		CorrelationID: corr,
		Source:        source,
		Metadata:      metadata,
		CreatedAt:     s.clock(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

// --- 28. get_approval_status (read-only, locked to calling MCP token) ---

type getApprovalStatusArgs struct {
	RequestID int64 `json:"request_id"`
}

func (s *Service) execGetApprovalStatus(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, error) {
	var args getApprovalStatusArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if args.RequestID <= 0 {
		return nil, fmt.Errorf("%w: request_id must be positive", ErrInvalidInput)
	}
	if s.approvals == nil {
		return nil, fmt.Errorf("approvals store is not configured")
	}

	req, err := s.approvals.GetRequest(ctx, args.RequestID)
	if errors.Is(err, approvals.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	// Strict anti-leak ownership lock: token may inspect ONLY its own requests.
	if req.RequesterMCPTokenID == nil || *req.RequesterMCPTokenID != authTok.Token.ID {
		return nil, ErrNotFound
	}

	var decidedAt *string
	if req.DecidedAt != nil && !req.DecidedAt.IsZero() {
		v := req.DecidedAt.UTC().Format(time.RFC3339)
		decidedAt = &v
	}
	var execSummary any
	if req.PayloadSummary != nil {
		execSummary = req.PayloadSummary["execution_summary"]
	}

	return map[string]any{
		"request_id":         req.ID,
		"status":             req.Status,
		"kind":               req.Kind,
		"pending_expires_at": req.PendingExpiresAt.UTC().Format(time.RFC3339),
		"decided_at":         decidedAt,
		"decision_note":      req.DecisionNote,
		"execution_ref_id":   req.ExecutionRefID,
		"execution_summary":  execSummary,
	}, nil
}

// VerifyApprovedActionDigest decrypts the encrypted payload and recomputes the
// canonical SHA-256 digest of a pending mcp_action approval request (including
// live runbook snapshot verification for execute_runbook).
func (s *Service) VerifyApprovedActionDigest(ctx context.Context, req approvals.ApprovalRequest) (string, error) {
	_, _, _, actual, err := s.decryptAndVerifyApprovedAction(ctx, req)
	if err != nil {
		return "", err
	}
	return actual, nil
}

func (s *Service) decryptAndVerifyApprovedAction(
	ctx context.Context,
	req approvals.ApprovalRequest,
) (toolName string, rawArgs []byte, rb *runbooks.Runbook, actualDigest string, err error) {
	if req.Kind != approvals.KindMCPAction {
		return "", nil, nil, "", fmt.Errorf("%w: expected mcp_action kind", approvals.ErrInvalidInput)
	}
	toolName, _ = req.PayloadSummary["tool_name"].(string)
	toolName = strings.ToLower(strings.TrimSpace(toolName))
	if toolName == "" {
		return "", nil, nil, "", approvals.ErrPayloadModified
	}
	if strings.TrimSpace(req.PayloadEnc) == "" {
		return "", nil, nil, "", approvals.ErrPayloadModified
	}
	if s.cipher == nil || !s.cipher.Available() {
		return "", nil, nil, "", ErrVaultUnavailable
	}
	rawArgs, err = s.cipher.Decrypt(req.PayloadEnc, approvals.PayloadAAD(approvals.KindMCPAction, req.PayloadDigest))
	if err != nil {
		return "", nil, nil, "", approvals.ErrPayloadModified
	}
	canonical := canonicalizeRawJSON(rawArgs)

	if toolName == "execute_runbook" {
		var args executeRunbookArgs
		if err := decodeStrictArgs(canonical, &args); err != nil || args.RunbookID <= 0 {
			return "", nil, nil, "", approvals.ErrPayloadModified
		}
		if s.runbooks == nil {
			return "", nil, nil, "", fmt.Errorf("runbooks service is not configured")
		}
		loaded, rbErr := s.runbooks.Get(ctx, args.RunbookID)
		if errors.Is(rbErr, runbooks.ErrNotFound) {
			return "", nil, nil, "", approvals.ErrPayloadModified
		}
		if rbErr != nil {
			return "", nil, nil, "", rbErr
		}
		if !loaded.MCPAllowed {
			return "", nil, nil, "", approvals.ErrPayloadModified
		}
		actualDigest = approvals.ComputeMCPRunbookActionDigest(
			toolName,
			req.TargetServerIDs,
			canonical,
			loaded.ID,
			loaded.Script,
			loaded.Interpreter,
			loaded.MCPAllowed,
		)
		if !approvals.VerifyDigest(req.PayloadDigest, actualDigest) {
			return "", nil, nil, "", approvals.ErrPayloadModified
		}
		rbCopy := loaded
		return toolName, canonical, &rbCopy, actualDigest, nil
	}

	actualDigest = approvals.ComputeMCPActionDigest(toolName, req.TargetServerIDs, canonical)
	if !approvals.VerifyDigest(req.PayloadDigest, actualDigest) {
		return "", nil, nil, "", approvals.ErrPayloadModified
	}
	return toolName, canonical, nil, actualDigest, nil
}

// ExecuteApprovedAction executes a human-approved mcp_action request after
// re-validating every CallTool security gate, live token/user/scope state,
// anti-TOCTOU payload digest, locked targets, and recording a fail-closed
// mcp.tool.call audit event.
func (s *Service) ExecuteApprovedAction(ctx context.Context, req approvals.ApprovalRequest) (string, map[string]any, error) {
	if !s.enabled {
		return "", nil, ErrMCPDisabled
	}
	toolName, rawArgs, rb, _, err := s.decryptAndVerifyApprovedAction(ctx, req)
	if err != nil {
		return "", nil, err
	}
	def, ok := LookupTool(toolName)
	if !ok {
		return "", nil, fmt.Errorf("%w: unknown tool %q", ErrInvalidInput, toolName)
	}
	if req.RequesterMCPTokenID == nil || *req.RequesterMCPTokenID <= 0 {
		return "", nil, fmt.Errorf("%w: missing requester_mcp_token_id", ErrInvalidInput)
	}

	tok, err := scanToken(s.db.QueryRowContext(ctx, sqlSelectMCPTokenByID, *req.RequesterMCPTokenID))
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrUnauthorized
	}
	if err != nil {
		return "", nil, fmt.Errorf("load mcp token %d: %w", *req.RequesterMCPTokenID, err)
	}
	if tok.RevokedAt != nil || !s.clock().Before(tok.ExpiresAt) {
		return "", nil, ErrUnauthorized
	}

	user, err := s.authStore.UserByID(ctx, tok.UserID)
	if errors.Is(err, auth.ErrNoUser) || user.Disabled() {
		return "", nil, ErrUnauthorized
	}
	if err != nil {
		return "", nil, fmt.Errorf("reload mcp token owner: %w", err)
	}

	authTok := AuthenticatedToken{
		Token:    tok,
		Identity: user.ToIdentity(),
	}
	redactedArgs := sanitizeArgumentsMap(rawArgs)
	if rb != nil {
		redactRunbookSecretArgs(redactedArgs, rb.Parameters)
	}
	auditServerID := firstServerIDPtr(req.TargetServerIDs)

	recordAudit := func(outcome string, serverID *int64, extra map[string]any) error {
		sid := serverID
		if sid == nil {
			sid = auditServerID
		}
		meta := map[string]any{
			"mcp_token_id":        authTok.Token.ID,
			"mcp_token_prefix":    authTok.Token.TokenPrefix,
			"tool":                def.Name,
			"approval_request_id": req.ID,
			"approved_execution":  true,
			"arguments":           redactedArgs,
		}
		if sid != nil {
			meta["server_id"] = *sid
		}
		for k, v := range extra {
			meta[k] = v
		}
		return s.runTx(ctx, func(tx *sql.Tx) error {
			return s.writeAuditTx(ctx, tx, authTok.Identity.ID, audit.ActionMCPToolCall, sid, outcome, audit.SourceMCP, meta)
		})
	}

	// Re-validate all CallTool gates live before execution.
	if _, disabled := s.disabledTools[def.Name]; disabled {
		if aErr := recordAudit(audit.OutcomeDenied, nil, map[string]any{"reason": "tool_disabled"}); aErr != nil {
			return "", nil, aErr
		}
		return "", nil, fmt.Errorf("%w: tool %q is disabled", ErrForbidden, def.Name)
	}
	if !authz.HasPermission(authTok.Identity.Role, def.RequiredPermission) {
		if aErr := recordAudit(audit.OutcomeDenied, nil, map[string]any{"reason": "insufficient_permissions"}); aErr != nil {
			return "", nil, aErr
		}
		return "", nil, fmt.Errorf("%w: insufficient permissions for %q", ErrForbidden, def.Name)
	}
	if !TokenHasScope(authTok.Token.Scopes, def.RequiredScope) {
		if aErr := recordAudit(audit.OutcomeDenied, nil, map[string]any{"reason": "missing_scope", "required_scope": def.RequiredScope}); aErr != nil {
			return "", nil, aErr
		}
		return "", nil, fmt.Errorf("%w: missing required scope %q for tool %q", ErrForbidden, def.RequiredScope, def.Name)
	}
	if len(authTok.Token.AllowedTools) > 0 && !containsTool(authTok.Token.AllowedTools, def.Name) {
		if aErr := recordAudit(audit.OutcomeDenied, nil, map[string]any{"reason": "token_scope_denied"}); aErr != nil {
			return "", nil, aErr
		}
		return "", nil, fmt.Errorf("%w: tool %q not permitted for this token", ErrForbidden, def.Name)
	}

	filter := authTok.Identity.ScopeFilter()
	if !filter.Unrestricted && len(req.TargetServerIDs) > 0 {
		if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
			for _, sid := range req.TargetServerIDs {
				if err := checkServerAccessTx(ctx, tx, filter, sid); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			if aErr := recordAudit(audit.OutcomeDenied, nil, map[string]any{"reason": "scope_denied"}); aErr != nil {
				return "", nil, aErr
			}
			return "", nil, ErrForbidden
		}
	}

	effMaxBlast := tok.MaxBlastRadius
	if effMaxBlast <= 0 {
		effMaxBlast = approvals.DefaultMaxBlastRadius
	}
	if len(req.TargetServerIDs) > effMaxBlast {
		if aErr := recordAudit(audit.OutcomeDenied, nil, map[string]any{"reason": "blast_radius_exceeded"}); aErr != nil {
			return "", nil, aErr
		}
		return "", nil, fmt.Errorf("%w: blast_radius_exceeded", ErrForbidden)
	}

	scopedCtx := withApprovedAction(auth.WithScopeFilter(ctx, filter))

	var (
		res          any
		serverIDUsed *int64
		execErr      error
	)
	if def.Name == "execute_runbook" {
		res, execErr = s.execApprovedRunbook(scopedCtx, authTok, rb, req.TargetServerIDs, rawArgs)
	} else {
		res, serverIDUsed, execErr = s.executeTool(scopedCtx, authTok, def.Name, json.RawMessage(rawArgs))
	}
	if execErr != nil {
		outcome := audit.OutcomeFailed
		if errors.Is(execErr, ErrForbidden) {
			outcome = audit.OutcomeDenied
		}
		if aErr := recordAudit(outcome, serverIDUsed, map[string]any{"reason": classifyAuditReason(execErr)}); aErr != nil {
			return "", nil, aErr
		}
		return "", nil, execErr
	}

	if aErr := recordAudit(audit.OutcomeSuccess, serverIDUsed, nil); aErr != nil {
		return "", nil, aErr
	}

	refID, summary := summarizeMCPExecutionResult(def.Name, res)
	return refID, summary, nil
}

func (s *Service) execApprovedRunbook(
	ctx context.Context,
	authTok AuthenticatedToken,
	rb *runbooks.Runbook,
	lockedTargetIDs []int64,
	rawArgs []byte,
) (any, error) {
	if rb == nil || s.runbooks == nil {
		return nil, fmt.Errorf("runbooks service is not configured")
	}
	var args executeRunbookArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if len(lockedTargetIDs) == 0 {
		return nil, fmt.Errorf("%w: no locked target servers", ErrInvalidInput)
	}
	expectedScript := rb.Script
	expectedInterpreter := rb.Interpreter
	actor := runbooks.Actor{
		ID:       authTok.Identity.ID,
		Username: authTok.Identity.Username,
		Role:     authTok.Identity.Role,
	}
	detail, err := s.runbooks.Execute(ctx, actor, rb.ID, runbooks.ExecuteRequest{
		ScopeType:           runbooks.ScopeCustom,
		ScopeID:             nil,
		ServerIDs:           lockedTargetIDs,
		ParameterValues:     args.Parameters,
		ExpectedScript:      &expectedScript,
		ExpectedInterpreter: &expectedInterpreter,
	})
	if err != nil {
		switch {
		case errors.Is(err, runbooks.ErrPayloadModified):
			return nil, approvals.ErrPayloadModified
		case errors.Is(err, runbooks.ErrInvalidInput), errors.Is(err, runbooks.ErrInvalidReference):
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		case errors.Is(err, runbooks.ErrForbidden):
			return nil, ErrForbidden
		case errors.Is(err, runbooks.ErrNotFound):
			return nil, ErrNotFound
		case errors.Is(err, runbooks.ErrAuditUnavailable):
			return nil, ErrAuditUnavailable
		default:
			return nil, err
		}
	}
	return map[string]any{"execution": detail}, nil
}

func summarizeMCPExecutionResult(toolName string, res any) (string, map[string]any) {
	summary := map[string]any{
		"tool":   toolName,
		"status": "executed",
	}
	refID := "mcp:" + toolName

	m, ok := res.(map[string]any)
	if !ok {
		return refID, summary
	}
	if execAny, ok := m["execution"]; ok {
		if det, ok := execAny.(runbooks.RunDetail); ok {
			refID = fmt.Sprintf("runbook_run:%d", det.Run.ID)
			summary["run_id"] = det.Run.ID
			summary["run_status"] = det.Run.Status
			summary["target_count"] = det.Run.TargetCount
			return refID, summary
		}
	}
	if snzAny, ok := m["snooze"]; ok {
		if snz, ok := snzAny.(alerts.AlertSnooze); ok {
			refID = fmt.Sprintf("snooze:%d", snz.ID)
			summary["snooze_id"] = snz.ID
			return refID, summary
		}
	}
	if winAny, ok := m["window"]; ok {
		if win, ok := winAny.(maintenance.WindowView); ok {
			refID = fmt.Sprintf("maintenance_window:%d", win.ID)
			summary["window_id"] = win.ID
			return refID, summary
		}
	}
	if wid, ok := m["window_id"].(int64); ok && wid > 0 {
		refID = fmt.Sprintf("maintenance_window:%d", wid)
		summary["window_id"] = wid
		summary["deleted"] = true
		return refID, summary
	}
	return refID, summary
}

func (s *Service) resolveTargetServersForScope(
	ctx context.Context,
	filter auth.AccessScopeFilter,
	scopeType string,
	scopeID *int64,
	customIDs []int64,
) ([]int64, []string, error) {
	st := strings.ToLower(strings.TrimSpace(scopeType))
	switch st {
	case "server":
		if scopeID == nil || *scopeID <= 0 {
			return nil, nil, fmt.Errorf("%w: target/scope id is required", ErrInvalidInput)
		}
		if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
			return checkServerAccessTx(ctx, tx, filter, *scopeID)
		}); err != nil {
			return nil, nil, err
		}
		return s.resolveServerNamesByIDs(ctx, []int64{*scopeID})
	case "group":
		if scopeID == nil || *scopeID <= 0 {
			return nil, nil, fmt.Errorf("%w: group id is required", ErrInvalidInput)
		}
		if !filter.Unrestricted && !filter.HasGroup(*scopeID) {
			return nil, nil, ErrForbidden
		}
		return s.resolveServersByGroup(ctx, *scopeID)
	case "tag":
		if scopeID == nil || *scopeID <= 0 {
			return nil, nil, fmt.Errorf("%w: tag id is required", ErrInvalidInput)
		}
		if !filter.Unrestricted && !filter.HasTag(*scopeID) {
			return nil, nil, ErrForbidden
		}
		return s.resolveServersByTag(ctx, *scopeID)
	case "custom":
		if len(customIDs) == 0 {
			return nil, nil, fmt.Errorf("%w: server_ids required for custom scope", ErrInvalidInput)
		}
		if !filter.Unrestricted {
			if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
				for _, sid := range customIDs {
					if err := checkServerAccessTx(ctx, tx, filter, sid); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return nil, nil, err
			}
		}
		return s.resolveServerNamesByIDs(ctx, customIDs)
	case "all":
		if !filter.Unrestricted {
			return nil, nil, fmt.Errorf("%w: scope_type=all requires unrestricted access scope", ErrForbidden)
		}
		return s.resolveAllServers(ctx, filter)
	default:
		return nil, nil, fmt.Errorf("%w: invalid target scope %q", ErrInvalidInput, scopeType)
	}
}

func (s *Service) resolveServerNamesByIDs(ctx context.Context, ids []int64) ([]int64, []string, error) {
	if len(ids) == 0 {
		return []int64{}, []string{}, nil
	}
	rows, err := s.db.QueryContext(ctx, sqlSelectServerNamesByIDs, ids)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	return scanServerIDsAndNames(rows)
}

func (s *Service) resolveServersByGroup(ctx context.Context, groupID int64) ([]int64, []string, error) {
	rows, err := s.db.QueryContext(ctx, sqlSelectServersByGroup, groupID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	return scanServerIDsAndNames(rows)
}

func (s *Service) resolveServersByTag(ctx context.Context, tagID int64) ([]int64, []string, error) {
	rows, err := s.db.QueryContext(ctx, sqlSelectServersByTag, tagID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	return scanServerIDsAndNames(rows)
}

func (s *Service) resolveAllServers(ctx context.Context, filter auth.AccessScopeFilter) ([]int64, []string, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if filter.Unrestricted {
		rows, err = s.db.QueryContext(ctx, sqlSelectAllServers)
	} else {
		gIDs := filter.GroupIDs
		if gIDs == nil {
			gIDs = []int64{}
		}
		tIDs := filter.TagIDs
		if tIDs == nil {
			tIDs = []int64{}
		}
		rows, err = s.db.QueryContext(ctx, sqlSelectScopedServers, gIDs, tIDs)
	}
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	return scanServerIDsAndNames(rows)
}

func scanServerIDsAndNames(rows *sql.Rows) ([]int64, []string, error) {
	ids := make([]int64, 0)
	names := make([]string, 0)
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return ids, names, nil
}

func canonicalizeRawJSON(raw json.RawMessage) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []byte("{}")
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err == nil {
		if encoded, err := json.Marshal(parsed); err == nil {
			return encoded
		}
	}
	return trimmed
}

func sanitizeArgumentsMap(raw []byte) map[string]any {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed == nil {
		return map[string]any{}
	}
	return redactSecretKeys(parsed)
}

var sensitiveKeyTokens = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"api_key",
	"apikey",
	"private_key",
	"passphrase",
	"authorization",
	"cookie",
	"credential",
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func redactSecretKeys(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactSecretValue(v)
	}
	return out
}

func redactSecretValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return redactSecretKeys(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactSecretValue(item)
		}
		return out
	default:
		return v
	}
}

func redactRunbookSecretArgs(sanitizedArgs map[string]any, params []runbooks.ParameterDef) {
	paramMap, ok := sanitizedArgs["parameters"].(map[string]any)
	if !ok {
		return
	}
	for _, pDef := range params {
		if pDef.Secret {
			if _, exists := paramMap[pDef.Name]; exists {
				paramMap[pDef.Name] = runbooks.RedactedParamValue
			}
		}
	}
}

func firstServerIDPtr(ids []int64) *int64 {
	if len(ids) == 0 {
		return nil
	}
	v := ids[0]
	return &v
}
