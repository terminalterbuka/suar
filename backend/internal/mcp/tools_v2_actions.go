package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/alerts"
	"suar/internal/forensics"
	"suar/internal/logs"
	"suar/internal/maintenance"
	"suar/internal/runbooks"
	"suar/internal/triage"
)

const (
	maxMCPLogLines = 200
	maxMCPLogBytes = 64 << 10 // 64 KiB cap
)

// --- 19. get_runtime_logs (scope: logs:read) ---

type getRuntimeLogsArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Source   string       `json:"source"`
	Target   string       `json:"target"`
	Lines    *int         `json:"lines"`
}

func (s *Service) execGetRuntimeLogs(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, *int64, error) {
	var args getRuntimeLogsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)
	lines := 100
	if args.Lines != nil {
		if *args.Lines < 1 || *args.Lines > maxMCPLogLines {
			return nil, &serverID, fmt.Errorf("%w: lines must be between 1 and %d", ErrInvalidInput, maxMCPLogLines)
		}
		lines = *args.Lines
	}

	filter := authTok.Identity.ScopeFilter()
	if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		return checkServerAccessTx(ctx, tx, filter, serverID)
	}); err != nil {
		return nil, &serverID, err
	}

	if s.logs == nil {
		return nil, &serverID, fmt.Errorf("logs service is not configured")
	}

	res, err := s.logs.GetSnapshot(ctx, authTok.Identity.ID, serverID, logs.SnapshotRequest{
		Source: logs.Source(strings.ToLower(strings.TrimSpace(args.Source))),
		Target: strings.TrimSpace(args.Target),
		Lines:  lines,
	})
	if err != nil {
		if errors.Is(err, logs.ErrInvalidParams) {
			return nil, &serverID, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if errors.Is(err, logs.ErrTargetNotFound) {
			return nil, &serverID, ErrNotFound
		}
		return nil, &serverID, err
	}

	// Enforce strict 64 KiB UTF-8 output cap on returned log lines.
	bounded := make([]logs.LogLine, 0, len(res.Lines))
	totalBytes := 0
	truncated := res.Truncated
	for _, ln := range res.Lines {
		if len(bounded) >= maxMCPLogLines {
			truncated = true
			break
		}
		lineBytes := len(ln.Text) + len(ln.Timestamp) + len(ln.Stream)
		if totalBytes+lineBytes > maxMCPLogBytes {
			truncated = true
			break
		}
		totalBytes += lineBytes
		bounded = append(bounded, ln)
	}
	res.Lines = bounded
	res.Truncated = truncated

	return map[string]any{
		"server_id": serverID,
		"snapshot":  res,
	}, &serverID, nil
}

// --- 20. run_server_triage (scope: triage:run) ---

type runServerTriageArgs struct {
	ServerID    *ServerIDArg `json:"server_id"`
	WindowHours *int         `json:"window_hours"`
	Checks      []string     `json:"checks"`
}

func (s *Service) execRunServerTriage(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, *int64, error) {
	var args runServerTriageArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)
	var windowHours *int
	if args.WindowHours != nil {
		if *args.WindowHours < 1 || *args.WindowHours > 168 {
			return nil, &serverID, fmt.Errorf("%w: window_hours must be between 1 and 168", ErrInvalidInput)
		}
		v := *args.WindowHours
		windowHours = &v
	}

	filter := authTok.Identity.ScopeFilter()
	if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		return checkServerAccessTx(ctx, tx, filter, serverID)
	}); err != nil {
		return nil, &serverID, err
	}

	if s.triage == nil {
		return nil, &serverID, fmt.Errorf("triage service is not configured")
	}

	actorID := authTok.Identity.ID
	run, err := s.triage.RunServerTriage(ctx, &actorID, serverID, triage.TriggerManual, nil, triage.RunServerRequest{
		WindowHours: windowHours,
		Checks:      args.Checks,
	})
	if err != nil {
		if errors.Is(err, triage.ErrInvalidInput) {
			return nil, &serverID, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if errors.Is(err, triage.ErrAuditUnavailable) {
			return nil, &serverID, ErrAuditUnavailable
		}
		return nil, &serverID, err
	}
	return map[string]any{
		"server_id": serverID,
		"run":       run,
	}, &serverID, nil
}

// --- 21. snooze_alert (scope: alerts:manage) ---

type snoozeAlertArgs struct {
	ScopeType       string `json:"scope_type"`
	TargetID        int64  `json:"target_id"`
	DurationMinutes int    `json:"duration_minutes"`
	Reason          string `json:"reason"`
}

func (s *Service) execSnoozeAlert(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, *int64, error) {
	var args snoozeAlertArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	scopeType := strings.ToLower(strings.TrimSpace(args.ScopeType))
	if scopeType != alerts.SnoozeScopeServer && scopeType != alerts.SnoozeScopeGroup {
		return nil, nil, fmt.Errorf("%w: scope_type must be server or group", ErrInvalidInput)
	}
	if args.TargetID <= 0 {
		return nil, nil, fmt.Errorf("%w: target_id must be positive", ErrInvalidInput)
	}
	if args.DurationMinutes < 1 || args.DurationMinutes > 10080 {
		return nil, nil, fmt.Errorf("%w: duration_minutes must be between 1 and 10080", ErrInvalidInput)
	}

	filter := authTok.Identity.ScopeFilter()
	var auditServerID *int64
	if scopeType == alerts.SnoozeScopeServer {
		sid := args.TargetID
		auditServerID = &sid
		if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
			return checkServerAccessTx(ctx, tx, filter, sid)
		}); err != nil {
			return nil, auditServerID, err
		}
	} else if !filter.Unrestricted && !filter.HasGroup(args.TargetID) {
		return nil, nil, ErrForbidden
	}

	if s.snoozes == nil {
		return nil, auditServerID, fmt.Errorf("alert snooze service is not configured")
	}

	actorID := authTok.Identity.ID
	dur := args.DurationMinutes
	created, err := s.snoozes.CreateSnooze(ctx, alerts.CreateSnoozeInput{
		ScopeType:       scopeType,
		TargetID:        args.TargetID,
		DurationMinutes: &dur,
		Reason:          strings.TrimSpace(args.Reason),
		CreatedBy:       &actorID,
	})
	if err != nil {
		if errors.Is(err, alerts.ErrInvalidSnooze) {
			return nil, auditServerID, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if errors.Is(err, alerts.ErrSnoozeNotFound) {
			return nil, auditServerID, ErrNotFound
		}
		return nil, auditServerID, err
	}
	return map[string]any{"snooze": created}, auditServerID, nil
}

// --- 22. unsnooze_alert (scope: alerts:manage) ---

type unsnoozeAlertArgs struct {
	SnoozeID int64 `json:"snooze_id"`
}

func (s *Service) execUnsnoozeAlert(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, *int64, error) {
	var args unsnoozeAlertArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.SnoozeID <= 0 {
		return nil, nil, fmt.Errorf("%w: snooze_id must be positive", ErrInvalidInput)
	}
	if s.snoozes == nil {
		return nil, nil, fmt.Errorf("alert snooze service is not configured")
	}

	existing, err := s.snoozes.GetSnooze(ctx, args.SnoozeID)
	if errors.Is(err, alerts.ErrSnoozeNotFound) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}

	filter := authTok.Identity.ScopeFilter()
	var auditServerID *int64
	if existing.ScopeType == alerts.SnoozeScopeServer {
		sid := existing.TargetID
		auditServerID = &sid
		if !filter.Unrestricted {
			if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
				return checkServerAccessTx(ctx, tx, filter, sid)
			}); err != nil {
				return nil, nil, ErrForbidden
			}
		}
	} else if existing.ScopeType == alerts.SnoozeScopeGroup {
		if !filter.Unrestricted && !filter.HasGroup(existing.TargetID) {
			return nil, nil, ErrForbidden
		}
	}

	actorID := authTok.Identity.ID
	cleared, err := s.snoozes.ClearSnooze(ctx, args.SnoozeID, &actorID)
	if errors.Is(err, alerts.ErrSnoozeNotFound) {
		return nil, auditServerID, ErrNotFound
	}
	if err != nil {
		return nil, auditServerID, err
	}
	return map[string]any{"snooze": cleared}, auditServerID, nil
}

// --- 23. update_incident_postmortem (scope: alerts:manage) ---

type updatePostmortemArgs struct {
	EventID     int64  `json:"event_id"`
	Status      string `json:"status"`
	Summary     string `json:"summary"`
	RootCause   string `json:"root_cause"`
	Impact      string `json:"impact"`
	Remediation string `json:"remediation"`
	Notes       string `json:"notes"`
}

func (s *Service) execUpdateIncidentPostmortem(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, *int64, error) {
	var args updatePostmortemArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.EventID <= 0 {
		return nil, nil, fmt.Errorf("%w: event_id must be positive", ErrInvalidInput)
	}
	if s.forensics == nil {
		return nil, nil, fmt.Errorf("forensics service is not configured")
	}

	ev, err := s.forensics.GetEvent(ctx, args.EventID)
	if errors.Is(err, forensics.ErrNotFound) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	filter := authTok.Identity.ScopeFilter()
	if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		return checkServerAccessTx(ctx, tx, filter, ev.ServerID)
	}); err != nil {
		return nil, &ev.ServerID, err
	}

	actorID := authTok.Identity.ID
	pm, err := s.forensics.UpsertPostmortem(ctx, ev.ID, ev.ServerID, &actorID, forensics.UpsertPostmortemInput{
		Status:      args.Status,
		Summary:     args.Summary,
		RootCause:   args.RootCause,
		Impact:      args.Impact,
		Remediation: args.Remediation,
		Notes:       args.Notes,
	})
	if err != nil {
		if errors.Is(err, forensics.ErrInvalidInput) {
			return nil, &ev.ServerID, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if errors.Is(err, forensics.ErrAuditUnavailable) {
			return nil, &ev.ServerID, ErrAuditUnavailable
		}
		return nil, &ev.ServerID, err
	}
	return map[string]any{"postmortem": pm}, &ev.ServerID, nil
}

// --- 24/25/26. maintenance window mutations (scope: maintenance:manage) ---

type maintenanceUpsertArgs struct {
	WindowID        int64   `json:"window_id"`
	Name            string  `json:"name"`
	Description     string  `json:"description"`
	Enabled         *bool   `json:"enabled"`
	ScheduleType    string  `json:"schedule_type"`
	StartsAt        *string `json:"starts_at"`
	EndsAt          *string `json:"ends_at"`
	CronExpr        *string `json:"cron_expr"`
	DurationMinutes *int    `json:"duration_minutes"`
	Timezone        string  `json:"timezone"`
	TargetType      string  `json:"target_type"`
	TargetID        *int64  `json:"target_id"`
	SuppressAlerts  *bool   `json:"suppress_alerts"`
	ExcludeFromSLA  *bool   `json:"exclude_from_sla"`
}

func parseMaintenanceUpsertArgs(args maintenanceUpsertArgs) (maintenance.UpsertInput, error) {
	enabled := true
	if args.Enabled != nil {
		enabled = *args.Enabled
	}
	suppressAlerts := true
	if args.SuppressAlerts != nil {
		suppressAlerts = *args.SuppressAlerts
	}
	excludeFromSLA := true
	if args.ExcludeFromSLA != nil {
		excludeFromSLA = *args.ExcludeFromSLA
	}
	var startsAt, endsAt *time.Time
	if args.StartsAt != nil && strings.TrimSpace(*args.StartsAt) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*args.StartsAt))
		if err != nil {
			return maintenance.UpsertInput{}, fmt.Errorf("%w: starts_at must be RFC3339", ErrInvalidInput)
		}
		u := t.UTC()
		startsAt = &u
	}
	if args.EndsAt != nil && strings.TrimSpace(*args.EndsAt) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*args.EndsAt))
		if err != nil {
			return maintenance.UpsertInput{}, fmt.Errorf("%w: ends_at must be RFC3339", ErrInvalidInput)
		}
		u := t.UTC()
		endsAt = &u
	}
	return maintenance.UpsertInput{
		Name:            args.Name,
		Description:     args.Description,
		Enabled:         enabled,
		ScheduleType:    args.ScheduleType,
		StartsAt:        startsAt,
		EndsAt:          endsAt,
		CronExpr:        args.CronExpr,
		DurationMinutes: args.DurationMinutes,
		Timezone:        args.Timezone,
		TargetType:      args.TargetType,
		TargetID:        args.TargetID,
		SuppressAlerts:  suppressAlerts,
		ExcludeFromSLA:  excludeFromSLA,
	}, nil
}

func (s *Service) execCreateMaintenanceWindow(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, error) {
	var args maintenanceUpsertArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if s.maintenance == nil {
		return nil, fmt.Errorf("maintenance service is not configured")
	}
	in, err := parseMaintenanceUpsertArgs(args)
	if err != nil {
		return nil, err
	}
	filter := authTok.Identity.ScopeFilter()
	if in.TargetType == maintenance.TargetTypeAll && !filter.Unrestricted {
		return nil, fmt.Errorf("%w: target_type=all requires unrestricted access scope", ErrForbidden)
	}
	if !s.canAccessMaintenanceTarget(ctx, filter, in.TargetType, in.TargetID) {
		return nil, ErrForbidden
	}

	actorID := authTok.Identity.ID
	created, err := s.maintenance.Create(ctx, &actorID, in)
	if err != nil {
		return nil, mapMaintenanceErr(err)
	}
	return map[string]any{"window": created}, nil
}

func (s *Service) execUpdateMaintenanceWindow(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, error) {
	var args maintenanceUpsertArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if args.WindowID <= 0 {
		return nil, fmt.Errorf("%w: window_id must be positive", ErrInvalidInput)
	}
	if s.maintenance == nil {
		return nil, fmt.Errorf("maintenance service is not configured")
	}
	in, err := parseMaintenanceUpsertArgs(args)
	if err != nil {
		return nil, err
	}
	existing, err := s.maintenance.Get(ctx, args.WindowID)
	if err != nil {
		return nil, mapMaintenanceErr(err)
	}
	filter := authTok.Identity.ScopeFilter()
	if !s.canAccessMaintenanceTarget(ctx, filter, existing.TargetType, existing.TargetID) {
		return nil, ErrForbidden
	}
	if in.TargetType == maintenance.TargetTypeAll && !filter.Unrestricted {
		return nil, fmt.Errorf("%w: target_type=all requires unrestricted access scope", ErrForbidden)
	}
	if !s.canAccessMaintenanceTarget(ctx, filter, in.TargetType, in.TargetID) {
		return nil, ErrForbidden
	}

	actorID := authTok.Identity.ID
	updated, err := s.maintenance.Update(ctx, &actorID, args.WindowID, in)
	if err != nil {
		return nil, mapMaintenanceErr(err)
	}
	return map[string]any{"window": updated}, nil
}

type deleteMaintenanceArgs struct {
	WindowID int64 `json:"window_id"`
}

func (s *Service) execDeleteMaintenanceWindow(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, error) {
	var args deleteMaintenanceArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if args.WindowID <= 0 {
		return nil, fmt.Errorf("%w: window_id must be positive", ErrInvalidInput)
	}
	if s.maintenance == nil {
		return nil, fmt.Errorf("maintenance service is not configured")
	}
	existing, err := s.maintenance.Get(ctx, args.WindowID)
	if err != nil {
		return nil, mapMaintenanceErr(err)
	}
	filter := authTok.Identity.ScopeFilter()
	if !s.canAccessMaintenanceTarget(ctx, filter, existing.TargetType, existing.TargetID) {
		return nil, ErrForbidden
	}

	actorID := authTok.Identity.ID
	if err := s.maintenance.Delete(ctx, &actorID, args.WindowID); err != nil {
		return nil, mapMaintenanceErr(err)
	}
	return map[string]any{"deleted": true, "window_id": args.WindowID}, nil
}

func mapMaintenanceErr(err error) error {
	switch {
	case errors.Is(err, maintenance.ErrInvalidInput):
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	case errors.Is(err, maintenance.ErrNotFound), errors.Is(err, maintenance.ErrTargetNotFound):
		return ErrNotFound
	case errors.Is(err, maintenance.ErrAuditUnavailable):
		return ErrAuditUnavailable
	default:
		return err
	}
}

// --- 27. execute_runbook (scope: runbooks:execute + runbook.mcp_allowed == true) ---

type executeRunbookArgs struct {
	RunbookID  int64             `json:"runbook_id"`
	ScopeType  string            `json:"scope_type"`
	ScopeID    *int64            `json:"scope_id"`
	ServerIDs  []int64           `json:"server_ids"`
	Parameters map[string]string `json:"parameters"`
}

func (s *Service) execExecuteRunbook(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, error) {
	var args executeRunbookArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if args.RunbookID <= 0 {
		return nil, fmt.Errorf("%w: runbook_id must be positive", ErrInvalidInput)
	}
	if s.runbooks == nil {
		return nil, fmt.Errorf("runbooks service is not configured")
	}

	rb, err := s.runbooks.Get(ctx, args.RunbookID)
	if errors.Is(err, runbooks.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	// Double-lock enforcement: even with runbooks:execute scope, a runbook MUST
	// be explicitly opted in via mcp_allowed = true.
	if !rb.MCPAllowed {
		return nil, fmt.Errorf("%w: mcp_not_allowed: runbook %d is not enabled for MCP execution", ErrForbidden, rb.ID)
	}

	scopeType := strings.TrimSpace(args.ScopeType)
	scopeID := args.ScopeID
	if scopeType == "" {
		scopeType = rb.DefaultScopeType
		scopeID = rb.DefaultScopeID
	}

	filter := authTok.Identity.ScopeFilter()
	if !filter.Unrestricted {
		switch scopeType {
		case runbooks.ScopeAll:
			return nil, fmt.Errorf("%w: scope_type=all requires unrestricted access scope", ErrForbidden)
		case runbooks.ScopeGroup:
			if scopeID == nil || !filter.HasGroup(*scopeID) {
				return nil, ErrForbidden
			}
		case runbooks.ScopeTag:
			if scopeID == nil || !filter.HasTag(*scopeID) {
				return nil, ErrForbidden
			}
		case runbooks.ScopeServer:
			if scopeID == nil {
				return nil, ErrForbidden
			}
			if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
				return checkServerAccessTx(ctx, tx, filter, *scopeID)
			}); err != nil {
				return nil, err
			}
		case runbooks.ScopeCustom:
			if len(args.ServerIDs) == 0 {
				return nil, fmt.Errorf("%w: server_ids required for custom scope", ErrInvalidInput)
			}
			if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
				for _, sid := range args.ServerIDs {
					if err := checkServerAccessTx(ctx, tx, filter, sid); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return nil, err
			}
		}
	}

	// Defense-in-depth: direct unapproved calls may never bypass runbook HITL or server JIT policies.
	if !isApprovedAction(ctx) {
		if rb.RequireApproval {
			return nil, fmt.Errorf("%w: approval_required: runbook %d requires human approval", ErrForbidden, rb.ID)
		}
		targetIDs, _, resolveErr := s.resolveTargetServersForScope(ctx, filter, scopeType, scopeID, args.ServerIDs)
		if resolveErr != nil {
			return nil, resolveErr
		}
		needsJIT, jitErr := s.targetsRequireRunbookJIT(ctx, authTok.Identity.ID, authTok.Identity.Role, targetIDs)
		if jitErr != nil {
			return nil, jitErr
		}
		if needsJIT {
			return nil, fmt.Errorf("%w: jit_approval_required: target server requires active JIT approval", ErrForbidden)
		}
	}

	actor := runbooks.Actor{
		ID:       authTok.Identity.ID,
		Username: authTok.Identity.Username,
		Role:     authTok.Identity.Role,
	}
	detail, err := s.runbooks.Execute(ctx, actor, rb.ID, runbooks.ExecuteRequest{
		ScopeType:       scopeType,
		ScopeID:         scopeID,
		ServerIDs:       args.ServerIDs,
		ParameterValues: args.Parameters,
	})
	if err != nil {
		switch {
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
