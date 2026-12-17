package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"suar/internal/authz"
)

// TriageSummaryToolDefinition returns the read-only MCP tool definition for
// reading persisted server diagnostic triage summaries from PostgreSQL.
func TriageSummaryToolDefinition() ToolDefinition {
	return ToolDefinition{
		Name:               "get_server_triage_summary",
		Description:        "Get recent persisted diagnostic triage runs (dmesg, SSH brute-force, failed systemd services) for a server from PostgreSQL (read-only, zero SSH).",
		RequiredPermission: authz.ServersRead,
		Annotations:        readOnlyAnnotations,
		InputSchema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"server_id"},
			"properties": map[string]any{
				"server_id": map[string]any{
					"description": "Target server ID (positive integer or numeric string).",
					"oneOf": []map[string]any{
						{"type": "integer", "minimum": 1},
						{"type": "string", "pattern": "^[0-9]+$"},
					},
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of recent triage runs to return (1..20, default 5).",
					"minimum":     1,
					"maximum":     20,
				},
			},
		},
	}
}

type triageSummaryArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Limit    *int         `json:"limit"`
}

type mcpTriageRunDTO struct {
	ID                int64            `json:"id"`
	ScheduleID        *int64           `json:"schedule_id,omitempty"`
	TriggerSource     string           `json:"trigger_source"`
	TriggeredByUserID *int64           `json:"triggered_by_user_id,omitempty"`
	OverallStatus     string           `json:"overall_status"`
	WindowHours       int              `json:"window_hours"`
	ChecksRequested   []string         `json:"checks_requested"`
	Results           []map[string]any `json:"results"`
	SummaryText       string           `json:"summary_text"`
	StartedAt         string           `json:"started_at"`
	CompletedAt       string           `json:"completed_at"`
	DurationMS        int64            `json:"duration_ms"`
}

// execGetServerTriageSummary reads persisted triage runs for a single scoped
// server from PostgreSQL in a read-only transaction without touching SSH.
func (s *Service) execGetServerTriageSummary(ctx context.Context, authTok AuthenticatedToken, raw json.RawMessage) (any, error) {
	if !authz.HasPermission(authTok.Identity.Role, authz.ServersRead) {
		return nil, fmt.Errorf("%w: insufficient permissions for %q", ErrForbidden, "get_server_triage_summary")
	}

	var args triageSummaryArgs
	if err := decodeStrictArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	limit := 5
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 20 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 20", ErrInvalidInput)
		}
		limit = *args.Limit
	}

	serverID := int64(*args.ServerID)
	filter := authTok.Identity.ScopeFilter()

	var (
		serverName string
		hostname   string
		runs       []mcpTriageRunDTO
	)

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT name, hostname FROM servers WHERE id = $1`, serverID).Scan(&serverName, &hostname); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("query triage server: %w", err)
		}

		rows, err := tx.QueryContext(ctx, `
			SELECT id, schedule_id, trigger_source, triggered_by_user_id,
				overall_status, window_hours, checks_requested, results,
				summary_text, started_at, completed_at, duration_ms
			FROM triage_runs
			WHERE server_id = $1
			ORDER BY completed_at DESC, id DESC
			LIMIT $2`, serverID, limit)
		if err != nil {
			return fmt.Errorf("query triage runs: %w", err)
		}
		defer rows.Close()

		runs = make([]mcpTriageRunDTO, 0)
		for rows.Next() {
			var (
				dto         mcpTriageRunDTO
				scheduleID  sql.NullInt64
				triggeredBy sql.NullInt64
				checksRaw   []byte
				resultsRaw  []byte
				startedAt   time.Time
				completedAt time.Time
			)
			if err := rows.Scan(
				&dto.ID, &scheduleID, &dto.TriggerSource, &triggeredBy,
				&dto.OverallStatus, &dto.WindowHours, &checksRaw, &resultsRaw,
				&dto.SummaryText, &startedAt, &completedAt, &dto.DurationMS,
			); err != nil {
				return fmt.Errorf("scan triage run: %w", err)
			}
			dto.ScheduleID = nullInt64Ptr(scheduleID)
			dto.TriggeredByUserID = nullInt64Ptr(triggeredBy)
			dto.StartedAt = startedAt.UTC().Format(time.RFC3339)
			dto.CompletedAt = completedAt.UTC().Format(time.RFC3339)

			dto.ChecksRequested = []string{}
			if len(checksRaw) > 0 {
				if err := json.Unmarshal(checksRaw, &dto.ChecksRequested); err != nil {
					return fmt.Errorf("decode checks_requested: %w", err)
				}
			}
			dto.Results = []map[string]any{}
			if len(resultsRaw) > 0 {
				if err := json.Unmarshal(resultsRaw, &dto.Results); err != nil {
					return fmt.Errorf("decode triage results: %w", err)
				}
			}
			runs = append(runs, dto)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}

	var latestRun *mcpTriageRunDTO
	if len(runs) > 0 {
		latest := runs[0]
		latestRun = &latest
	}

	return map[string]any{
		"server_id":      serverID,
		"server_name":    serverName,
		"hostname":       hostname,
		"latest_run":     latestRun,
		"runs":           runs,
		"total_returned": len(runs),
	}, nil
}
