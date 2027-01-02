package runbooks

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
)

type auditWriter interface {
	Insert(ctx context.Context, e audit.Event) error
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

type dbExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type resolvedTarget struct {
	ServerID   int64
	ServerName string
}

// Store persists runbooks, runs, targets, and fail-closed audit records in PostgreSQL.
type Store struct {
	db    *sql.DB
	audit auditWriter
	now   func() time.Time
}

// NewStore constructs a runbooks store.
func NewStore(db *sql.DB, a auditWriter) *Store {
	return &Store{
		db:    db,
		audit: a,
		now:   time.Now,
	}
}

func (s *Store) clock() time.Time {
	return s.now().UTC()
}

func (s *Store) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyDBError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return classifyDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return classifyDBError(err)
	}
	committed = true
	return nil
}

func newCorrelationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Store) writeAuditTx(ctx context.Context, tx *sql.Tx, actor Actor, action, resourceType string, resourceID *int64, outcome string, metadata map[string]any) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}
	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: correlation id: %v", ErrAuditUnavailable, err)
	}
	var uid *int64
	if actor.ID > 0 {
		v := actor.ID
		uid = &v
	}
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        uid,
		Action:        action,
		ResourceType:  resourceType,
		ResourceID:    resourceID,
		Outcome:       outcome,
		CorrelationID: corr,
		Metadata:      metadata,
		CreatedAt:     s.clock(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRunbook(row rowScanner) (Runbook, error) {
	var (
		rb             Runbook
		defaultScopeID sql.NullInt64
		paramsRaw      []byte
		createdBy      sql.NullInt64
		updatedBy      sql.NullInt64
		createdAt      time.Time
		updatedAt      time.Time
	)
	if err := row.Scan(
		&rb.ID, &rb.Name, &rb.Description, &rb.Script, &rb.Interpreter,
		&rb.TimeoutSeconds, &rb.MaxConcurrency, &rb.DefaultScopeType, &defaultScopeID,
		&paramsRaw, &rb.MCPAllowed, &rb.RequireApproval, &createdBy, &updatedBy, &createdAt, &updatedAt,
	); err != nil {
		return Runbook{}, err
	}
	if defaultScopeID.Valid {
		v := defaultScopeID.Int64
		rb.DefaultScopeID = &v
	}
	if createdBy.Valid {
		v := createdBy.Int64
		rb.CreatedBy = &v
	}
	if updatedBy.Valid {
		v := updatedBy.Int64
		rb.UpdatedBy = &v
	}
	if len(paramsRaw) > 0 {
		if err := json.Unmarshal(paramsRaw, &rb.Parameters); err != nil {
			return Runbook{}, fmt.Errorf("decode runbook parameters: %w", err)
		}
	}
	if rb.Parameters == nil {
		rb.Parameters = make([]ParameterDef, 0)
	}
	rb.CreatedAt = createdAt.UTC()
	rb.UpdatedAt = updatedAt.UTC()
	return rb, nil
}

func scanRunbookRun(row rowScanner) (RunbookRun, error) {
	var (
		run          RunbookRun
		runbookID    sql.NullInt64
		scopeID      sql.NullInt64
		pvRaw        []byte
		triggeredBy  sql.NullInt64
		scheduleID   sql.NullInt64
		scheduledFor sql.NullTime
		startedAt    time.Time
		finishedAt   sql.NullTime
	)
	if err := row.Scan(
		&run.ID, &runbookID, &run.RunbookName, &run.ScriptSnapshot, &run.Interpreter,
		&run.TimeoutSeconds, &run.MaxConcurrency, &run.ScopeType, &scopeID,
		&run.TargetCount, &run.SucceededCount, &run.FailedCount, &run.CanceledCount,
		&run.Status, &pvRaw, &triggeredBy, &run.TriggeredByUsername,
		&scheduleID, &run.TriggerType, &scheduledFor, &run.SkipReason,
		&startedAt, &finishedAt,
	); err != nil {
		return RunbookRun{}, err
	}
	if runbookID.Valid {
		v := runbookID.Int64
		run.RunbookID = &v
	}
	if scopeID.Valid {
		v := scopeID.Int64
		run.ScopeID = &v
	}
	if triggeredBy.Valid {
		v := triggeredBy.Int64
		run.TriggeredBy = &v
	}
	if scheduleID.Valid {
		v := scheduleID.Int64
		run.ScheduleID = &v
	}
	if scheduledFor.Valid {
		t := scheduledFor.Time.UTC()
		run.ScheduledFor = &t
	}
	if len(pvRaw) > 0 {
		if err := json.Unmarshal(pvRaw, &run.ParameterValues); err != nil {
			return RunbookRun{}, fmt.Errorf("decode parameter values: %w", err)
		}
	}
	if run.ParameterValues == nil {
		run.ParameterValues = map[string]string{}
	}
	run.StartedAt = startedAt.UTC()
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		run.FinishedAt = &t
	}
	return run, nil
}

func scanRunbookRunTarget(row rowScanner) (RunbookRunTarget, error) {
	var (
		tgt        RunbookRunTarget
		serverID   sql.NullInt64
		exitCode   sql.NullInt32
		startedAt  sql.NullTime
		finishedAt sql.NullTime
	)
	if err := row.Scan(
		&tgt.ID, &tgt.RunID, &serverID, &tgt.ServerName, &tgt.Status,
		&exitCode, &tgt.Output, &tgt.OutputTruncated, &tgt.ErrorMessage,
		&startedAt, &finishedAt,
	); err != nil {
		return RunbookRunTarget{}, err
	}
	if serverID.Valid {
		v := serverID.Int64
		tgt.ServerID = &v
	}
	if exitCode.Valid {
		v := int(exitCode.Int32)
		tgt.ExitCode = &v
	}
	if startedAt.Valid {
		t := startedAt.Time.UTC()
		tgt.StartedAt = &t
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		tgt.FinishedAt = &t
	}
	return tgt, nil
}

func validateScopeTargetTx(ctx context.Context, exec dbExecer, scopeType string, scopeID *int64) error {
	if scopeType == ScopeAll {
		return nil
	}
	var table string
	switch scopeType {
	case ScopeGroup:
		table = "server_groups"
	case ScopeTag:
		table = "server_tags"
	case ScopeServer:
		table = "servers"
	default:
		return fmt.Errorf("%w: invalid defaultScopeType", ErrInvalidInput)
	}
	var exists int
	err := exec.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE id = $1`, *scopeID).Scan(&exists)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: default scope target not found", ErrInvalidReference)
		}
		return err
	}
	return nil
}

func (s *Store) loadLastRunTx(ctx context.Context, exec dbExecer, runbookID int64) (*LastRunSummary, error) {
	var (
		lr         LastRunSummary
		startedAt  time.Time
		finishedAt sql.NullTime
	)
	err := exec.QueryRowContext(ctx, `
		SELECT id, status, started_at, finished_at,
		       target_count, succeeded_count, failed_count, canceled_count
		FROM runbook_runs
		WHERE runbook_id = $1
		ORDER BY started_at DESC, id DESC
		LIMIT 1`, runbookID,
	).Scan(
		&lr.ID, &lr.Status, &startedAt, &finishedAt,
		&lr.TargetCount, &lr.SucceededCount, &lr.FailedCount, &lr.CanceledCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	lr.StartedAt = startedAt.UTC()
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		lr.FinishedAt = &t
	}
	return &lr, nil
}

const runbookSelectCols = `
	id, name, description, script, interpreter,
	timeout_seconds, max_concurrency, default_scope_type, default_scope_id,
	parameters, mcp_allowed, require_approval, created_by, updated_by, created_at, updated_at`

const runSelectCols = `
	id, runbook_id, runbook_name, script_snapshot, interpreter,
	timeout_seconds, max_concurrency, scope_type, scope_id,
	target_count, succeeded_count, failed_count, canceled_count,
	status, parameter_values, triggered_by, triggered_by_username,
	schedule_id, trigger_type, scheduled_for, skip_reason,
	started_at, finished_at`

// List returns all runbooks with their latest run summary and 24h fleet stats.
func (s *Store) List(ctx context.Context) (ListResponse, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return ListResponse{}, classifyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
		SELECT `+runbookSelectCols+`
		FROM runbooks
		ORDER BY LOWER(name) ASC, id ASC`)
	if err != nil {
		return ListResponse{}, classifyDBError(err)
	}
	defer rows.Close()

	items := make([]Runbook, 0)
	byID := make(map[int64]int)
	for rows.Next() {
		rb, err := scanRunbook(rows)
		if err != nil {
			return ListResponse{}, classifyDBError(err)
		}
		byID[rb.ID] = len(items)
		items = append(items, rb)
	}
	if err := rows.Err(); err != nil {
		return ListResponse{}, classifyDBError(err)
	}

	if len(items) > 0 {
		lrRows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT ON (runbook_id)
			       runbook_id, id, status, started_at, finished_at,
			       target_count, succeeded_count, failed_count, canceled_count
			FROM runbook_runs
			WHERE runbook_id IS NOT NULL
			ORDER BY runbook_id, started_at DESC, id DESC`)
		if err != nil {
			return ListResponse{}, classifyDBError(err)
		}
		defer lrRows.Close()

		for lrRows.Next() {
			var (
				runbookID  int64
				lr         LastRunSummary
				startedAt  time.Time
				finishedAt sql.NullTime
			)
			if err := lrRows.Scan(
				&runbookID, &lr.ID, &lr.Status, &startedAt, &finishedAt,
				&lr.TargetCount, &lr.SucceededCount, &lr.FailedCount, &lr.CanceledCount,
			); err != nil {
				return ListResponse{}, classifyDBError(err)
			}
			lr.StartedAt = startedAt.UTC()
			if finishedAt.Valid {
				t := finishedAt.Time.UTC()
				lr.FinishedAt = &t
			}
			if idx, ok := byID[runbookID]; ok {
				copyLR := lr
				items[idx].LastRun = &copyLR
			}
		}
		if err := lrRows.Err(); err != nil {
			return ListResponse{}, classifyDBError(err)
		}
	}

	cutoff := s.clock().Add(-24 * time.Hour)
	var sum Summary
	if err := tx.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM runbooks),
			(SELECT COUNT(*) FROM runbook_runs WHERE status = 'running'),
			(SELECT COUNT(*) FROM runbook_runs WHERE status = 'completed' AND started_at >= $1),
			(SELECT COUNT(*) FROM runbook_runs WHERE status IN ('failed', 'partial_failed') AND started_at >= $1)`,
		cutoff,
	).Scan(&sum.TotalRunbooks, &sum.ActiveRuns, &sum.Completed24h, &sum.FailedOrPartial24h); err != nil {
		return ListResponse{}, classifyDBError(err)
	}

	if err := tx.Commit(); err != nil {
		return ListResponse{}, classifyDBError(err)
	}
	return ListResponse{Items: items, Summary: sum}, nil
}

// Get fetches one runbook by ID along with its most recent run summary.
func (s *Store) Get(ctx context.Context, id int64) (Runbook, error) {
	if id <= 0 {
		return Runbook{}, ErrNotFound
	}
	rb, err := scanRunbook(s.db.QueryRowContext(ctx, `
		SELECT `+runbookSelectCols+`
		FROM runbooks
		WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Runbook{}, ErrNotFound
		}
		return Runbook{}, classifyDBError(err)
	}
	lr, err := s.loadLastRunTx(ctx, s.db, rb.ID)
	if err != nil {
		return Runbook{}, classifyDBError(err)
	}
	rb.LastRun = lr
	return rb, nil
}

// Create validates, persists, and fail-closed audits a new runbook.
func (s *Store) Create(ctx context.Context, actor Actor, req CreateRequest) (Runbook, error) {
	clean, err := validateRunbookCreate(req)
	if err != nil {
		return Runbook{}, err
	}
	paramsJSON, err := json.Marshal(clean.Parameters)
	if err != nil {
		return Runbook{}, fmt.Errorf("encode runbook parameters: %w", err)
	}

	now := s.clock()
	var actorID *int64
	if actor.ID > 0 {
		v := actor.ID
		actorID = &v
	}

	var created Runbook
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		if err := validateScopeTargetTx(ctx, tx, clean.DefaultScopeType, clean.DefaultScopeID); err != nil {
			return err
		}
		rb, err := scanRunbook(tx.QueryRowContext(ctx, `
			INSERT INTO runbooks (
				name, description, script, interpreter,
				timeout_seconds, max_concurrency, default_scope_type, default_scope_id,
				parameters, mcp_allowed, require_approval, created_by, updated_by, created_at, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
			RETURNING `+runbookSelectCols,
			clean.Name, clean.Description, clean.Script, clean.Interpreter,
			clean.TimeoutSeconds, clean.MaxConcurrency, clean.DefaultScopeType, clean.DefaultScopeID,
			paramsJSON, clean.MCPAllowed, clean.RequireApproval, actorID, actorID, now, now,
		))
		if err != nil {
			return err
		}

		rid := rb.ID
		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookCreated, audit.ResourceTypeRunbook, &rid, audit.OutcomeSuccess, map[string]any{
			"name":               rb.Name,
			"interpreter":        rb.Interpreter,
			"timeout_seconds":    rb.TimeoutSeconds,
			"max_concurrency":    rb.MaxConcurrency,
			"default_scope_type": rb.DefaultScopeType,
			"default_scope_id":   rb.DefaultScopeID,
			"parameter_count":    len(rb.Parameters),
			"mcp_allowed":        rb.MCPAllowed,
			"require_approval":   rb.RequireApproval,
		}); err != nil {
			return err
		}
		created = rb
		return nil
	})
	if err != nil {
		return Runbook{}, err
	}
	return created, nil
}

// Update validates, updates, and fail-closed audits an existing runbook.
func (s *Store) Update(ctx context.Context, actor Actor, id int64, req UpdateRequest) (Runbook, error) {
	if id <= 0 {
		return Runbook{}, ErrNotFound
	}
	if req.Name == nil && req.Description == nil && req.Script == nil &&
		req.Interpreter == nil && req.TimeoutSeconds == nil && req.MaxConcurrency == nil &&
		req.DefaultScopeType == nil && !req.DefaultScopeIDSet && req.Parameters == nil &&
		req.MCPAllowed == nil && req.RequireApproval == nil {
		return Runbook{}, fmt.Errorf("%w: no fields to update", ErrInvalidInput)
	}

	var actorID *int64
	if actor.ID > 0 {
		v := actor.ID
		actorID = &v
	}

	var updated Runbook
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanRunbook(tx.QueryRowContext(ctx, `
			SELECT `+runbookSelectCols+`
			FROM runbooks
			WHERE id = $1
			FOR UPDATE`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		merged := CreateRequest{
			Name:             cur.Name,
			Description:      cur.Description,
			Script:           cur.Script,
			Interpreter:      cur.Interpreter,
			TimeoutSeconds:   cur.TimeoutSeconds,
			MaxConcurrency:   cur.MaxConcurrency,
			DefaultScopeType: cur.DefaultScopeType,
			DefaultScopeID:   cur.DefaultScopeID,
			Parameters:       cur.Parameters,
			MCPAllowed:       cur.MCPAllowed,
			RequireApproval:  cur.RequireApproval,
		}
		if req.Name != nil {
			merged.Name = *req.Name
		}
		if req.Description != nil {
			merged.Description = *req.Description
		}
		if req.Script != nil {
			merged.Script = *req.Script
		}
		if req.Interpreter != nil {
			merged.Interpreter = *req.Interpreter
		}
		if req.TimeoutSeconds != nil {
			merged.TimeoutSeconds = *req.TimeoutSeconds
		}
		if req.MaxConcurrency != nil {
			merged.MaxConcurrency = *req.MaxConcurrency
		}
		if req.DefaultScopeType != nil {
			merged.DefaultScopeType = *req.DefaultScopeType
			if strings.TrimSpace(*req.DefaultScopeType) == ScopeAll && !req.DefaultScopeIDSet {
				merged.DefaultScopeID = nil
			}
		}
		if req.DefaultScopeIDSet {
			merged.DefaultScopeID = req.DefaultScopeID
		}
		if req.Parameters != nil {
			merged.Parameters = *req.Parameters
		}
		if req.MCPAllowed != nil {
			merged.MCPAllowed = *req.MCPAllowed
		}
		if req.RequireApproval != nil {
			merged.RequireApproval = *req.RequireApproval
		}

		clean, err := validateRunbookCreate(merged)
		if err != nil {
			return err
		}
		if err := validateScopeTargetTx(ctx, tx, clean.DefaultScopeType, clean.DefaultScopeID); err != nil {
			return err
		}

		paramsJSON, err := json.Marshal(clean.Parameters)
		if err != nil {
			return fmt.Errorf("encode runbook parameters: %w", err)
		}

		now := s.clock()
		rb, err := scanRunbook(tx.QueryRowContext(ctx, `
			UPDATE runbooks
			SET name = $1,
			    description = $2,
			    script = $3,
			    interpreter = $4,
			    timeout_seconds = $5,
			    max_concurrency = $6,
			    default_scope_type = $7,
			    default_scope_id = $8,
			    parameters = $9,
			    mcp_allowed = $10,
			    require_approval = $11,
			    updated_by = $12,
			    updated_at = $13
			WHERE id = $14
			RETURNING `+runbookSelectCols,
			clean.Name, clean.Description, clean.Script, clean.Interpreter,
			clean.TimeoutSeconds, clean.MaxConcurrency, clean.DefaultScopeType, clean.DefaultScopeID,
			paramsJSON, clean.MCPAllowed, clean.RequireApproval, actorID, now, id,
		))
		if err != nil {
			return err
		}

		rid := rb.ID
		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookUpdated, audit.ResourceTypeRunbook, &rid, audit.OutcomeSuccess, map[string]any{
			"name":               rb.Name,
			"interpreter":        rb.Interpreter,
			"timeout_seconds":    rb.TimeoutSeconds,
			"max_concurrency":    rb.MaxConcurrency,
			"default_scope_type": rb.DefaultScopeType,
			"default_scope_id":   rb.DefaultScopeID,
			"mcp_allowed":        rb.MCPAllowed,
			"require_approval":   rb.RequireApproval,
			"parameter_count":    len(rb.Parameters),
		}); err != nil {
			return err
		}

		lr, err := s.loadLastRunTx(ctx, tx, rb.ID)
		if err != nil {
			return err
		}
		rb.LastRun = lr
		updated = rb
		return nil
	})
	if err != nil {
		return Runbook{}, err
	}
	return updated, nil
}

// Delete deletes a runbook and records a fail-closed audit event. Run history
// rows are preserved with runbook_id set to NULL.
func (s *Store) Delete(ctx context.Context, actor Actor, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.runTx(ctx, func(tx *sql.Tx) error {
		var name string
		err := tx.QueryRowContext(ctx, `
			SELECT name FROM runbooks WHERE id = $1 FOR UPDATE`, id,
		).Scan(&name)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM runbooks WHERE id = $1`, id); err != nil {
			return err
		}
		rid := id
		return s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookDeleted, audit.ResourceTypeRunbook, &rid, audit.OutcomeSuccess, map[string]any{
			"name": name,
		})
	})
}

func resolveTargetsTx(ctx context.Context, exec dbExecer, v validatedExecute) ([]resolvedTarget, error) {
	filter := auth.ScopeFilterFrom(ctx)
	if filter.IsEmpty() {
		return nil, ErrForbidden
	}

	var (
		rows *sql.Rows
		err  error
	)
	switch v.ScopeType {
	case ScopeAll:
		if filter.Unrestricted {
			rows, err = exec.QueryContext(ctx, `
				SELECT s.id, s.name FROM servers s ORDER BY s.id ASC`)
		} else {
			clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 1)
			rows, err = exec.QueryContext(ctx, `
				SELECT s.id, s.name FROM servers s WHERE `+clause+` ORDER BY s.id ASC`, scopeArgs...)
		}
	case ScopeGroup:
		if !filter.Unrestricted && !filter.HasGroup(*v.ScopeID) {
			return nil, ErrForbidden
		}
		rows, err = exec.QueryContext(ctx, `
			SELECT s.id, s.name
			FROM servers s
			INNER JOIN server_group_members m ON m.server_id = s.id
			WHERE m.group_id = $1
			ORDER BY s.id ASC`, *v.ScopeID)
	case ScopeTag:
		if !filter.Unrestricted && !filter.HasTag(*v.ScopeID) {
			return nil, ErrForbidden
		}
		rows, err = exec.QueryContext(ctx, `
			SELECT s.id, s.name
			FROM servers s
			INNER JOIN server_tag_members m ON m.server_id = s.id
			WHERE m.tag_id = $1
			ORDER BY s.id ASC`, *v.ScopeID)
	case ScopeServer:
		if filter.Unrestricted {
			rows, err = exec.QueryContext(ctx, `
				SELECT s.id, s.name FROM servers s WHERE s.id = $1 ORDER BY s.id ASC`, *v.ScopeID)
		} else {
			clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 2)
			args := append([]any{*v.ScopeID}, scopeArgs...)
			rows, err = exec.QueryContext(ctx, `
				SELECT s.id, s.name FROM servers s WHERE s.id = $1 AND `+clause+` ORDER BY s.id ASC`, args...)
		}
	case ScopeCustom:
		if filter.Unrestricted {
			rows, err = exec.QueryContext(ctx, `
				SELECT s.id, s.name FROM servers s WHERE s.id = ANY($1) ORDER BY s.id ASC`, v.ServerIDs)
		} else {
			clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 2)
			args := append([]any{v.ServerIDs}, scopeArgs...)
			rows, err = exec.QueryContext(ctx, `
				SELECT s.id, s.name FROM servers s WHERE s.id = ANY($1) AND `+clause+` ORDER BY s.id ASC`, args...)
		}
	default:
		return nil, fmt.Errorf("%w: invalid scopeType", ErrInvalidInput)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	targets := make([]resolvedTarget, 0)
	for rows.Next() {
		var t resolvedTarget
		if err := rows.Scan(&t.ServerID, &t.ServerName); err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !filter.Unrestricted {
		if v.ScopeType == ScopeServer && len(targets) == 0 {
			return nil, ErrForbidden
		}
		if v.ScopeType == ScopeCustom && len(targets) != len(v.ServerIDs) {
			return nil, ErrForbidden
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: no matching target servers", ErrInvalidInput)
	}
	if v.ScopeType == ScopeCustom && len(targets) != len(v.ServerIDs) {
		return nil, fmt.Errorf("%w: one or more target servers not found", ErrInvalidInput)
	}
	return targets, nil
}

// preflightExecute validates inputs and resolves effective targets alongside
// each server's JIT approval policy without creating a run or starting SSH.
func (s *Store) preflightExecute(ctx context.Context, runbookID int64, req ExecuteRequest) (ExecutePreflight, error) {
	if runbookID <= 0 {
		return ExecutePreflight{}, ErrNotFound
	}
	rb, err := s.Get(ctx, runbookID)
	if err != nil {
		return ExecutePreflight{}, err
	}
	v, err := validateExecuteRequest(rb, req)
	if err != nil {
		return ExecutePreflight{}, err
	}
	resolved, err := resolveTargetsTx(ctx, s.db, v)
	if err != nil {
		return ExecutePreflight{}, classifyDBError(err)
	}
	ids := make([]int64, len(resolved))
	for i, r := range resolved {
		ids[i] = r.ServerID
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, jit_approval_required, jit_max_duration_minutes, jit_enforce_for_admins
		FROM servers
		WHERE id = ANY($1)`, ids)
	if err != nil {
		return ExecutePreflight{}, classifyDBError(err)
	}
	defer rows.Close()

	type jitPol struct {
		req     bool
		maxMins int
		admins  bool
	}
	polByID := make(map[int64]jitPol, len(ids))
	for rows.Next() {
		var sid int64
		var p jitPol
		if err := rows.Scan(&sid, &p.req, &p.maxMins, &p.admins); err != nil {
			return ExecutePreflight{}, classifyDBError(err)
		}
		polByID[sid] = p
	}
	if err := rows.Err(); err != nil {
		return ExecutePreflight{}, classifyDBError(err)
	}

	targets := make([]ResolvedTarget, 0, len(resolved))
	for _, r := range resolved {
		p := polByID[r.ServerID]
		targets = append(targets, ResolvedTarget{
			ServerID:              r.ServerID,
			ServerName:            r.ServerName,
			JITApprovalRequired:   p.req,
			JITMaxDurationMinutes: p.maxMins,
			JITEnforceForAdmins:   p.admins,
		})
	}
	return ExecutePreflight{
		Runbook:        rb,
		ScopeType:      v.ScopeType,
		ScopeID:        v.ScopeID,
		Targets:        targets,
		ExecEnv:        v.ExecEnv,
		RedactedParams: v.RedactedParams,
	}, nil
}

type runTargetInsert struct {
	TargetID   int64
	ServerID   int64
	ServerName string
}

const sqlSelectRunbookByIDForShare = `
	SELECT
		id, name, description, script, interpreter,
		timeout_seconds, max_concurrency, default_scope_type, default_scope_id,
		parameters, mcp_allowed, require_approval, created_by, updated_by, created_at, updated_at
	FROM runbooks
	WHERE id = $1
	FOR SHARE`

func (s *Store) createRunForExecution(ctx context.Context, actor Actor, runbookID int64, req ExecuteRequest) (RunbookRun, []runTargetInsert, map[string]string, error) {
	if runbookID <= 0 {
		return RunbookRun{}, nil, nil, ErrNotFound
	}

	var (
		run     RunbookRun
		targets []runTargetInsert
		execEnv map[string]string
	)

	err := s.runTx(ctx, func(tx *sql.Tx) error {
		rb, err := scanRunbook(tx.QueryRowContext(ctx, sqlSelectRunbookByIDForShare, runbookID))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if req.ExpectedScript != nil && rb.Script != *req.ExpectedScript {
			return ErrPayloadModified
		}
		if req.ExpectedInterpreter != nil && rb.Interpreter != *req.ExpectedInterpreter {
			return ErrPayloadModified
		}

		v, err := validateExecuteRequest(rb, req)
		if err != nil {
			return err
		}
		resolved, err := resolveTargetsTx(ctx, tx, v)
		if err != nil {
			return err
		}

		redactedJSON, err := json.Marshal(v.RedactedParams)
		if err != nil {
			return fmt.Errorf("encode redacted parameter values: %w", err)
		}

		var actorID *int64
		if actor.ID > 0 {
			uid := actor.ID
			actorID = &uid
		}
		now := s.clock()
		rbID := rb.ID

		createdRun, err := scanRunbookRun(tx.QueryRowContext(ctx, `
			INSERT INTO runbook_runs (
				runbook_id, runbook_name, script_snapshot, interpreter,
				timeout_seconds, max_concurrency, scope_type, scope_id,
				target_count, succeeded_count, failed_count, canceled_count,
				status, parameter_values, triggered_by, triggered_by_username,
				started_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, 0, 0, $10, $11, $12, $13, $14)
			RETURNING `+runSelectCols,
			&rbID, rb.Name, rb.Script, rb.Interpreter,
			rb.TimeoutSeconds, rb.MaxConcurrency, v.ScopeType, v.ScopeID,
			len(resolved), RunStatusRunning, redactedJSON, actorID, actor.Username, now,
		))
		if err != nil {
			return err
		}

		targets = make([]runTargetInsert, 0, len(resolved))
		for _, srv := range resolved {
			var tgtID int64
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO runbook_run_targets (run_id, server_id, server_name, status)
				VALUES ($1, $2, $3, $4)
				RETURNING id`,
				createdRun.ID, srv.ServerID, srv.ServerName, TargetStatusPending,
			).Scan(&tgtID); err != nil {
				return err
			}
			targets = append(targets, runTargetInsert{
				TargetID:   tgtID,
				ServerID:   srv.ServerID,
				ServerName: srv.ServerName,
			})
		}

		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookExecuted, audit.ResourceTypeRunbook, &rbID, audit.OutcomeSuccess, map[string]any{
			"run_id":           createdRun.ID,
			"runbook_name":     rb.Name,
			"scope_type":       v.ScopeType,
			"scope_id":         v.ScopeID,
			"target_count":     len(resolved),
			"parameter_values": v.RedactedParams,
		}); err != nil {
			return err
		}

		run = createdRun
		execEnv = v.ExecEnv
		return nil
	})
	if err != nil {
		return RunbookRun{}, nil, nil, err
	}
	return run, targets, execEnv, nil
}

func (s *Store) markTargetRunning(ctx context.Context, targetID int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE runbook_run_targets
		SET status = $1, started_at = $2
		WHERE id = $3`,
		TargetStatusRunning, s.clock(), targetID,
	)
	return classifyDBError(err)
}

func (s *Store) finishTarget(
	ctx context.Context,
	runID, targetID int64,
	status string,
	exitCode *int,
	output string,
	truncated bool,
	errMsg string,
) error {
	return s.runTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE runbook_run_targets
			SET status = $1,
			    exit_code = $2,
			    output = $3,
			    output_truncated = $4,
			    error_message = $5,
			    finished_at = $6
			WHERE id = $7`,
			status, exitCode, output, truncated, errMsg, s.clock(), targetID,
		); err != nil {
			return err
		}

		var succDelta, failDelta, cancelDelta int
		switch status {
		case TargetStatusSucceeded:
			succDelta = 1
		case TargetStatusFailed, TargetStatusTimedOut:
			failDelta = 1
		case TargetStatusCanceled:
			cancelDelta = 1
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE runbook_runs
			SET succeeded_count = succeeded_count + $1,
			    failed_count = failed_count + $2,
			    canceled_count = canceled_count + $3
			WHERE id = $4`,
			succDelta, failDelta, cancelDelta, runID,
		)
		return err
	})
}

func (s *Store) finalizeRun(ctx context.Context, runID int64, forceCanceled bool) error {
	return s.runTx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		if err := tx.QueryRowContext(ctx, `
			SELECT status FROM runbook_runs WHERE id = $1 FOR UPDATE`, runID,
		).Scan(&curStatus); err != nil {
			return err
		}

		var succ, fail, canc int
		if err := tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*) FILTER (WHERE status = 'succeeded'),
				COUNT(*) FILTER (WHERE status IN ('failed', 'timed_out')),
				COUNT(*) FILTER (WHERE status = 'canceled')
			FROM runbook_run_targets
			WHERE run_id = $1`, runID,
		).Scan(&succ, &fail, &canc); err != nil {
			return err
		}

		var finalStatus string
		switch {
		case forceCanceled || curStatus == RunStatusCanceled || canc > 0:
			finalStatus = RunStatusCanceled
		case fail == 0:
			finalStatus = RunStatusCompleted
		case succ > 0:
			finalStatus = RunStatusPartialFailed
		default:
			finalStatus = RunStatusFailed
		}

		_, err := tx.ExecContext(ctx, `
			UPDATE runbook_runs
			SET status = $1,
			    succeeded_count = $2,
			    failed_count = $3,
			    canceled_count = $4,
			    finished_at = $5
			WHERE id = $6`,
			finalStatus, succ, fail, canc, s.clock(), runID,
		)
		return err
	})
}

// ListRuns queries paginated runbook execution history visible under the caller's scope.
func (s *Store) ListRuns(ctx context.Context, filter RunListFilter) (RunListPage, error) {
	f := NormalizeRunListFilter(filter)
	if err := ValidateRunListFilter(f); err != nil {
		return RunListPage{}, err
	}

	scopeFilter := auth.ScopeFilterFrom(ctx)
	if scopeFilter.IsEmpty() {
		return RunListPage{
			Items: []RunbookRun{},
			Pagination: Pagination{
				Page:       f.Page,
				PageSize:   f.PageSize,
				Total:      0,
				TotalPages: 0,
			},
		}, nil
	}

	var (
		clauses    []string
		args       []any
		fromClause string
		selectCols string
	)
	nextIdx := 1
	if !scopeFilter.Unrestricted {
		clause, scopeArgs, nIdx := auth.SQLServerScopeClause("srv", scopeFilter, nextIdx)
		args = append(args, scopeArgs...)
		nextIdx = nIdx
		fromClause = fmt.Sprintf(`
		FROM runbook_runs r
		JOIN LATERAL (
			SELECT
				COUNT(*)::int AS target_count,
				COUNT(*) FILTER (WHERE t.status = 'succeeded')::int AS succeeded_count,
				COUNT(*) FILTER (WHERE t.status IN ('failed', 'timed_out'))::int AS failed_count,
				COUNT(*) FILTER (WHERE t.status = 'canceled')::int AS canceled_count
			FROM runbook_run_targets t
			JOIN servers srv ON srv.id = t.server_id
			WHERE t.run_id = r.id AND %s
		) agg ON agg.target_count > 0`, clause)
		selectCols = `
			r.id, r.runbook_id, r.runbook_name, r.script_snapshot, r.interpreter,
			r.timeout_seconds, r.max_concurrency, r.scope_type, r.scope_id,
			agg.target_count, agg.succeeded_count, agg.failed_count, agg.canceled_count,
			r.status, r.parameter_values, r.triggered_by, r.triggered_by_username,
			r.schedule_id, r.trigger_type, r.scheduled_for, r.skip_reason,
			r.started_at, r.finished_at`
	} else {
		fromClause = ` FROM runbook_runs r`
		selectCols = `
			r.id, r.runbook_id, r.runbook_name, r.script_snapshot, r.interpreter,
			r.timeout_seconds, r.max_concurrency, r.scope_type, r.scope_id,
			r.target_count, r.succeeded_count, r.failed_count, r.canceled_count,
			r.status, r.parameter_values, r.triggered_by, r.triggered_by_username,
			r.schedule_id, r.trigger_type, r.scheduled_for, r.skip_reason,
			r.started_at, r.finished_at`
	}

	nextParam := func(v any) string {
		args = append(args, v)
		p := fmt.Sprintf("$%d", nextIdx)
		nextIdx++
		return p
	}
	if f.Status != "" {
		clauses = append(clauses, "r.status = "+nextParam(f.Status))
	}
	if f.RunbookID > 0 {
		clauses = append(clauses, "r.runbook_id = "+nextParam(f.RunbookID))
	}
	if f.ScheduleID > 0 {
		clauses = append(clauses, "r.schedule_id = "+nextParam(f.ScheduleID))
	}

	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return RunListPage{}, classifyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()

	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*)`+fromClause+where, args...).Scan(&total); err != nil {
		return RunListPage{}, classifyDBError(err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = int((total + int64(f.PageSize) - 1) / int64(f.PageSize))
	}

	listArgs := append([]any(nil), args...)
	limitParam := fmt.Sprintf("$%d", len(listArgs)+1)
	offsetParam := fmt.Sprintf("$%d", len(listArgs)+2)
	listArgs = append(listArgs, f.PageSize, (f.Page-1)*f.PageSize)

	rows, err := tx.QueryContext(ctx, `
		SELECT `+selectCols+fromClause+where+fmt.Sprintf(`
		ORDER BY r.started_at DESC, r.id DESC
		LIMIT %s OFFSET %s`, limitParam, offsetParam), listArgs...)
	if err != nil {
		return RunListPage{}, classifyDBError(err)
	}
	defer rows.Close()

	items := make([]RunbookRun, 0)
	for rows.Next() {
		run, err := scanRunbookRun(rows)
		if err != nil {
			return RunListPage{}, classifyDBError(err)
		}
		items = append(items, run)
	}
	if err := rows.Err(); err != nil {
		return RunListPage{}, classifyDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return RunListPage{}, classifyDBError(err)
	}

	return RunListPage{
		Items: items,
		Pagination: Pagination{
			Page:       f.Page,
			PageSize:   f.PageSize,
			Total:      total,
			TotalPages: totalPages,
		},
	}, nil
}

// GetRun returns one run and its visible target results ordered by target id.
func (s *Store) GetRun(ctx context.Context, runID int64) (RunDetail, error) {
	if runID <= 0 {
		return RunDetail{}, ErrNotFound
	}
	scopeFilter := auth.ScopeFilterFrom(ctx)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return RunDetail{}, classifyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()

	run, err := scanRunbookRun(tx.QueryRowContext(ctx, `
		SELECT `+runSelectCols+`
		FROM runbook_runs
		WHERE id = $1`, runID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RunDetail{}, ErrNotFound
		}
		return RunDetail{}, classifyDBError(err)
	}

	if scopeFilter.IsEmpty() {
		return RunDetail{}, ErrForbidden
	}

	var rows *sql.Rows
	if scopeFilter.Unrestricted {
		rows, err = tx.QueryContext(ctx, `
			SELECT id, run_id, server_id, server_name, status,
			       exit_code, output, output_truncated, error_message,
			       started_at, finished_at
			FROM runbook_run_targets
			WHERE run_id = $1
			ORDER BY id ASC`, runID)
	} else {
		clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", scopeFilter, 2)
		args := append([]any{runID}, scopeArgs...)
		rows, err = tx.QueryContext(ctx, `
			SELECT t.id, t.run_id, t.server_id, t.server_name, t.status,
			       t.exit_code, t.output, t.output_truncated, t.error_message,
			       t.started_at, t.finished_at
			FROM runbook_run_targets t
			JOIN servers srv ON srv.id = t.server_id
			WHERE t.run_id = $1 AND `+clause+`
			ORDER BY t.id ASC`, args...)
	}
	if err != nil {
		return RunDetail{}, classifyDBError(err)
	}
	defer rows.Close()

	targets := make([]RunbookRunTarget, 0)
	for rows.Next() {
		t, err := scanRunbookRunTarget(rows)
		if err != nil {
			return RunDetail{}, classifyDBError(err)
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return RunDetail{}, classifyDBError(err)
	}
	if !scopeFilter.Unrestricted {
		if len(targets) == 0 {
			return RunDetail{}, ErrForbidden
		}
		run.TargetCount = len(targets)
		run.SucceededCount = 0
		run.FailedCount = 0
		run.CanceledCount = 0
		for _, tgt := range targets {
			switch tgt.Status {
			case TargetStatusSucceeded:
				run.SucceededCount++
			case TargetStatusFailed, TargetStatusTimedOut:
				run.FailedCount++
			case TargetStatusCanceled:
				run.CanceledCount++
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return RunDetail{}, classifyDBError(err)
	}

	return RunDetail{
		Run:     run,
		Targets: targets,
	}, nil
}

func (s *Store) markRunCanceledTx(ctx context.Context, actor Actor, runID int64) (RunbookRun, error) {
	if runID <= 0 {
		return RunbookRun{}, ErrNotFound
	}
	scopeFilter := auth.ScopeFilterFrom(ctx)
	var updated RunbookRun
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanRunbookRun(tx.QueryRowContext(ctx, `
			SELECT `+runSelectCols+`
			FROM runbook_runs
			WHERE id = $1
			FOR UPDATE`, runID))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !scopeFilter.Unrestricted {
			if scopeFilter.IsEmpty() {
				return ErrForbidden
			}
			clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", scopeFilter, 2)
			args := append([]any{runID}, scopeArgs...)
			var totalTargets, accessibleTargets int
			if err := tx.QueryRowContext(ctx, `
				SELECT
					COUNT(*),
					COUNT(*) FILTER (WHERE srv.id IS NOT NULL AND `+clause+`)
				FROM runbook_run_targets t
				LEFT JOIN servers srv ON srv.id = t.server_id
				WHERE t.run_id = $1`, args...).Scan(&totalTargets, &accessibleTargets); err != nil {
				return err
			}
			if accessibleTargets == 0 || accessibleTargets != totalTargets {
				return ErrForbidden
			}
		}
		if cur.Status != RunStatusRunning {
			return fmt.Errorf("%w: run is already %s", ErrConflict, cur.Status)
		}

		rid := cur.ID
		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookRunCanceled, audit.ResourceTypeRunbookRun, &rid, audit.OutcomeSuccess, map[string]any{
			"runbook_id":   cur.RunbookID,
			"runbook_name": cur.RunbookName,
		}); err != nil {
			return err
		}

		res, err := scanRunbookRun(tx.QueryRowContext(ctx, `
			UPDATE runbook_runs
			SET status = $1
			WHERE id = $2
			RETURNING `+runSelectCols,
			RunStatusCanceled, runID,
		))
		if err != nil {
			return err
		}
		updated = res
		return nil
	})
	if err != nil {
		return RunbookRun{}, err
	}
	return updated, nil
}
