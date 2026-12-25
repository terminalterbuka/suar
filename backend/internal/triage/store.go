package triage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/server"
)

type txAuditRecorder interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Store persists and queries triage runs and schedules in PostgreSQL.
type Store struct {
	db       *sql.DB
	registry *Registry
	audit    AuditRecorder
	now      func() time.Time
}

// NewStore builds a Store over an open PostgreSQL pool.
func NewStore(db *sql.DB) *Store {
	return &Store{
		db:       db,
		registry: NewDefaultRegistry(),
		now:      time.Now,
	}
}

// SetDeps configures shared registry, audit recorder, and clock on s.
func (s *Store) SetDeps(reg *Registry, aud AuditRecorder, now func() time.Time) {
	if s == nil {
		return
	}
	if reg != nil {
		s.registry = reg
	}
	if aud != nil {
		s.audit = aud
	}
	if now != nil {
		s.now = now
	}
}

func (s *Store) clock() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if s == nil || s.db == nil {
		return errors.New("triage store database is nil")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyTriageDBError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return classifyTriageDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return classifyTriageDBError(err)
	}
	committed = true
	return nil
}

func classifyTriageDBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case "23505":
		return ErrDuplicateName
	case "23503":
		return ErrInvalidReference
	default:
		return err
	}
}

func (s *Store) writeScheduleAuditTx(ctx context.Context, tx *sql.Tx, actorID *int64, action string, resourceID *int64, outcome string, metadata map[string]any) error {
	if s == nil || s.audit == nil {
		return fmt.Errorf("%w: audit recorder not configured", ErrAuditUnavailable)
	}
	ev := audit.Event{
		UserID:        actorID,
		Action:        action,
		ResourceType:  audit.ResourceTypeTriageSchedule,
		ResourceID:    resourceID,
		Outcome:       outcome,
		CorrelationID: newCorrelationID(),
		Source:        audit.SourceWeb,
		Metadata:      metadata,
		CreatedAt:     s.clock(),
	}
	if txAud, ok := s.audit.(txAuditRecorder); ok {
		if err := txAud.InsertTx(ctx, tx, ev); err != nil {
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		return nil
	}
	if err := s.audit.Insert(ctx, ev); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

// InsertRunWithAudit atomically persists a completed triage run and writes its
// audit event in the same database transaction (fail-closed).
func (s *Store) InsertRunWithAudit(ctx context.Context, run TriageRun, ev audit.Event) (TriageRun, error) {
	if s == nil || s.db == nil {
		return TriageRun{}, errors.New("triage store database is nil")
	}
	if s.audit == nil {
		return TriageRun{}, fmt.Errorf("%w: audit recorder not configured", ErrAuditUnavailable)
	}
	if run.ServerID <= 0 {
		return TriageRun{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	if run.ChecksRequested == nil {
		run.ChecksRequested = []string{}
	}
	if run.Results == nil {
		run.Results = []CheckResult{}
	}
	checksJSON, err := json.Marshal(run.ChecksRequested)
	if err != nil {
		return TriageRun{}, fmt.Errorf("marshal checks_requested: %w", err)
	}
	resultsJSON, err := json.Marshal(run.Results)
	if err != nil {
		return TriageRun{}, fmt.Errorf("marshal results: %w", err)
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	if run.CompletedAt.IsZero() {
		run.CompletedAt = run.StartedAt
	}
	if run.DurationMS < 0 {
		run.DurationMS = 0
	}

	var saved TriageRun
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		out := run
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO triage_runs (
				server_id, schedule_id, trigger_source, triggered_by_user_id,
				overall_status, window_hours, checks_requested, results,
				summary_text, started_at, completed_at, duration_ms
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			RETURNING id`,
			out.ServerID, out.ScheduleID, out.TriggerSource, out.TriggeredByUserID,
			string(out.OverallStatus), out.WindowHours, string(checksJSON), string(resultsJSON),
			out.SummaryText, out.StartedAt.UTC(), out.CompletedAt.UTC(), out.DurationMS,
		).Scan(&out.ID); err != nil {
			return fmt.Errorf("insert triage run: %w", err)
		}
		out.StartedAt = out.StartedAt.UTC()
		out.CompletedAt = out.CompletedAt.UTC()

		resID := out.ID
		ev.ResourceType = audit.ResourceTypeTriageRun
		ev.ResourceID = &resID
		if txAud, ok := s.audit.(txAuditRecorder); ok {
			if err := txAud.InsertTx(ctx, tx, ev); err != nil {
				return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
			}
		} else if err := s.audit.Insert(ctx, ev); err != nil {
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		saved = out
		return nil
	})
	if err != nil {
		return TriageRun{}, err
	}
	return saved, nil
}

// InsertRun persists one completed triage run and returns it with its assigned ID.
func (s *Store) InsertRun(ctx context.Context, run TriageRun) (TriageRun, error) {
	if s == nil || s.db == nil {
		return TriageRun{}, errors.New("triage store database is nil")
	}
	if run.ServerID <= 0 {
		return TriageRun{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	if run.ChecksRequested == nil {
		run.ChecksRequested = []string{}
	}
	if run.Results == nil {
		run.Results = []CheckResult{}
	}
	checksJSON, err := json.Marshal(run.ChecksRequested)
	if err != nil {
		return TriageRun{}, fmt.Errorf("marshal checks_requested: %w", err)
	}
	resultsJSON, err := json.Marshal(run.Results)
	if err != nil {
		return TriageRun{}, fmt.Errorf("marshal results: %w", err)
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	if run.CompletedAt.IsZero() {
		run.CompletedAt = run.StartedAt
	}
	if run.DurationMS < 0 {
		run.DurationMS = 0
	}

	err = s.db.QueryRowContext(ctx, `
		INSERT INTO triage_runs (
			server_id, schedule_id, trigger_source, triggered_by_user_id,
			overall_status, window_hours, checks_requested, results,
			summary_text, started_at, completed_at, duration_ms
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id`,
		run.ServerID, run.ScheduleID, run.TriggerSource, run.TriggeredByUserID,
		string(run.OverallStatus), run.WindowHours, string(checksJSON), string(resultsJSON),
		run.SummaryText, run.StartedAt.UTC(), run.CompletedAt.UTC(), run.DurationMS,
	).Scan(&run.ID)
	if err != nil {
		return TriageRun{}, fmt.Errorf("insert triage run: %w", err)
	}
	run.StartedAt = run.StartedAt.UTC()
	run.CompletedAt = run.CompletedAt.UTC()
	return run, nil
}

// GetRun returns one triage run belonging to serverID.
func (s *Store) GetRun(ctx context.Context, serverID, runID int64) (TriageRun, error) {
	if serverID <= 0 || runID <= 0 {
		return TriageRun{}, fmt.Errorf("%w: invalid id", ErrInvalidInput)
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT tr.id, tr.server_id, srv.name, tr.schedule_id, tr.trigger_source,
			tr.triggered_by_user_id, tr.overall_status, tr.window_hours,
			tr.checks_requested, tr.results, tr.summary_text,
			tr.started_at, tr.completed_at, tr.duration_ms
		FROM triage_runs tr
		JOIN servers srv ON srv.id = tr.server_id
		WHERE tr.server_id = $1 AND tr.id = $2`,
		serverID, runID,
	)
	run, err := scanTriageRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TriageRun{}, ErrNotFound
	}
	if err != nil {
		return TriageRun{}, fmt.Errorf("get triage run: %w", err)
	}
	return run, nil
}

// ListServerRuns returns paginated triage runs for serverID ordered newest-first.
func (s *Store) ListServerRuns(ctx context.Context, serverID int64, limit, offset int) (RunListPage, error) {
	if serverID <= 0 {
		return RunListPage{}, fmt.Errorf("%w: invalid server_id", ErrInvalidInput)
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	var srvName string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE id = $1`, serverID).Scan(&srvName)
	if errors.Is(err, sql.ErrNoRows) {
		return RunListPage{}, server.ErrNoServer
	}
	if err != nil {
		return RunListPage{}, fmt.Errorf("check triage server: %w", err)
	}

	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_runs WHERE server_id = $1`, serverID).Scan(&total); err != nil {
		return RunListPage{}, fmt.Errorf("count triage runs: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT tr.id, tr.server_id, $2::text, tr.schedule_id, tr.trigger_source,
			tr.triggered_by_user_id, tr.overall_status, tr.window_hours,
			tr.checks_requested, tr.results, tr.summary_text,
			tr.started_at, tr.completed_at, tr.duration_ms
		FROM triage_runs tr
		WHERE tr.server_id = $1
		ORDER BY tr.completed_at DESC, tr.id DESC
		LIMIT $3 OFFSET $4`,
		serverID, srvName, limit, offset,
	)
	if err != nil {
		return RunListPage{}, fmt.Errorf("list triage runs: %w", err)
	}
	defer rows.Close()

	items := make([]TriageRun, 0)
	for rows.Next() {
		run, err := scanTriageRun(rows)
		if err != nil {
			return RunListPage{}, fmt.Errorf("scan triage run: %w", err)
		}
		items = append(items, run)
	}
	if err := rows.Err(); err != nil {
		return RunListPage{}, fmt.Errorf("iterate triage runs: %w", err)
	}

	return RunListPage{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

// PruneOldRuns deletes triage runs completed strictly before cutoff and returns
// the number of removed rows.
func (s *Store) PruneOldRuns(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM triage_runs WHERE completed_at < $1`, cutoff.UTC())
	if err != nil {
		return 0, fmt.Errorf("prune old triage runs: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune old triage runs rows affected: %w", err)
	}
	return n, nil
}

const scheduleSelectColumns = `
	id, name, enabled, scope_type, scope_id, checks, run_times,
	timezone, window_hours, delivery_mode, channel_ids,
	last_run_at, next_run_at, last_status, created_at, updated_at`

// ListSchedules lists visible triage schedules ordered by ID ascending.
func (s *Store) ListSchedules(ctx context.Context) ([]TriageSchedule, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("triage store database is nil")
	}
	filter := auth.ScopeFilterFrom(ctx)
	if filter.IsEmpty() {
		return []TriageSchedule{}, nil
	}

	rows, err := s.db.QueryContext(ctx, `SELECT`+scheduleSelectColumns+` FROM triage_schedules ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list triage schedules: %w", err)
	}
	defer rows.Close()

	out := make([]TriageSchedule, 0)
	for rows.Next() {
		sched, err := scanTriageSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan triage schedule: %w", err)
		}
		out = append(out, sched)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate triage schedules: %w", err)
	}
	if !filter.Unrestricted {
		out, err = filterSchedulesByScope(ctx, s.db, filter, out)
		if err != nil {
			return nil, fmt.Errorf("filter triage schedules: %w", err)
		}
	}
	return out, nil
}

// GetSchedule returns one visible triage schedule by ID.
func (s *Store) GetSchedule(ctx context.Context, id int64) (TriageSchedule, error) {
	if s == nil || s.db == nil {
		return TriageSchedule{}, errors.New("triage store database is nil")
	}
	if id <= 0 {
		return TriageSchedule{}, fmt.Errorf("%w: invalid schedule id", ErrInvalidInput)
	}
	filter := auth.ScopeFilterFrom(ctx)
	if filter.IsEmpty() {
		return TriageSchedule{}, ErrNotFound
	}

	row := s.db.QueryRowContext(ctx, `SELECT`+scheduleSelectColumns+` FROM triage_schedules WHERE id = $1`, id)
	sched, err := scanTriageSchedule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TriageSchedule{}, ErrNotFound
	}
	if err != nil {
		return TriageSchedule{}, fmt.Errorf("get triage schedule: %w", err)
	}
	if !filter.Unrestricted {
		visible, err := filterSchedulesByScope(ctx, s.db, filter, []TriageSchedule{sched})
		if err != nil {
			return TriageSchedule{}, fmt.Errorf("filter triage schedule: %w", err)
		}
		if len(visible) == 0 {
			return TriageSchedule{}, ErrNotFound
		}
	}
	return sched, nil
}

// CreateSchedule validates, persists, and fail-closed audits a new triage schedule.
func (s *Store) CreateSchedule(ctx context.Context, actorID *int64, in CreateScheduleInput) (TriageSchedule, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	tz := strings.TrimSpace(in.Timezone)
	if tz == "" {
		tz = DefaultScheduleTimezone
	}
	deliveryMode := strings.TrimSpace(in.DeliveryMode)
	if deliveryMode == "" {
		deliveryMode = DeliveryAlways
	}

	spec, err := validateScheduleSpec(
		s.registry,
		in.Name,
		enabled,
		in.ScopeType,
		in.ScopeID,
		in.Checks,
		in.RunTimes,
		tz,
		in.WindowHours,
		deliveryMode,
		in.ChannelIDs,
	)
	if err != nil {
		return TriageSchedule{}, err
	}

	now := s.clock()
	var nextRunAt *time.Time
	if spec.Enabled {
		next, err := ComputeNextRunAt(now, spec.RunTimes, spec.Timezone)
		if err != nil {
			return TriageSchedule{}, err
		}
		nextRunAt = &next
	}

	checksJSON, err := json.Marshal(spec.Checks)
	if err != nil {
		return TriageSchedule{}, fmt.Errorf("marshal checks: %w", err)
	}
	runTimesJSON, err := json.Marshal(spec.RunTimes)
	if err != nil {
		return TriageSchedule{}, fmt.Errorf("marshal run_times: %w", err)
	}
	channelIDsJSON, err := json.Marshal(spec.ChannelIDs)
	if err != nil {
		return TriageSchedule{}, fmt.Errorf("marshal channel_ids: %w", err)
	}

	var created TriageSchedule
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		if err := validateScheduleScopeFilterTx(ctx, tx, auth.ScopeFilterFrom(ctx), spec.ScopeType, spec.ScopeID); err != nil {
			return err
		}
		if err := validateScheduleScopeTargetTx(ctx, tx, spec.ScopeType, spec.ScopeID); err != nil {
			return err
		}
		if err := validateScheduleChannelRefsTx(ctx, tx, spec.ChannelIDs); err != nil {
			return err
		}

		row := tx.QueryRowContext(ctx, `
			INSERT INTO triage_schedules (
				name, enabled, scope_type, scope_id, checks, run_times,
				timezone, window_hours, delivery_mode, channel_ids, next_run_at,
				created_at, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
			RETURNING`+scheduleSelectColumns,
			spec.Name, spec.Enabled, spec.ScopeType, spec.ScopeID,
			string(checksJSON), string(runTimesJSON), spec.Timezone,
			spec.WindowHours, spec.DeliveryMode, string(channelIDsJSON),
			nextRunAt, now,
		)
		var scanErr error
		created, scanErr = scanTriageSchedule(row)
		if scanErr != nil {
			return scanErr
		}

		sid := created.ID
		return s.writeScheduleAuditTx(ctx, tx, actorID, audit.ActionTriageScheduleCreated, &sid, audit.OutcomeSuccess, map[string]any{
			"name":          created.Name,
			"enabled":       created.Enabled,
			"scope_type":    created.ScopeType,
			"scope_id":      created.ScopeID,
			"checks":        created.Checks,
			"run_times":     created.RunTimes,
			"timezone":      created.Timezone,
			"window_hours":  created.WindowHours,
			"delivery_mode": created.DeliveryMode,
		})
	})
	if err != nil {
		return TriageSchedule{}, err
	}
	return created, nil
}

// UpdateSchedule validates, updates, recomputes next_run_at, and fail-closed audits a schedule.
func (s *Store) UpdateSchedule(ctx context.Context, actorID *int64, id int64, in UpdateScheduleInput) (TriageSchedule, error) {
	if id <= 0 {
		return TriageSchedule{}, ErrNotFound
	}
	if in.Name == nil && in.Enabled == nil && in.ScopeType == nil && !in.ScopeIDSet &&
		in.Checks == nil && in.RunTimes == nil && in.Timezone == nil &&
		in.WindowHours == nil && in.DeliveryMode == nil && in.ChannelIDs == nil {
		return TriageSchedule{}, fmt.Errorf("%w: no fields to update", ErrInvalidInput)
	}

	var updated TriageSchedule
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `SELECT`+scheduleSelectColumns+` FROM triage_schedules WHERE id = $1 FOR UPDATE`, id)
		existing, err := scanTriageSchedule(row)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		filter := auth.ScopeFilterFrom(ctx)
		if err := validateScheduleScopeFilterTx(ctx, tx, filter, existing.ScopeType, existing.ScopeID); err != nil {
			return err
		}

		name := existing.Name
		if in.Name != nil {
			name = *in.Name
		}
		enabled := existing.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		scopeType := existing.ScopeType
		if in.ScopeType != nil {
			scopeType = *in.ScopeType
		}
		scopeID := existing.ScopeID
		if in.ScopeIDSet {
			scopeID = in.ScopeID
		} else if in.ScopeType != nil && strings.TrimSpace(scopeType) == ScopeAll {
			scopeID = nil
		}
		checks := existing.Checks
		if in.Checks != nil {
			checks = slices.Clone(*in.Checks)
		}
		runTimes := existing.RunTimes
		if in.RunTimes != nil {
			runTimes = slices.Clone(*in.RunTimes)
		}
		tz := existing.Timezone
		if in.Timezone != nil {
			tz = *in.Timezone
		}
		windowHours := existing.WindowHours
		if in.WindowHours != nil {
			windowHours = *in.WindowHours
		}
		deliveryMode := existing.DeliveryMode
		if in.DeliveryMode != nil {
			deliveryMode = *in.DeliveryMode
		}
		channelIDs := existing.ChannelIDs
		if in.ChannelIDs != nil {
			channelIDs = slices.Clone(*in.ChannelIDs)
		}

		spec, err := validateScheduleSpec(
			s.registry,
			name,
			enabled,
			scopeType,
			scopeID,
			checks,
			runTimes,
			tz,
			&windowHours,
			deliveryMode,
			channelIDs,
		)
		if err != nil {
			return err
		}

		if err := validateScheduleScopeFilterTx(ctx, tx, filter, spec.ScopeType, spec.ScopeID); err != nil {
			return err
		}
		if err := validateScheduleScopeTargetTx(ctx, tx, spec.ScopeType, spec.ScopeID); err != nil {
			return err
		}
		if err := validateScheduleChannelRefsTx(ctx, tx, spec.ChannelIDs); err != nil {
			return err
		}

		now := s.clock()
		var nextRunAt *time.Time
		if spec.Enabled {
			next, err := ComputeNextRunAt(now, spec.RunTimes, spec.Timezone)
			if err != nil {
				return err
			}
			nextRunAt = &next
		}

		checksJSON, err := json.Marshal(spec.Checks)
		if err != nil {
			return fmt.Errorf("marshal checks: %w", err)
		}
		runTimesJSON, err := json.Marshal(spec.RunTimes)
		if err != nil {
			return fmt.Errorf("marshal run_times: %w", err)
		}
		channelIDsJSON, err := json.Marshal(spec.ChannelIDs)
		if err != nil {
			return fmt.Errorf("marshal channel_ids: %w", err)
		}

		uRow := tx.QueryRowContext(ctx, `
			UPDATE triage_schedules
			SET name = $1, enabled = $2, scope_type = $3, scope_id = $4,
			    checks = $5, run_times = $6, timezone = $7, window_hours = $8,
			    delivery_mode = $9, channel_ids = $10, next_run_at = $11, updated_at = $12
			WHERE id = $13
			RETURNING`+scheduleSelectColumns,
			spec.Name, spec.Enabled, spec.ScopeType, spec.ScopeID,
			string(checksJSON), string(runTimesJSON), spec.Timezone, spec.WindowHours,
			spec.DeliveryMode, string(channelIDsJSON), nextRunAt, now, id,
		)
		updated, err = scanTriageSchedule(uRow)
		if err != nil {
			return err
		}

		sid := updated.ID
		return s.writeScheduleAuditTx(ctx, tx, actorID, audit.ActionTriageScheduleUpdated, &sid, audit.OutcomeSuccess, map[string]any{
			"name":          updated.Name,
			"enabled":       updated.Enabled,
			"scope_type":    updated.ScopeType,
			"scope_id":      updated.ScopeID,
			"checks":        updated.Checks,
			"run_times":     updated.RunTimes,
			"timezone":      updated.Timezone,
			"window_hours":  updated.WindowHours,
			"delivery_mode": updated.DeliveryMode,
		})
	})
	if err != nil {
		return TriageSchedule{}, err
	}
	return updated, nil
}

// DeleteSchedule deletes a triage schedule and records a fail-closed audit event.
func (s *Store) DeleteSchedule(ctx context.Context, actorID *int64, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.runTx(ctx, func(tx *sql.Tx) error {
		var name, scopeType string
		var scopeID sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT name, scope_type, scope_id FROM triage_schedules WHERE id = $1 FOR UPDATE`, id).Scan(&name, &scopeType, &scopeID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var sidPtr *int64
		if scopeID.Valid {
			v := scopeID.Int64
			sidPtr = &v
		}
		if err := validateScheduleScopeFilterTx(ctx, tx, auth.ScopeFilterFrom(ctx), scopeType, sidPtr); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM triage_schedules WHERE id = $1`, id); err != nil {
			return err
		}
		sid := id
		return s.writeScheduleAuditTx(ctx, tx, actorID, audit.ActionTriageScheduleDeleted, &sid, audit.OutcomeSuccess, map[string]any{
			"name": name,
		})
	})
}

// ClaimDueSchedules atomically claims all enabled schedules with next_run_at <= now
// using FOR UPDATE SKIP LOCKED and advances their next_run_at before returning.
func (s *Store) ClaimDueSchedules(ctx context.Context, now time.Time) ([]TriageSchedule, error) {
	now = now.UTC()
	var claimed []TriageSchedule
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT`+scheduleSelectColumns+`
			FROM triage_schedules
			WHERE enabled = TRUE AND next_run_at IS NOT NULL AND next_run_at <= $1
			ORDER BY next_run_at ASC, id ASC
			FOR UPDATE SKIP LOCKED`, now)
		if err != nil {
			return err
		}

		for rows.Next() {
			sched, err := scanTriageSchedule(rows)
			if err != nil {
				_ = rows.Close()
				return err
			}
			claimed = append(claimed, sched)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		for i := range claimed {
			nextRun, err := ComputeNextRunAt(now, claimed[i].RunTimes, claimed[i].Timezone)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE triage_schedules
				SET next_run_at = $1, updated_at = $2
				WHERE id = $3`,
				nextRun, now, claimed[i].ID,
			); err != nil {
				return err
			}
			claimed[i].NextRunAt = &nextRun
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

// UpdateScheduleExecution persists the last execution timestamp and status of a schedule.
func (s *Store) UpdateScheduleExecution(ctx context.Context, id int64, lastRunAt time.Time, lastStatus string) error {
	if s == nil || s.db == nil {
		return errors.New("triage store database is nil")
	}
	if id <= 0 {
		return ErrNotFound
	}
	switch lastStatus {
	case string(StatusClean), string(StatusWarning), string(StatusCritical), string(StatusRestricted), ScheduleStatusSkipped, ScheduleStatusFailed:
	default:
		return fmt.Errorf("%w: invalid schedule last_status %q", ErrInvalidInput, lastStatus)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE triage_schedules
		SET last_run_at = $1, last_status = $2, updated_at = $3
		WHERE id = $4`,
		lastRunAt.UTC(), lastStatus, s.clock(), id,
	)
	if err != nil {
		return fmt.Errorf("update schedule execution: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveScheduleTargets returns trusted servers with configured credentials matching
// the requested scope along with their latest monitoring temperature and reboot telemetry.
func (s *Store) ResolveScheduleTargets(ctx context.Context, scopeType string, scopeID *int64) ([]ScheduleTargetServer, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("triage store database is nil")
	}

	var scopeClause string
	var args []any
	switch strings.TrimSpace(scopeType) {
	case ScopeAll:
		scopeClause = "TRUE"
	case ScopeGroup:
		if scopeID == nil || *scopeID <= 0 {
			return nil, fmt.Errorf("%w: scopeId must be positive for group scope", ErrInvalidInput)
		}
		scopeClause = `EXISTS (SELECT 1 FROM server_group_members gm WHERE gm.server_id = s.id AND gm.group_id = $1)`
		args = append(args, *scopeID)
	case ScopeTag:
		if scopeID == nil || *scopeID <= 0 {
			return nil, fmt.Errorf("%w: scopeId must be positive for tag scope", ErrInvalidInput)
		}
		scopeClause = `EXISTS (SELECT 1 FROM server_tag_members tm WHERE tm.server_id = s.id AND tm.tag_id = $1)`
		args = append(args, *scopeID)
	case ScopeServer:
		if scopeID == nil || *scopeID <= 0 {
			return nil, fmt.Errorf("%w: scopeId must be positive for server scope", ErrInvalidInput)
		}
		scopeClause = `s.id = $1`
		args = append(args, *scopeID)
	default:
		return nil, fmt.Errorf("%w: invalid scopeType %q", ErrInvalidInput, scopeType)
	}

	query := `
		SELECT s.id, s.name, s.hostname, m.temp_cpu_c, m.temp_max_c, m.reboot_required
		FROM servers s
		LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
		WHERE s.host_key IS NOT NULL AND s.host_key <> ''
		  AND ((s.credential_ciphertext IS NOT NULL AND s.credential_ciphertext <> '') OR s.ssh_key_id IS NOT NULL)
		  AND ` + scopeClause + `
		ORDER BY s.id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("resolve schedule targets: %w", err)
	}
	defer rows.Close()

	targets := make([]ScheduleTargetServer, 0)
	for rows.Next() {
		var (
			srv            ScheduleTargetServer
			tempCPUC       sql.NullFloat64
			tempMaxC       sql.NullFloat64
			rebootRequired sql.NullBool
		)
		if err := rows.Scan(&srv.ID, &srv.Name, &srv.Hostname, &tempCPUC, &tempMaxC, &rebootRequired); err != nil {
			return nil, fmt.Errorf("scan schedule target: %w", err)
		}
		if tempCPUC.Valid {
			v := tempCPUC.Float64
			srv.TempCPUC = &v
		}
		if tempMaxC.Valid {
			v := tempMaxC.Float64
			srv.TempMaxC = &v
		}
		if rebootRequired.Valid {
			v := rebootRequired.Bool
			srv.RebootRequired = &v
		}
		targets = append(targets, srv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate schedule targets: %w", err)
	}
	return targets, nil
}

func validateScheduleScopeTargetTx(ctx context.Context, tx *sql.Tx, scopeType string, scopeID *int64) error {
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
		return fmt.Errorf("%w: invalid scopeType", ErrInvalidInput)
	}
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE id = $1`, *scopeID).Scan(&exists)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: scope target not found", ErrInvalidReference)
		}
		return err
	}
	return nil
}

func validateScheduleChannelRefsTx(ctx context.Context, tx *sql.Tx, channelIDs []int64) error {
	if len(channelIDs) == 0 {
		return fmt.Errorf("%w: channelIds must not be empty", ErrInvalidInput)
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_channels WHERE id = ANY($1)`, channelIDs).Scan(&count); err != nil {
		return err
	}
	if count != len(channelIDs) {
		return fmt.Errorf("%w: one or more alert channels do not exist", ErrInvalidReference)
	}
	return nil
}

func validateScheduleScopeFilterTx(ctx context.Context, tx *sql.Tx, filter auth.AccessScopeFilter, scopeType string, scopeID *int64) error {
	if filter.Unrestricted {
		return nil
	}
	if filter.IsEmpty() {
		return ErrNotFound
	}
	switch scopeType {
	case ScopeAll:
		return ErrNotFound
	case ScopeGroup:
		if scopeID == nil || !filter.HasGroup(*scopeID) {
			return ErrNotFound
		}
		return nil
	case ScopeTag:
		if scopeID == nil || !filter.HasTag(*scopeID) {
			return ErrNotFound
		}
		return nil
	case ScopeServer:
		if scopeID == nil || *scopeID <= 0 {
			return ErrNotFound
		}
		clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", filter, 2)
		args := append([]any{*scopeID}, scopeArgs...)
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM servers srv WHERE srv.id = $1 AND `+clause, args...).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return nil
	default:
		return ErrNotFound
	}
}

func filterSchedulesByScope(ctx context.Context, db *sql.DB, filter auth.AccessScopeFilter, schedules []TriageSchedule) ([]TriageSchedule, error) {
	if filter.Unrestricted || len(schedules) == 0 {
		return schedules, nil
	}
	if filter.IsEmpty() {
		return []TriageSchedule{}, nil
	}

	serverIDs := make([]int64, 0)
	seenServers := make(map[int64]struct{})
	for _, sc := range schedules {
		if sc.ScopeType == ScopeServer && sc.ScopeID != nil && *sc.ScopeID > 0 {
			if _, ok := seenServers[*sc.ScopeID]; !ok {
				seenServers[*sc.ScopeID] = struct{}{}
				serverIDs = append(serverIDs, *sc.ScopeID)
			}
		}
	}

	accessibleServers := make(map[int64]bool, len(serverIDs))
	if len(serverIDs) > 0 {
		clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", filter, 2)
		args := append([]any{serverIDs}, scopeArgs...)
		rows, err := db.QueryContext(ctx,
			`SELECT srv.id FROM servers srv WHERE srv.id = ANY($1) AND `+clause,
			args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return nil, err
			}
			accessibleServers[id] = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	out := make([]TriageSchedule, 0, len(schedules))
	for _, sc := range schedules {
		switch sc.ScopeType {
		case ScopeGroup:
			if sc.ScopeID != nil && filter.HasGroup(*sc.ScopeID) {
				out = append(out, sc)
			}
		case ScopeTag:
			if sc.ScopeID != nil && filter.HasTag(*sc.ScopeID) {
				out = append(out, sc)
			}
		case ScopeServer:
			if sc.ScopeID != nil && accessibleServers[*sc.ScopeID] {
				out = append(out, sc)
			}
		}
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTriageRun(scanner rowScanner) (TriageRun, error) {
	var (
		run         TriageRun
		scheduleID  sql.NullInt64
		triggeredBy sql.NullInt64
		overall     string
		checksRaw   []byte
		resultsRaw  []byte
		startedAt   time.Time
		completedAt time.Time
	)
	if err := scanner.Scan(
		&run.ID, &run.ServerID, &run.ServerName, &scheduleID, &run.TriggerSource,
		&triggeredBy, &overall, &run.WindowHours,
		&checksRaw, &resultsRaw, &run.SummaryText,
		&startedAt, &completedAt, &run.DurationMS,
	); err != nil {
		return TriageRun{}, err
	}
	if scheduleID.Valid {
		v := scheduleID.Int64
		run.ScheduleID = &v
	}
	if triggeredBy.Valid {
		v := triggeredBy.Int64
		run.TriggeredByUserID = &v
	}
	run.OverallStatus = CheckStatus(overall)
	run.StartedAt = startedAt.UTC()
	run.CompletedAt = completedAt.UTC()

	run.ChecksRequested = []string{}
	if len(checksRaw) > 0 {
		if err := json.Unmarshal(checksRaw, &run.ChecksRequested); err != nil {
			return TriageRun{}, fmt.Errorf("decode checks_requested: %w", err)
		}
	}
	run.Results = []CheckResult{}
	if len(resultsRaw) > 0 {
		if err := json.Unmarshal(resultsRaw, &run.Results); err != nil {
			return TriageRun{}, fmt.Errorf("decode results: %w", err)
		}
	}
	return run, nil
}

func scanTriageSchedule(scanner rowScanner) (TriageSchedule, error) {
	var (
		sched       TriageSchedule
		scopeID     sql.NullInt64
		checksRaw   []byte
		runTimesRaw []byte
		channelsRaw []byte
		lastRunAt   sql.NullTime
		nextRunAt   sql.NullTime
		lastStatus  sql.NullString
		createdAt   time.Time
		updatedAt   time.Time
	)
	if err := scanner.Scan(
		&sched.ID, &sched.Name, &sched.Enabled, &sched.ScopeType, &scopeID,
		&checksRaw, &runTimesRaw, &sched.Timezone, &sched.WindowHours,
		&sched.DeliveryMode, &channelsRaw, &lastRunAt, &nextRunAt, &lastStatus,
		&createdAt, &updatedAt,
	); err != nil {
		return TriageSchedule{}, err
	}
	if scopeID.Valid {
		v := scopeID.Int64
		sched.ScopeID = &v
	}
	if lastRunAt.Valid {
		t := lastRunAt.Time.UTC()
		sched.LastRunAt = &t
	}
	if nextRunAt.Valid {
		t := nextRunAt.Time.UTC()
		sched.NextRunAt = &t
	}
	if lastStatus.Valid {
		s := lastStatus.String
		sched.LastStatus = &s
	}
	sched.CreatedAt = createdAt.UTC()
	sched.UpdatedAt = updatedAt.UTC()

	sched.Checks = []string{}
	if len(checksRaw) > 0 {
		if err := json.Unmarshal(checksRaw, &sched.Checks); err != nil {
			return TriageSchedule{}, fmt.Errorf("decode schedule checks: %w", err)
		}
	}
	sched.RunTimes = []string{}
	if len(runTimesRaw) > 0 {
		if err := json.Unmarshal(runTimesRaw, &sched.RunTimes); err != nil {
			return TriageSchedule{}, fmt.Errorf("decode schedule run_times: %w", err)
		}
	}
	sched.ChannelIDs = []int64{}
	if len(channelsRaw) > 0 {
		if err := json.Unmarshal(channelsRaw, &sched.ChannelIDs); err != nil {
			return TriageSchedule{}, fmt.Errorf("decode schedule channel_ids: %w", err)
		}
	}
	return sched, nil
}
