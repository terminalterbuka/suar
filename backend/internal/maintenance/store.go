package maintenance

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
)

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Store persists maintenance windows in PostgreSQL using static literal SQL
// and fail-closed transactional audit logging.
type Store struct {
	db    *sql.DB
	audit auditWriter
	now   func() time.Time
}

// NewStore creates a maintenance window Store.
func NewStore(db *sql.DB, a auditWriter, clock func() time.Time) *Store {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Store{
		db:    db,
		audit: a,
		now:   clock,
	}
}

func (s *Store) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

const (
	sqlListMaintenanceWindows = `
		SELECT mw.id, mw.name, mw.description, mw.enabled, mw.schedule_type,
		       mw.starts_at, mw.ends_at, mw.cron_expr, mw.duration_minutes, mw.timezone,
		       mw.target_type, mw.target_id,
		       COALESCE(
		           CASE mw.target_type
		               WHEN 'server' THEN srv.name
		               WHEN 'group' THEN grp.name
		               WHEN 'tag' THEN tag.name
		               ELSE ''
		           END,
		           ''
		       ) AS target_name,
		       mw.suppress_alerts, mw.exclude_from_sla,
		       mw.created_by, mw.created_at, mw.updated_at
		FROM maintenance_windows mw
		LEFT JOIN servers srv ON mw.target_type = 'server' AND srv.id = mw.target_id
		LEFT JOIN server_groups grp ON mw.target_type = 'group' AND grp.id = mw.target_id
		LEFT JOIN server_tags tag ON mw.target_type = 'tag' AND tag.id = mw.target_id
		ORDER BY mw.created_at DESC, mw.id DESC`

	sqlListEnabledMaintenanceWindows = `
		SELECT mw.id, mw.name, mw.description, mw.enabled, mw.schedule_type,
		       mw.starts_at, mw.ends_at, mw.cron_expr, mw.duration_minutes, mw.timezone,
		       mw.target_type, mw.target_id,
		       COALESCE(
		           CASE mw.target_type
		               WHEN 'server' THEN srv.name
		               WHEN 'group' THEN grp.name
		               WHEN 'tag' THEN tag.name
		               ELSE ''
		           END,
		           ''
		       ) AS target_name,
		       mw.suppress_alerts, mw.exclude_from_sla,
		       mw.created_by, mw.created_at, mw.updated_at
		FROM maintenance_windows mw
		LEFT JOIN servers srv ON mw.target_type = 'server' AND srv.id = mw.target_id
		LEFT JOIN server_groups grp ON mw.target_type = 'group' AND grp.id = mw.target_id
		LEFT JOIN server_tags tag ON mw.target_type = 'tag' AND tag.id = mw.target_id
		WHERE mw.enabled = TRUE
		ORDER BY mw.created_at DESC, mw.id DESC`

	sqlGetMaintenanceWindowByID = `
		SELECT mw.id, mw.name, mw.description, mw.enabled, mw.schedule_type,
		       mw.starts_at, mw.ends_at, mw.cron_expr, mw.duration_minutes, mw.timezone,
		       mw.target_type, mw.target_id,
		       COALESCE(
		           CASE mw.target_type
		               WHEN 'server' THEN srv.name
		               WHEN 'group' THEN grp.name
		               WHEN 'tag' THEN tag.name
		               ELSE ''
		           END,
		           ''
		       ) AS target_name,
		       mw.suppress_alerts, mw.exclude_from_sla,
		       mw.created_by, mw.created_at, mw.updated_at
		FROM maintenance_windows mw
		LEFT JOIN servers srv ON mw.target_type = 'server' AND srv.id = mw.target_id
		LEFT JOIN server_groups grp ON mw.target_type = 'group' AND grp.id = mw.target_id
		LEFT JOIN server_tags tag ON mw.target_type = 'tag' AND tag.id = mw.target_id
		WHERE mw.id = $1`

	sqlInsertMaintenanceWindow = `
		INSERT INTO maintenance_windows (
			name, description, enabled, schedule_type,
			starts_at, ends_at, cron_expr, duration_minutes, timezone,
			target_type, target_id, suppress_alerts, exclude_from_sla,
			created_by, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15)
		RETURNING id`

	sqlUpdateMaintenanceWindow = `
		UPDATE maintenance_windows
		SET name = $2,
		    description = $3,
		    enabled = $4,
		    schedule_type = $5,
		    starts_at = $6,
		    ends_at = $7,
		    cron_expr = $8,
		    duration_minutes = $9,
		    timezone = $10,
		    target_type = $11,
		    target_id = $12,
		    suppress_alerts = $13,
		    exclude_from_sla = $14,
		    updated_at = $15
		WHERE id = $1`

	sqlDeleteMaintenanceWindow = `DELETE FROM maintenance_windows WHERE id = $1`

	sqlServerExistsByID = `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)`
	sqlGroupExistsByID  = `SELECT EXISTS (SELECT 1 FROM server_groups WHERE id = $1)`
	sqlTagExistsByID    = `SELECT EXISTS (SELECT 1 FROM server_tags WHERE id = $1)`

	sqlAllServerIDs = `SELECT id FROM servers ORDER BY id ASC`

	sqlScopedServerIDs = `
		SELECT DISTINCT server_id FROM (
			SELECT server_id FROM server_group_members WHERE group_id = ANY($1)
			UNION
			SELECT server_id FROM server_tag_members WHERE tag_id = ANY($2)
		) scoped
		ORDER BY server_id ASC`

	sqlServerGroupMembersByServerIDs = `
		SELECT server_id, group_id
		FROM server_group_members
		WHERE server_id = ANY($1)
		ORDER BY server_id ASC, group_id ASC`

	sqlServerTagMembersByServerIDs = `
		SELECT server_id, tag_id
		FROM server_tag_members
		WHERE server_id = ANY($1)
		ORDER BY server_id ASC, tag_id ASC`
)

func scanWindow(row interface{ Scan(...any) error }) (Window, error) {
	var w Window
	var startsAt, endsAt sql.NullTime
	var cronExpr sql.NullString
	var durationMinutes sql.NullInt32
	var targetID, createdBy sql.NullInt64
	if err := row.Scan(
		&w.ID, &w.Name, &w.Description, &w.Enabled, &w.ScheduleType,
		&startsAt, &endsAt, &cronExpr, &durationMinutes, &w.Timezone,
		&w.TargetType, &targetID, &w.TargetName,
		&w.SuppressAlerts, &w.ExcludeFromSLA,
		&createdBy, &w.CreatedAt, &w.UpdatedAt,
	); err != nil {
		return Window{}, err
	}
	w.CreatedAt = w.CreatedAt.UTC()
	w.UpdatedAt = w.UpdatedAt.UTC()
	if startsAt.Valid {
		t := startsAt.Time.UTC()
		w.StartsAt = &t
	}
	if endsAt.Valid {
		t := endsAt.Time.UTC()
		w.EndsAt = &t
	}
	if cronExpr.Valid {
		v := cronExpr.String
		w.CronExpr = &v
	}
	if durationMinutes.Valid {
		v := int(durationMinutes.Int32)
		w.DurationMinutes = &v
	}
	if targetID.Valid {
		v := targetID.Int64
		w.TargetID = &v
	}
	if createdBy.Valid {
		v := createdBy.Int64
		w.CreatedBy = &v
	}
	return w, nil
}

func verifyTargetExistsTx(ctx context.Context, tx *sql.Tx, targetType string, targetID *int64) error {
	if targetType == TargetTypeAll {
		return nil
	}
	if targetID == nil || *targetID <= 0 {
		return ErrTargetNotFound
	}
	var exists bool
	var err error
	switch targetType {
	case TargetTypeServer:
		err = tx.QueryRowContext(ctx, sqlServerExistsByID, *targetID).Scan(&exists)
	case TargetTypeGroup:
		err = tx.QueryRowContext(ctx, sqlGroupExistsByID, *targetID).Scan(&exists)
	case TargetTypeTag:
		err = tx.QueryRowContext(ctx, sqlTagExistsByID, *targetID).Scan(&exists)
	default:
		return ErrInvalidInput
	}
	if err != nil {
		return err
	}
	if !exists {
		return ErrTargetNotFound
	}
	return nil
}

func (s *Store) writeAuditTx(ctx context.Context, tx *sql.Tx, actorID *int64, action string, resourceID *int64, metadata map[string]any) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:       actorID,
		Action:       action,
		ResourceType: audit.ResourceTypeMaintenanceWindow,
		ResourceID:   resourceID,
		Outcome:      audit.OutcomeSuccess,
		Metadata:     metadata,
		CreatedAt:    s.clock(),
	}); err != nil {
		return errors.Join(ErrAuditUnavailable, err)
	}
	return nil
}

// List returns all maintenance windows ordered newest first.
func (s *Store) List(ctx context.Context) ([]Window, error) {
	rows, err := s.db.QueryContext(ctx, sqlListMaintenanceWindows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Window, 0)
	for rows.Next() {
		w, err := scanWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ListEnabled returns all enabled maintenance windows ordered newest first.
func (s *Store) ListEnabled(ctx context.Context) ([]Window, error) {
	rows, err := s.db.QueryContext(ctx, sqlListEnabledMaintenanceWindows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Window, 0)
	for rows.Next() {
		w, err := scanWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Get returns a single maintenance window by ID or ErrNotFound.
func (s *Store) Get(ctx context.Context, id int64) (Window, error) {
	row := s.db.QueryRowContext(ctx, sqlGetMaintenanceWindowByID, id)
	w, err := scanWindow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Window{}, ErrNotFound
	}
	return w, err
}

// Create validates, persists, and fail-closed audits a new maintenance window.
func (s *Store) Create(ctx context.Context, actorID *int64, in UpsertInput) (Window, error) {
	norm, err := ValidateInput(in)
	if err != nil {
		return Window{}, err
	}
	if s.audit == nil {
		return Window{}, ErrAuditUnavailable
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Window{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := verifyTargetExistsTx(ctx, tx, norm.TargetType, norm.TargetID); err != nil {
		return Window{}, err
	}

	now := s.clock()
	var id int64
	if err := tx.QueryRowContext(ctx, sqlInsertMaintenanceWindow,
		norm.Name, norm.Description, norm.Enabled, norm.ScheduleType,
		norm.StartsAt, norm.EndsAt, norm.CronExpr, norm.DurationMinutes, norm.Timezone,
		norm.TargetType, norm.TargetID, norm.SuppressAlerts, norm.ExcludeFromSLA,
		actorID, now,
	).Scan(&id); err != nil {
		return Window{}, err
	}

	created, err := scanWindow(tx.QueryRowContext(ctx, sqlGetMaintenanceWindowByID, id))
	if err != nil {
		return Window{}, err
	}

	rid := created.ID
	if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionMaintenanceWindowCreated, &rid, map[string]any{
		"name":             created.Name,
		"schedule_type":    created.ScheduleType,
		"target_type":      created.TargetType,
		"target_id":        created.TargetID,
		"enabled":          created.Enabled,
		"suppress_alerts":  created.SuppressAlerts,
		"exclude_from_sla": created.ExcludeFromSLA,
	}); err != nil {
		return Window{}, err
	}

	if err := tx.Commit(); err != nil {
		return Window{}, err
	}
	return created, nil
}

// Update validates, updates, and fail-closed audits an existing maintenance window.
func (s *Store) Update(ctx context.Context, actorID *int64, id int64, in UpsertInput) (Window, error) {
	norm, err := ValidateInput(in)
	if err != nil {
		return Window{}, err
	}
	if s.audit == nil {
		return Window{}, ErrAuditUnavailable
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Window{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := verifyTargetExistsTx(ctx, tx, norm.TargetType, norm.TargetID); err != nil {
		return Window{}, err
	}

	now := s.clock()
	res, err := tx.ExecContext(ctx, sqlUpdateMaintenanceWindow,
		id,
		norm.Name, norm.Description, norm.Enabled, norm.ScheduleType,
		norm.StartsAt, norm.EndsAt, norm.CronExpr, norm.DurationMinutes, norm.Timezone,
		norm.TargetType, norm.TargetID, norm.SuppressAlerts, norm.ExcludeFromSLA,
		now,
	)
	if err != nil {
		return Window{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Window{}, err
	}
	if n == 0 {
		return Window{}, ErrNotFound
	}

	updated, err := scanWindow(tx.QueryRowContext(ctx, sqlGetMaintenanceWindowByID, id))
	if err != nil {
		return Window{}, err
	}

	rid := updated.ID
	if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionMaintenanceWindowUpdated, &rid, map[string]any{
		"name":             updated.Name,
		"schedule_type":    updated.ScheduleType,
		"target_type":      updated.TargetType,
		"target_id":        updated.TargetID,
		"enabled":          updated.Enabled,
		"suppress_alerts":  updated.SuppressAlerts,
		"exclude_from_sla": updated.ExcludeFromSLA,
	}); err != nil {
		return Window{}, err
	}

	if err := tx.Commit(); err != nil {
		return Window{}, err
	}
	return updated, nil
}

// Delete removes a maintenance window by ID and writes a fail-closed audit event.
func (s *Store) Delete(ctx context.Context, actorID *int64, id int64) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	existing, err := scanWindow(tx.QueryRowContext(ctx, sqlGetMaintenanceWindowByID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx, sqlDeleteMaintenanceWindow, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}

	rid := existing.ID
	if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionMaintenanceWindowDeleted, &rid, map[string]any{
		"name":        existing.Name,
		"target_type": existing.TargetType,
		"target_id":   existing.TargetID,
	}); err != nil {
		return err
	}

	return tx.Commit()
}

// LoadServerTargets batch-loads group and tag memberships for serverIDs without N+1 queries.
func (s *Store) LoadServerTargets(ctx context.Context, serverIDs []int64) ([]ServerTarget, error) {
	if len(serverIDs) == 0 {
		return []ServerTarget{}, nil
	}
	targetsByID := make(map[int64]*ServerTarget, len(serverIDs))
	uniqueIDs := make([]int64, 0, len(serverIDs))
	for _, id := range serverIDs {
		if _, seen := targetsByID[id]; seen {
			continue
		}
		t := &ServerTarget{ServerID: id}
		targetsByID[id] = t
		uniqueIDs = append(uniqueIDs, id)
	}
	sort.Slice(uniqueIDs, func(i, j int) bool { return uniqueIDs[i] < uniqueIDs[j] })

	gRows, err := s.db.QueryContext(ctx, sqlServerGroupMembersByServerIDs, uniqueIDs)
	if err != nil {
		return nil, err
	}
	defer gRows.Close()
	for gRows.Next() {
		var sid, gid int64
		if err := gRows.Scan(&sid, &gid); err != nil {
			return nil, err
		}
		if t, ok := targetsByID[sid]; ok {
			t.GroupIDs = append(t.GroupIDs, gid)
		}
	}
	if err := gRows.Err(); err != nil {
		return nil, err
	}

	tRows, err := s.db.QueryContext(ctx, sqlServerTagMembersByServerIDs, uniqueIDs)
	if err != nil {
		return nil, err
	}
	defer tRows.Close()
	for tRows.Next() {
		var sid, tid int64
		if err := tRows.Scan(&sid, &tid); err != nil {
			return nil, err
		}
		if t, ok := targetsByID[sid]; ok {
			t.TagIDs = append(t.TagIDs, tid)
		}
	}
	if err := tRows.Err(); err != nil {
		return nil, err
	}

	out := make([]ServerTarget, 0, len(uniqueIDs))
	for _, id := range uniqueIDs {
		out = append(out, *targetsByID[id])
	}
	return out, nil
}

// ListAllServerTargets loads all servers with their group and tag memberships.
func (s *Store) ListAllServerTargets(ctx context.Context) ([]ServerTarget, error) {
	rows, err := s.db.QueryContext(ctx, sqlAllServerIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.LoadServerTargets(ctx, ids)
}

// ListScopedServerTargets loads server targets visible under filter.
func (s *Store) ListScopedServerTargets(ctx context.Context, filter auth.AccessScopeFilter) ([]ServerTarget, error) {
	if filter.Unrestricted {
		return s.ListAllServerTargets(ctx)
	}
	if filter.IsEmpty() {
		return []ServerTarget{}, nil
	}
	groupIDs := filter.GroupIDs
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	tagIDs := filter.TagIDs
	if tagIDs == nil {
		tagIDs = []int64{}
	}
	rows, err := s.db.QueryContext(ctx, sqlScopedServerIDs, groupIDs, tagIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.LoadServerTargets(ctx, ids)
}
