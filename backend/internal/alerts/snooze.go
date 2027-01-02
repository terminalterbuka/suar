package alerts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
)

const (
	SnoozeScopeServer = "server"
	SnoozeScopeGroup  = "group"
	maxSnoozeReason   = 240
)

var (
	ErrSnoozeNotFound = errors.New("alert snooze not found")
	ErrInvalidSnooze  = errors.New("invalid alert snooze")
)

// AlertSnooze represents a direct server or group alert maintenance snooze.
type AlertSnooze struct {
	ID         int64      `json:"id"`
	ScopeType  string     `json:"scopeType"`
	TargetID   int64      `json:"targetId"`
	TargetName string     `json:"targetName"`
	Reason     string     `json:"reason"`
	StartsAt   time.Time  `json:"startsAt"`
	ExpiresAt  *time.Time `json:"expiresAt"`
	CreatedBy  *int64     `json:"createdBy,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	ClearedAt  *time.Time `json:"clearedAt,omitempty"`
	ClearedBy  *int64     `json:"clearedBy,omitempty"`
}

// CreateSnoozeInput is the request payload for creating or replacing an active snooze.
type CreateSnoozeInput struct {
	ScopeType       string
	TargetID        int64
	DurationMinutes *int
	Reason          string
	CreatedBy       *int64
}

func normalizeSnoozeInput(in CreateSnoozeInput) (CreateSnoozeInput, error) {
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if in.ScopeType != SnoozeScopeServer && in.ScopeType != SnoozeScopeGroup {
		return in, fmt.Errorf("%w: scopeType must be server or group", ErrInvalidSnooze)
	}
	if in.TargetID <= 0 {
		return in, fmt.Errorf("%w: targetId must be positive", ErrInvalidSnooze)
	}
	if in.DurationMinutes != nil && *in.DurationMinutes <= 0 {
		return in, fmt.Errorf("%w: durationMinutes must be positive", ErrInvalidSnooze)
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) > maxSnoozeReason {
		in.Reason = in.Reason[:maxSnoozeReason]
	}
	return in, nil
}

func scanAlertSnooze(row interface{ Scan(...any) error }) (AlertSnooze, error) {
	var s AlertSnooze
	var expiresAt, clearedAt sql.NullTime
	var createdBy, clearedBy sql.NullInt64
	var targetName sql.NullString
	if err := row.Scan(
		&s.ID, &s.ScopeType, &s.TargetID, &targetName, &s.Reason,
		&s.StartsAt, &expiresAt, &createdBy, &s.CreatedAt, &clearedAt, &clearedBy,
	); err != nil {
		return AlertSnooze{}, err
	}
	s.TargetName = targetName.String
	s.StartsAt = s.StartsAt.UTC()
	s.CreatedAt = s.CreatedAt.UTC()
	if expiresAt.Valid {
		t := expiresAt.Time.UTC()
		s.ExpiresAt = &t
	}
	if createdBy.Valid {
		id := createdBy.Int64
		s.CreatedBy = &id
	}
	if clearedAt.Valid {
		t := clearedAt.Time.UTC()
		s.ClearedAt = &t
	}
	if clearedBy.Valid {
		id := clearedBy.Int64
		s.ClearedBy = &id
	}
	return s, nil
}

const (
	snoozeByIDQuery = `SELECT z.id, z.scope_type, z.target_id,
		COALESCE(CASE WHEN z.scope_type = 'server' THEN srv.name ELSE grp.name END, ''),
		z.reason, z.starts_at, z.expires_at, z.created_by, z.created_at, z.cleared_at, z.cleared_by
		FROM alert_snoozes z
		LEFT JOIN servers srv ON z.scope_type = 'server' AND srv.id = z.target_id
		LEFT JOIN server_groups grp ON z.scope_type = 'group' AND grp.id = z.target_id
		WHERE z.id = $1`

	activeSnoozesQuery = `SELECT z.id, z.scope_type, z.target_id,
		COALESCE(CASE WHEN z.scope_type = 'server' THEN srv.name ELSE grp.name END, ''),
		z.reason, z.starts_at, z.expires_at, z.created_by, z.created_at, z.cleared_at, z.cleared_by
		FROM alert_snoozes z
		LEFT JOIN servers srv ON z.scope_type = 'server' AND srv.id = z.target_id
		LEFT JOIN server_groups grp ON z.scope_type = 'group' AND grp.id = z.target_id
		WHERE z.cleared_at IS NULL
		  AND z.starts_at <= $1
		  AND (z.expires_at IS NULL OR z.expires_at > $1)
		ORDER BY z.created_at DESC, z.id DESC`

	sqlSnoozeServerExistsScoped = `
		SELECT EXISTS (
			SELECT 1
			FROM servers s
			WHERE s.id = $1
			  AND (
				EXISTS (SELECT 1 FROM server_group_members sgm WHERE sgm.server_id = s.id AND sgm.group_id = ANY($2))
				OR EXISTS (SELECT 1 FROM server_tag_members stm WHERE stm.server_id = s.id AND stm.tag_id = ANY($3))
			  )
		)`
)

// CreateSnooze validates target existence, supersedes any active snooze for the
// same (scope_type, target_id), and inserts the new snooze in one transaction.
func (s *Store) CreateSnooze(ctx context.Context, in CreateSnoozeInput) (AlertSnooze, error) {
	in, err := normalizeSnoozeInput(in)
	if err != nil {
		return AlertSnooze{}, err
	}

	filter := auth.ScopeFilterFrom(ctx)
	if !filter.Unrestricted {
		if filter.IsEmpty() {
			return AlertSnooze{}, ErrSnoozeNotFound
		}
		if in.ScopeType == SnoozeScopeGroup && !filter.HasGroup(in.TargetID) {
			return AlertSnooze{}, ErrSnoozeNotFound
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AlertSnooze{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists bool
	if in.ScopeType == SnoozeScopeServer {
		if filter.Unrestricted {
			err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)`, in.TargetID).Scan(&exists)
		} else {
			gIDs := filter.GroupIDs
			if gIDs == nil {
				gIDs = []int64{}
			}
			tIDs := filter.TagIDs
			if tIDs == nil {
				tIDs = []int64{}
			}
			err = tx.QueryRowContext(ctx, sqlSnoozeServerExistsScoped, in.TargetID, gIDs, tIDs).Scan(&exists)
		}
	} else {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_groups WHERE id = $1)`, in.TargetID).Scan(&exists)
	}
	if err != nil {
		return AlertSnooze{}, err
	}
	if !exists {
		return AlertSnooze{}, ErrSnoozeNotFound
	}

	now := s.clock()
	var expiresAt *time.Time
	if in.DurationMinutes != nil {
		t := now.Add(time.Duration(*in.DurationMinutes) * time.Minute)
		expiresAt = &t
	}

	// Supersede any active snooze on the same (scope_type, target_id).
	if _, err := tx.ExecContext(ctx, `
		UPDATE alert_snoozes
		SET cleared_at = $1, cleared_by = $2
		WHERE scope_type = $3 AND target_id = $4 AND cleared_at IS NULL`,
		now, in.CreatedBy, in.ScopeType, in.TargetID,
	); err != nil {
		return AlertSnooze{}, err
	}

	var id int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO alert_snoozes (scope_type, target_id, reason, starts_at, expires_at, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $4)
		RETURNING id`,
		in.ScopeType, in.TargetID, in.Reason, now, expiresAt, in.CreatedBy,
	).Scan(&id); err != nil {
		return AlertSnooze{}, err
	}

	row := tx.QueryRowContext(ctx, snoozeByIDQuery, id)
	created, err := scanAlertSnooze(row)
	if err != nil {
		return AlertSnooze{}, err
	}
	if s.audit != nil {
		rid := created.ID
		if err := s.audit.InsertTx(ctx, tx, audit.Event{
			UserID:       in.CreatedBy,
			Action:       "alert.snooze.created",
			ResourceType: "alert_snooze",
			ResourceID:   &rid,
			Outcome:      "ok",
			Metadata: map[string]any{
				"scopeType":       created.ScopeType,
				"targetId":        created.TargetID,
				"durationMinutes": in.DurationMinutes,
				"reason":          created.Reason,
			},
		}); err != nil {
			return AlertSnooze{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return AlertSnooze{}, err
	}
	return created, nil
}

// GetSnooze fetches a snooze record by ID.
func (s *Store) GetSnooze(ctx context.Context, id int64) (AlertSnooze, error) {
	row := s.db.QueryRowContext(ctx, snoozeByIDQuery, id)
	z, err := scanAlertSnooze(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertSnooze{}, ErrSnoozeNotFound
	}
	return z, err
}

// ClearSnooze marks an active snooze as cleared inside a transaction with a
// fail-closed audit event.
func (s *Store) ClearSnooze(ctx context.Context, id int64, actorID *int64) (AlertSnooze, error) {
	now := s.clock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AlertSnooze{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE alert_snoozes
		SET cleared_at = $1, cleared_by = $2
		WHERE id = $3 AND cleared_at IS NULL`,
		now, actorID, id,
	)
	if err != nil {
		return AlertSnooze{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return AlertSnooze{}, err
	}
	if n == 0 {
		return AlertSnooze{}, ErrSnoozeNotFound
	}
	row := tx.QueryRowContext(ctx, snoozeByIDQuery, id)
	cleared, err := scanAlertSnooze(row)
	if err != nil {
		return AlertSnooze{}, err
	}
	if s.audit != nil {
		rid := cleared.ID
		if err := s.audit.InsertTx(ctx, tx, audit.Event{
			UserID:       actorID,
			Action:       "alert.snooze.cleared",
			ResourceType: "alert_snooze",
			ResourceID:   &rid,
			Outcome:      "ok",
			Metadata: map[string]any{
				"scopeType": cleared.ScopeType,
				"targetId":  cleared.TargetID,
			},
		}); err != nil {
			return AlertSnooze{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return AlertSnooze{}, err
	}
	return cleared, nil
}

// ListActiveSnoozes returns all currently active snoozes ordered newest first,
// filtered by the caller's access scope.
func (s *Store) ListActiveSnoozes(ctx context.Context, filter auth.AccessScopeFilter) ([]AlertSnooze, error) {
	if filter.IsEmpty() {
		return []AlertSnooze{}, nil
	}
	now := s.clock()
	rows, err := s.db.QueryContext(ctx, activeSnoozesQuery, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AlertSnooze{}
	for rows.Next() {
		z, err := scanAlertSnooze(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// ActiveSnoozeForServer returns the active snooze covering serverID (direct or via group).
func (s *Store) ActiveSnoozeForServer(ctx context.Context, serverID int64) (*AlertSnooze, error) {
	m, err := s.ActiveSnoozesByServerIDs(ctx, []int64{serverID})
	if err != nil {
		return nil, err
	}
	if z, ok := m[serverID]; ok {
		return &z, nil
	}
	return nil, nil
}

// ActiveSnoozesByServerIDs batch-loads the active snooze (direct server snooze
// preferred over group snooze) for each server ID in one SQL query.
func (s *Store) ActiveSnoozesByServerIDs(ctx context.Context, serverIDs []int64) (map[int64]AlertSnooze, error) {
	result := make(map[int64]AlertSnooze)
	if len(serverIDs) == 0 {
		return result, nil
	}
	now := s.clock()
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.id,
			z.id, z.scope_type, z.target_id,
			COALESCE(CASE WHEN z.scope_type = 'server' THEN srv.name ELSE grp.name END, ''),
			z.reason, z.starts_at, z.expires_at, z.created_by, z.created_at, z.cleared_at, z.cleared_by
		FROM servers s
		JOIN alert_snoozes z
		  ON z.cleared_at IS NULL
		 AND z.starts_at <= $2
		 AND (z.expires_at IS NULL OR z.expires_at > $2)
		 AND (
			(z.scope_type = 'server' AND z.target_id = s.id)
			OR (z.scope_type = 'group' AND EXISTS (
				SELECT 1 FROM server_group_members gm
				WHERE gm.server_id = s.id AND gm.group_id = z.target_id
			))
		 )
		LEFT JOIN servers srv ON z.scope_type = 'server' AND srv.id = z.target_id
		LEFT JOIN server_groups grp ON z.scope_type = 'group' AND grp.id = z.target_id
		WHERE s.id = ANY($1)
		ORDER BY CASE WHEN z.scope_type = 'server' THEN 0 ELSE 1 END, z.created_at DESC, z.id DESC`,
		serverIDs, now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var sid int64
		var z AlertSnooze
		var expiresAt, clearedAt sql.NullTime
		var createdBy, clearedBy sql.NullInt64
		var targetName sql.NullString
		if err := rows.Scan(
			&sid,
			&z.ID, &z.ScopeType, &z.TargetID, &targetName, &z.Reason,
			&z.StartsAt, &expiresAt, &createdBy, &z.CreatedAt, &clearedAt, &clearedBy,
		); err != nil {
			return nil, err
		}
		if _, exists := result[sid]; exists {
			continue
		}
		z.TargetName = targetName.String
		z.StartsAt = z.StartsAt.UTC()
		z.CreatedAt = z.CreatedAt.UTC()
		if expiresAt.Valid {
			t := expiresAt.Time.UTC()
			z.ExpiresAt = &t
		}
		if createdBy.Valid {
			id := createdBy.Int64
			z.CreatedBy = &id
		}
		if clearedAt.Valid {
			t := clearedAt.Time.UTC()
			z.ClearedAt = &t
		}
		if clearedBy.Valid {
			id := clearedBy.Int64
			z.ClearedBy = &id
		}
		result[sid] = z
	}
	return result, rows.Err()
}

// CreateSnooze creates or supersedes an active snooze.
func (s *Service) CreateSnooze(ctx context.Context, in CreateSnoozeInput) (AlertSnooze, error) {
	return s.store.CreateSnooze(ctx, in)
}

// GetSnooze fetches a snooze by ID.
func (s *Service) GetSnooze(ctx context.Context, id int64) (AlertSnooze, error) {
	return s.store.GetSnooze(ctx, id)
}

// ClearSnooze clears an active snooze by ID.
func (s *Service) ClearSnooze(ctx context.Context, id int64, actorID *int64) (AlertSnooze, error) {
	return s.store.ClearSnooze(ctx, id, actorID)
}

// ListActiveSnoozes lists active snoozes within the caller's access scope.
func (s *Service) ListActiveSnoozes(ctx context.Context, filter auth.AccessScopeFilter) ([]AlertSnooze, error) {
	return s.store.ListActiveSnoozes(ctx, filter)
}

// ActiveSnoozeForServer returns the active snooze covering serverID, if any.
func (s *Service) ActiveSnoozeForServer(ctx context.Context, serverID int64) (*AlertSnooze, error) {
	return s.store.ActiveSnoozeForServer(ctx, serverID)
}
