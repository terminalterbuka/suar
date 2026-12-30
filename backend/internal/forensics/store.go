package forensics

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"suar/internal/audit"
)

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Store persists alert events, forensic snapshots, and incident postmortems
// using 100% static literal SQL and fail-closed transactional audit logging.
type Store struct {
	db    *sql.DB
	audit auditWriter
	now   func() time.Time
}

// NewStore creates a forensics Store.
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
	sqlInsertAlertEvent = `
		INSERT INTO alert_events (
			rule_id, rule_name, condition, severity,
			server_id, server_name, summary, fired_at, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
		RETURNING id`

	sqlResolveOpenAlertEvents = `
		UPDATE alert_events
		SET resolved_at = $3
		WHERE rule_id = $1 AND server_id = $2 AND resolved_at IS NULL`

	sqlGetAlertEventByID = `
		SELECT e.id, e.rule_id, e.rule_name, e.condition, e.severity,
		       e.server_id, e.server_name, COALESCE(srv.hostname, ''),
		       e.summary, e.fired_at, e.resolved_at, e.created_at,
		       e.top_processes, e.top_processes_restricted,
		       (fs.id IS NOT NULL) AS has_forensics,
		       COALESCE(fs.status, '') AS forensics_status,
		       (pm.id IS NOT NULL) AS has_postmortem,
		       COALESCE(pm.status, '') AS postmortem_status
		FROM alert_events e
		LEFT JOIN servers srv ON srv.id = e.server_id
		LEFT JOIN forensic_snapshots fs ON fs.event_id = e.id
		LEFT JOIN incident_postmortems pm ON pm.event_id = e.id
		WHERE e.id = $1`

	sqlListAllAlertEvents = `
		SELECT e.id, e.rule_id, e.rule_name, e.condition, e.severity,
		       e.server_id, e.server_name, COALESCE(srv.hostname, ''),
		       e.summary, e.fired_at, e.resolved_at, e.created_at,
		       e.top_processes, e.top_processes_restricted,
		       (fs.id IS NOT NULL) AS has_forensics,
		       COALESCE(fs.status, '') AS forensics_status,
		       (pm.id IS NOT NULL) AS has_postmortem,
		       COALESCE(pm.status, '') AS postmortem_status
		FROM alert_events e
		LEFT JOIN servers srv ON srv.id = e.server_id
		LEFT JOIN forensic_snapshots fs ON fs.event_id = e.id
		LEFT JOIN incident_postmortems pm ON pm.event_id = e.id
		ORDER BY e.fired_at DESC, e.id DESC
		LIMIT $1`

	sqlListScopedAlertEvents = `
		SELECT e.id, e.rule_id, e.rule_name, e.condition, e.severity,
		       e.server_id, e.server_name, COALESCE(srv.hostname, ''),
		       e.summary, e.fired_at, e.resolved_at, e.created_at,
		       e.top_processes, e.top_processes_restricted,
		       (fs.id IS NOT NULL) AS has_forensics,
		       COALESCE(fs.status, '') AS forensics_status,
		       (pm.id IS NOT NULL) AS has_postmortem,
		       COALESCE(pm.status, '') AS postmortem_status
		FROM alert_events e
		LEFT JOIN servers srv ON srv.id = e.server_id
		LEFT JOIN forensic_snapshots fs ON fs.event_id = e.id
		LEFT JOIN incident_postmortems pm ON pm.event_id = e.id
		WHERE e.server_id = ANY($1)
		ORDER BY e.fired_at DESC, e.id DESC
		LIMIT $2`

	sqlUpsertSnapshot = `
		INSERT INTO forensic_snapshots (
			event_id, server_id, rule_name, severity, status,
			captured_at, duration_ms, truncated, byte_size, summary, sections_json, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $6)
		ON CONFLICT (event_id) DO UPDATE SET
			status = EXCLUDED.status,
			captured_at = EXCLUDED.captured_at,
			duration_ms = EXCLUDED.duration_ms,
			truncated = EXCLUDED.truncated,
			byte_size = EXCLUDED.byte_size,
			summary = EXCLUDED.summary,
			sections_json = EXCLUDED.sections_json
		RETURNING id, created_at`

	sqlGetSnapshotByEventID = `
		SELECT id, event_id, server_id, rule_name, severity, status,
		       captured_at, duration_ms, truncated, byte_size, summary, sections_json, created_at
		FROM forensic_snapshots
		WHERE event_id = $1`

	sqlListSnapshotsByServer = `
		SELECT id, event_id, server_id, rule_name, severity, status,
		       captured_at, duration_ms, truncated, byte_size, summary, sections_json, created_at
		FROM forensic_snapshots
		WHERE server_id = $1
		ORDER BY captured_at DESC, id DESC
		LIMIT $2`

	sqlGetPostmortemByEventID = `
		SELECT id, event_id, server_id, status, summary, root_cause, impact,
		       remediation, notes, updated_by, created_at, updated_at
		FROM incident_postmortems
		WHERE event_id = $1`

	sqlUpsertPostmortem = `
		INSERT INTO incident_postmortems (
			event_id, server_id, status, summary, root_cause, impact,
			remediation, notes, updated_by, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
		ON CONFLICT (event_id) DO UPDATE SET
			status = EXCLUDED.status,
			summary = EXCLUDED.summary,
			root_cause = EXCLUDED.root_cause,
			impact = EXCLUDED.impact,
			remediation = EXCLUDED.remediation,
			notes = EXCLUDED.notes,
			updated_by = EXCLUDED.updated_by,
			updated_at = EXCLUDED.updated_at
		RETURNING id, event_id, server_id, status, summary, root_cause, impact,
		          remediation, notes, updated_by, created_at, updated_at`
)

func scanAlertEvent(row interface{ Scan(...any) error }) (AlertEvent, error) {
	var e AlertEvent
	var ruleID sql.NullInt64
	var resolvedAt sql.NullTime
	var topProcessesRaw []byte
	if err := row.Scan(
		&e.ID, &ruleID, &e.RuleName, &e.Condition, &e.Severity,
		&e.ServerID, &e.ServerName, &e.ServerHostname,
		&e.Summary, &e.FiredAt, &resolvedAt, &e.CreatedAt,
		&topProcessesRaw, &e.TopProcessesRestricted,
		&e.HasForensics, &e.ForensicsStatus, &e.HasPostmortem, &e.PostmortemStatus,
	); err != nil {
		return AlertEvent{}, err
	}
	e.FiredAt = e.FiredAt.UTC()
	e.CreatedAt = e.CreatedAt.UTC()
	if ruleID.Valid {
		v := ruleID.Int64
		e.RuleID = &v
	}
	if resolvedAt.Valid {
		t := resolvedAt.Time.UTC()
		e.ResolvedAt = &t
	}
	if len(topProcessesRaw) > 0 {
		var procs []TopProcess
		if err := json.Unmarshal(topProcessesRaw, &procs); err == nil && len(procs) > 0 {
			e.TopProcesses = procs
		}
	}
	return e, nil
}

func scanSnapshot(row interface{ Scan(...any) error }) (Snapshot, error) {
	var snap Snapshot
	var rawSections []byte
	if err := row.Scan(
		&snap.ID, &snap.EventID, &snap.ServerID, &snap.RuleName, &snap.Severity, &snap.Status,
		&snap.CapturedAt, &snap.DurationMS, &snap.Truncated, &snap.ByteSize, &snap.Summary,
		&rawSections, &snap.CreatedAt,
	); err != nil {
		return Snapshot{}, err
	}
	snap.CapturedAt = snap.CapturedAt.UTC()
	snap.CreatedAt = snap.CreatedAt.UTC()
	if len(rawSections) > 0 {
		if err := json.Unmarshal(rawSections, &snap.Sections); err != nil {
			snap.Sections = []Section{}
		}
	}
	if snap.Sections == nil {
		snap.Sections = []Section{}
	}
	return snap, nil
}

func scanPostmortem(row interface{ Scan(...any) error }) (Postmortem, error) {
	var pm Postmortem
	var updatedBy sql.NullInt64
	if err := row.Scan(
		&pm.ID, &pm.EventID, &pm.ServerID, &pm.Status, &pm.Summary, &pm.RootCause,
		&pm.Impact, &pm.Remediation, &pm.Notes, &updatedBy, &pm.CreatedAt, &pm.UpdatedAt,
	); err != nil {
		return Postmortem{}, err
	}
	pm.CreatedAt = pm.CreatedAt.UTC()
	pm.UpdatedAt = pm.UpdatedAt.UTC()
	if updatedBy.Valid {
		v := updatedBy.Int64
		pm.UpdatedBy = &v
	}
	return pm, nil
}

// CreateEvent persists a new firing alert event and returns its ID.
func (s *Store) CreateEvent(ctx context.Context, ruleID *int64, ruleName, condition, severity string, serverID int64, serverName, summary string, firedAt time.Time) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, sqlInsertAlertEvent,
		ruleID, ruleName, condition, severity, serverID, serverName, summary, firedAt.UTC(),
	).Scan(&id)
	return id, err
}

// ResolveOpenEvents marks open alert_events rows for (ruleID, serverID) as resolved.
func (s *Store) ResolveOpenEvents(ctx context.Context, ruleID, serverID int64, resolvedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, sqlResolveOpenAlertEvents, ruleID, serverID, resolvedAt.UTC())
	return err
}

// GetEvent returns an alert event by ID or ErrNotFound.
func (s *Store) GetEvent(ctx context.Context, eventID int64) (AlertEvent, error) {
	ev, err := scanAlertEvent(s.db.QueryRowContext(ctx, sqlGetAlertEventByID, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		return AlertEvent{}, ErrNotFound
	}
	return ev, err
}

// ListEvents lists recent alert events, optionally filtered to serverIDs.
func (s *Store) ListEvents(ctx context.Context, serverIDs []int64, limit int) ([]AlertEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if serverIDs == nil {
		rows, err = s.db.QueryContext(ctx, sqlListAllAlertEvents, limit)
	} else {
		if len(serverIDs) == 0 {
			return []AlertEvent{}, nil
		}
		rows, err = s.db.QueryContext(ctx, sqlListScopedAlertEvents, serverIDs, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AlertEvent, 0)
	for rows.Next() {
		ev, err := scanAlertEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// SaveSnapshot inserts or updates the forensic snapshot for snap.EventID.
func (s *Store) SaveSnapshot(ctx context.Context, snap Snapshot) (Snapshot, error) {
	if snap.Sections == nil {
		snap.Sections = []Section{}
	}
	rawJSON, err := json.Marshal(snap.Sections)
	if err != nil {
		return Snapshot{}, err
	}
	if len(rawJSON) > MaxSnapshotBytes {
		rawJSON = []byte("[]")
		snap.Truncated = true
	}
	snap.ByteSize = len(rawJSON)
	if snap.CapturedAt.IsZero() {
		snap.CapturedAt = s.clock()
	}
	if snap.DurationMS < 0 {
		snap.DurationMS = 0
	}

	err = s.db.QueryRowContext(ctx, sqlUpsertSnapshot,
		snap.EventID, snap.ServerID, snap.RuleName, snap.Severity, snap.Status,
		snap.CapturedAt.UTC(), snap.DurationMS, snap.Truncated, snap.ByteSize,
		snap.Summary, rawJSON,
	).Scan(&snap.ID, &snap.CreatedAt)
	if err != nil {
		return Snapshot{}, err
	}
	snap.CreatedAt = snap.CreatedAt.UTC()
	return snap, nil
}

// GetSnapshotByEventID returns the forensic snapshot for eventID or ErrNotFound.
func (s *Store) GetSnapshotByEventID(ctx context.Context, eventID int64) (Snapshot, error) {
	snap, err := scanSnapshot(s.db.QueryRowContext(ctx, sqlGetSnapshotByEventID, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrNotFound
	}
	return snap, err
}

// ListSnapshotsByServer returns recent forensic snapshots for serverID.
func (s *Store) ListSnapshotsByServer(ctx context.Context, serverID int64, limit int) ([]Snapshot, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, sqlListSnapshotsByServer, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Snapshot, 0)
	for rows.Next() {
		snap, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

// GetPostmortemByEventID returns the operator postmortem for eventID or ErrNotFound.
func (s *Store) GetPostmortemByEventID(ctx context.Context, eventID int64) (Postmortem, error) {
	pm, err := scanPostmortem(s.db.QueryRowContext(ctx, sqlGetPostmortemByEventID, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		return Postmortem{}, ErrNotFound
	}
	return pm, err
}

// UpsertPostmortem validates, upserts, and fail-closed audits an incident postmortem.
func (s *Store) UpsertPostmortem(ctx context.Context, eventID, serverID int64, actorID *int64, in UpsertPostmortemInput) (Postmortem, error) {
	norm, err := ValidatePostmortemInput(in)
	if err != nil {
		return Postmortem{}, err
	}
	if s.audit == nil {
		return Postmortem{}, ErrAuditUnavailable
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Postmortem{}, err
	}
	defer func() { _ = tx.Rollback() }()

	now := s.clock()
	pm, err := scanPostmortem(tx.QueryRowContext(ctx, sqlUpsertPostmortem,
		eventID, serverID, norm.Status, norm.Summary, norm.RootCause,
		norm.Impact, norm.Remediation, norm.Notes, actorID, now,
	))
	if err != nil {
		return Postmortem{}, err
	}

	rid := pm.ID
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:       actorID,
		Action:       audit.ActionIncidentPostmortemUpdated,
		ResourceType: audit.ResourceTypeIncidentPostmortem,
		ResourceID:   &rid,
		Outcome:      audit.OutcomeSuccess,
		Metadata: map[string]any{
			"event_id":  eventID,
			"server_id": serverID,
			"status":    pm.Status,
		},
		CreatedAt: now,
	}); err != nil {
		return Postmortem{}, errors.Join(ErrAuditUnavailable, err)
	}

	if err := tx.Commit(); err != nil {
		return Postmortem{}, err
	}
	return pm, nil
}
