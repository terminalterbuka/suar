package cert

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

// Store persists SSL/TLS certificate monitoring targets and inspection history.
type Store struct {
	db    *sql.DB
	audit auditWriter
	now   func() time.Time
}

// NewStore builds a Store backed by db and audit.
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
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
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

func (s *Store) writeAuditTx(ctx context.Context, tx *sql.Tx, actorID int64, action string, certID *int64, outcome string, metadata map[string]any) error {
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
		ResourceType:  audit.ResourceTypeCertificate,
		ResourceID:    certID,
		Outcome:       outcome,
		CorrelationID: corr,
		Metadata:      metadata,
		CreatedAt:     s.clock(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

const certSelectSQL = `
	SELECT c.id, c.name, c.host, c.port, c.sni, c.server_id, s.name,
	       c.enabled, c.warning_days, c.critical_days, c.status,
	       c.subject, c.issuer, c.sans, c.not_before, c.not_after,
	       c.days_remaining, c.chain_valid, c.fingerprint_sha256,
	       c.last_error, c.last_checked_at, c.last_alert_state, c.last_alerted_at,
	       c.created_by, c.updated_by, c.created_at, c.updated_at
	FROM ssl_certificates c
	LEFT JOIN servers s ON s.id = c.server_id`

func scanCertificate(row interface{ Scan(...any) error }) (Certificate, error) {
	var c Certificate
	var sni, serverName, subject, issuer, fingerprint, lastErr, lastAlertState sql.NullString
	var serverID, createdBy, updatedBy sql.NullInt64
	var daysRemaining sql.NullInt64
	var chainValid sql.NullBool
	var notBefore, notAfter, lastCheckedAt, lastAlertedAt sql.NullTime
	var sansRaw []byte
	var createdAt, updatedAt time.Time

	err := row.Scan(
		&c.ID, &c.Name, &c.Host, &c.Port, &sni, &serverID, &serverName,
		&c.Enabled, &c.WarningDays, &c.CriticalDays, &c.Status,
		&subject, &issuer, &sansRaw, &notBefore, &notAfter,
		&daysRemaining, &chainValid, &fingerprint,
		&lastErr, &lastCheckedAt, &lastAlertState, &lastAlertedAt,
		&createdBy, &updatedBy, &createdAt, &updatedAt,
	)
	if err != nil {
		return Certificate{}, err
	}

	c.SNI = nullStrPtr(sni)
	c.ServerID = nullInt64Ptr(serverID)
	c.ServerName = nullStrPtr(serverName)
	c.Subject = nullStrPtr(subject)
	c.Issuer = nullStrPtr(issuer)
	c.NotBefore = nullTimePtr(notBefore)
	c.NotAfter = nullTimePtr(notAfter)
	if daysRemaining.Valid {
		v := int(daysRemaining.Int64)
		c.DaysRemaining = &v
	}
	if chainValid.Valid {
		v := chainValid.Bool
		c.ChainValid = &v
	}
	c.FingerprintSHA256 = nullStrPtr(fingerprint)
	c.LastError = nullStrPtr(lastErr)
	c.LastCheckedAt = nullTimePtr(lastCheckedAt)
	c.LastAlertState = nullStrPtr(lastAlertState)
	c.LastAlertedAt = nullTimePtr(lastAlertedAt)
	c.CreatedBy = nullInt64Ptr(createdBy)
	c.UpdatedBy = nullInt64Ptr(updatedBy)
	c.CreatedAt = createdAt.UTC()
	c.UpdatedAt = updatedAt.UTC()

	c.SANs = []string{}
	if len(sansRaw) > 0 {
		var decoded []string
		if err := json.Unmarshal(sansRaw, &decoded); err == nil && decoded != nil {
			c.SANs = decoded
		}
	}
	return c, nil
}

func (s *Store) ensureServerAccessible(ctx context.Context, exec dbExecer, serverID int64) error {
	if serverID <= 0 {
		return fmt.Errorf("%w: invalid serverId", ErrInvalidInput)
	}
	var exists int
	if err := exec.QueryRowContext(ctx, `SELECT 1 FROM servers WHERE id = $1`, serverID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: linked server not found", ErrInvalidInput)
		}
		return err
	}
	return s.checkExistingServerScope(ctx, exec, serverID)
}

func (s *Store) checkExistingServerScope(ctx context.Context, exec dbExecer, serverID int64) error {
	filter := auth.ScopeFilterFrom(ctx)
	if filter.Unrestricted {
		return nil
	}
	if filter.IsEmpty() {
		return ErrForbidden
	}
	clause, args, _ := auth.SQLServerScopeClause("s", filter, 2)
	allArgs := append([]any{serverID}, args...)
	var allowed int
	err := exec.QueryRowContext(ctx,
		`SELECT 1 FROM servers s WHERE s.id = $1 AND `+clause, allArgs...).Scan(&allowed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

// List returns scoped SSL/TLS certificates and status summary counts.
func (s *Store) List(ctx context.Context, serverIDFilter *int64) (ListResult, error) {
	clauses := make([]string, 0, 2)
	args := make([]any, 0, 3)
	idx := 1

	filter := auth.ScopeFilterFrom(ctx)
	if !filter.Unrestricted {
		if filter.IsEmpty() {
			clauses = append(clauses, `c.server_id IS NULL`)
		} else {
			clause, scopeArgs, nextIdx := auth.SQLServerScopeClause("s", filter, idx)
			clauses = append(clauses, `(c.server_id IS NULL OR (s.id IS NOT NULL AND `+clause+`))`)
			args = append(args, scopeArgs...)
			idx = nextIdx
		}
	}
	if serverIDFilter != nil {
		clauses = append(clauses, fmt.Sprintf(`c.server_id = $%d`, idx))
		args = append(args, *serverIDFilter)
		idx++
	}

	query := certSelectSQL
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, " AND ")
	}
	query += ` ORDER BY
		CASE c.status
			WHEN 'expired' THEN 0
			WHEN 'error' THEN 1
			WHEN 'expiring' THEN 2
			WHEN 'pending' THEN 3
			ELSE 4
		END ASC,
		c.not_after ASC NULLS LAST,
		LOWER(c.name) ASC,
		c.id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return ListResult{}, err
	}
	defer rows.Close()

	certs := make([]Certificate, 0)
	var summary Summary
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return ListResult{}, err
		}
		certs = append(certs, c)
		summary.Total++
		switch c.Status {
		case StatusValid:
			summary.Valid++
		case StatusExpiring:
			summary.Expiring++
		case StatusExpired:
			summary.Expired++
		case StatusError:
			summary.Error++
		default:
			summary.Pending++
		}
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, err
	}
	return ListResult{Summary: summary, Certificates: certs}, nil
}

// Get returns one certificate by ID after verifying AccessScopeFilter when linked to a server.
func (s *Store) Get(ctx context.Context, id int64) (Certificate, error) {
	if id <= 0 {
		return Certificate{}, ErrNotFound
	}
	c, err := s.getUnscoped(ctx, s.db, id)
	if err != nil {
		return Certificate{}, err
	}
	if c.ServerID != nil {
		if err := s.checkExistingServerScope(ctx, s.db, *c.ServerID); err != nil {
			return Certificate{}, err
		}
	}
	return c, nil
}

func (s *Store) getUnscoped(ctx context.Context, exec dbExecer, id int64) (Certificate, error) {
	c, err := scanCertificate(exec.QueryRowContext(ctx, certSelectSQL+` WHERE c.id = $1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Certificate{}, ErrNotFound
		}
		return Certificate{}, err
	}
	return c, nil
}

// Create validates and inserts a new SSL/TLS certificate target with fail-closed audit logging.
func (s *Store) Create(ctx context.Context, actorID int64, in CreateInput) (Certificate, error) {
	host, err := normalizeAndValidateHost(in.Host)
	if err != nil {
		return Certificate{}, err
	}
	port := in.Port
	if port == 0 {
		port = DefaultPort
	}
	if err := validatePort(port); err != nil {
		return Certificate{}, err
	}
	name, err := normalizeAndValidateName(in.Name, host, port)
	if err != nil {
		return Certificate{}, err
	}
	sni, err := normalizeAndValidateSNI(in.SNI)
	if err != nil {
		return Certificate{}, err
	}

	warningDays := DefaultWarningDays
	if in.WarningDays != nil {
		warningDays = *in.WarningDays
	}
	criticalDays := DefaultCriticalDays
	if in.CriticalDays != nil {
		criticalDays = *in.CriticalDays
	}
	if err := validateThresholds(warningDays, criticalDays); err != nil {
		return Certificate{}, err
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var createdID int64
	if err := s.runTx(ctx, func(tx *sql.Tx) error {
		if in.ServerID != nil {
			if err := s.ensureServerAccessible(ctx, tx, *in.ServerID); err != nil {
				return err
			}
		}

		now := s.clock()
		var actorPtr *int64
		if actorID > 0 {
			v := actorID
			actorPtr = &v
		}

		if err := tx.QueryRowContext(ctx, `
			INSERT INTO ssl_certificates (
				name, host, port, sni, server_id, enabled,
				warning_days, critical_days, status, sans,
				created_by, updated_by, created_at, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '[]'::jsonb, $10, $10, $11, $11)
			RETURNING id`,
			name, host, port, sni, in.ServerID, enabled,
			warningDays, criticalDays, StatusPending, actorPtr, now,
		).Scan(&createdID); err != nil {
			return err
		}

		meta := map[string]any{
			"name": name,
			"host": host,
			"port": port,
		}
		if in.ServerID != nil {
			meta["server_id"] = *in.ServerID
		}
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionCertCreated, &createdID, audit.OutcomeSuccess, meta)
	}); err != nil {
		return Certificate{}, err
	}

	return s.getUnscoped(ctx, s.db, createdID)
}

// Update validates and updates an existing SSL/TLS certificate target with fail-closed audit logging.
func (s *Store) Update(ctx context.Context, actorID, id int64, in UpdateInput) (Certificate, error) {
	if id <= 0 {
		return Certificate{}, ErrNotFound
	}

	var updated Certificate
	if err := s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.getUnscoped(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur.ServerID != nil {
			if err := s.checkExistingServerScope(ctx, tx, *cur.ServerID); err != nil {
				return err
			}
		}

		host := cur.Host
		if in.Host != nil {
			host, err = normalizeAndValidateHost(*in.Host)
			if err != nil {
				return err
			}
		}
		port := cur.Port
		if in.Port != nil {
			port = *in.Port
			if err := validatePort(port); err != nil {
				return err
			}
		}
		name := cur.Name
		if in.Name != nil {
			name, err = normalizeAndValidateName(*in.Name, host, port)
			if err != nil {
				return err
			}
		}
		sni := cur.SNI
		if in.SNISet {
			sni, err = normalizeAndValidateSNI(in.SNI)
			if err != nil {
				return err
			}
		}
		serverID := cur.ServerID
		if in.ServerIDSet {
			if in.ServerID != nil {
				if err := s.ensureServerAccessible(ctx, tx, *in.ServerID); err != nil {
					return err
				}
			}
			serverID = in.ServerID
		}
		enabled := cur.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		warningDays := cur.WarningDays
		if in.WarningDays != nil {
			warningDays = *in.WarningDays
		}
		criticalDays := cur.CriticalDays
		if in.CriticalDays != nil {
			criticalDays = *in.CriticalDays
		}
		if err := validateThresholds(warningDays, criticalDays); err != nil {
			return err
		}

		// Recompute status immediately if thresholds changed and we already have NotAfter/ChainValid.
		status := cur.Status
		daysRemaining := cur.DaysRemaining
		if cur.NotAfter != nil && cur.ChainValid != nil && cur.Status != StatusPending {
			status, daysRemaining = EvaluateStatus(s.clock(), cur.NotAfter, *cur.ChainValid, warningDays)
		}

		var actorPtr *int64
		if actorID > 0 {
			v := actorID
			actorPtr = &v
		}
		now := s.clock()
		if _, err := tx.ExecContext(ctx, `
			UPDATE ssl_certificates
			SET name = $1, host = $2, port = $3, sni = $4, server_id = $5,
			    enabled = $6, warning_days = $7, critical_days = $8,
			    status = $9, days_remaining = $10, updated_by = $11, updated_at = $12
			WHERE id = $13`,
			name, host, port, sni, serverID,
			enabled, warningDays, criticalDays,
			status, daysRemaining, actorPtr, now, id,
		); err != nil {
			return err
		}

		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionCertUpdated, &id, audit.OutcomeSuccess, map[string]any{
			"name": name,
			"host": host,
			"port": port,
		}); err != nil {
			return err
		}
		updated, err = s.getUnscoped(ctx, tx, id)
		return err
	}); err != nil {
		return Certificate{}, err
	}

	return updated, nil
}

// Delete removes an SSL/TLS certificate target with fail-closed audit logging.
func (s *Store) Delete(ctx context.Context, actorID, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.getUnscoped(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur.ServerID != nil {
			if err := s.checkExistingServerScope(ctx, tx, *cur.ServerID); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM ssl_certificates WHERE id = $1`, id)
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
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionCertDeleted, &id, audit.OutcomeSuccess, map[string]any{
			"name": cur.Name,
			"host": cur.Host,
			"port": cur.Port,
		})
	})
}

// SaveInspection persists the latest inspection result and optional alert state transition.
func (s *Store) SaveInspection(ctx context.Context, id int64, res InspectionResult, alertState *string, alertedAt *time.Time) (Certificate, error) {
	sans := res.SANs
	if sans == nil {
		sans = []string{}
	}
	sansJSON, err := json.Marshal(sans)
	if err != nil {
		return Certificate{}, err
	}

	now := s.clock()
	checkedAt := res.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = now
	}

	var updateErr error
	if alertState != nil {
		_, updateErr = s.db.ExecContext(ctx, `
			UPDATE ssl_certificates
			SET status = $1, subject = $2, issuer = $3, sans = $4,
			    not_before = $5, not_after = $6, days_remaining = $7,
			    chain_valid = $8, fingerprint_sha256 = $9, last_error = $10,
			    last_checked_at = $11, last_alert_state = $12, last_alerted_at = $13,
			    updated_at = $14
			WHERE id = $15`,
			res.Status, res.Subject, res.Issuer, string(sansJSON),
			nullTimePtrFromTime(res.NotBefore), nullTimePtrFromTime(res.NotAfter), res.DaysRemaining,
			res.ChainValid, res.FingerprintSHA256, res.LastError,
			checkedAt, *alertState, nullTimePtrFromTime(alertedAt),
			now, id,
		)
	} else {
		_, updateErr = s.db.ExecContext(ctx, `
			UPDATE ssl_certificates
			SET status = $1, subject = $2, issuer = $3, sans = $4,
			    not_before = $5, not_after = $6, days_remaining = $7,
			    chain_valid = $8, fingerprint_sha256 = $9, last_error = $10,
			    last_checked_at = $11, updated_at = $12
			WHERE id = $13`,
			res.Status, res.Subject, res.Issuer, string(sansJSON),
			nullTimePtrFromTime(res.NotBefore), nullTimePtrFromTime(res.NotAfter), res.DaysRemaining,
			res.ChainValid, res.FingerprintSHA256, res.LastError,
			checkedAt, now, id,
		)
	}
	if updateErr != nil {
		return Certificate{}, updateErr
	}
	return s.getUnscoped(ctx, s.db, id)
}

// ListEnabledIDs returns IDs of all enabled targets ordered deterministically.
func (s *Store) ListEnabledIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM ssl_certificates WHERE enabled = TRUE ORDER BY id ASC`)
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
	return ids, rows.Err()
}

// RecordCheckAudit records an audit event for an on-demand certificate check.
func (s *Store) RecordCheckAudit(ctx context.Context, actorID, id int64, c Certificate) error {
	outcome := audit.OutcomeSuccess
	if c.Status == StatusError {
		outcome = audit.OutcomeFailed
	}
	meta := map[string]any{
		"name":   c.Name,
		"host":   c.Host,
		"port":   c.Port,
		"status": c.Status,
	}
	if c.DaysRemaining != nil {
		meta["days_remaining"] = *c.DaysRemaining
	}
	return s.writeAuditTx(ctx, nil, actorID, audit.ActionCertChecked, &id, outcome, meta)
}

func nullStrPtr(v sql.NullString) *string {
	if !v.Valid || v.String == "" {
		return nil
	}
	s := v.String
	return &s
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

func nullTimePtr(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

func nullTimePtrFromTime(v *time.Time) any {
	if v == nil {
		return nil
	}
	return v.UTC()
}
