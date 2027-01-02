package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"suar/internal/audit"
)

const (
	// MaxUserQueryRunes bounds user search terms.
	MaxUserQueryRunes = 128

	userTxAttempts = 3
)

var (
	// ErrInvalidUserInput indicates invalid user fields, query parameters, or IDs.
	ErrInvalidUserInput = errors.New("invalid user input")
	// ErrDuplicateUsername indicates a case-insensitive username collision.
	ErrDuplicateUsername = errors.New("username already exists")
	// ErrSelfActionForbidden rejects self-targeted role changes or disabling.
	ErrSelfActionForbidden = errors.New("cannot perform this action on your own account")
	// ErrLastAdminProtected protects the last active administrator account.
	ErrLastAdminProtected = errors.New("cannot demote or disable the last active administrator")
	// ErrSoloAdminLockout prevents reducing active administrators below 2 when
	// any server enforces JIT approvals for administrators.
	ErrSoloAdminLockout = errors.New("cannot demote, disable, or delete an administrator while JIT approval is enforced for admins")
	// ErrPrimaryAdminProtected protects the bootstrap/primary administrator from deletion.
	ErrPrimaryAdminProtected = errors.New("primary administrator account cannot be deleted")
	// ErrPrimaryAdminRoleProtected protects the bootstrap/primary administrator from role demotion.
	ErrPrimaryAdminRoleProtected = errors.New("primary administrator role cannot be changed")
	// ErrAuditUnavailable indicates the required audit write failed; mutations fail closed.
	ErrAuditUnavailable = errors.New("audit logging unavailable")
)

type auditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// UserRecord is the administrative user projection including active session count.
// PasswordHash is intentionally never populated or serialized.
type UserRecord struct {
	User
	ActiveSessions int64
	IsPrimary      bool
}

// MarshalJSON serializes UserRecord without ever exposing PasswordHash.
func (r UserRecord) MarshalJSON() ([]byte, error) {
	status := "active"
	if r.Disabled() {
		status = "disabled"
	}
	return json.Marshal(struct {
		ID             int64      `json:"id"`
		Username       string     `json:"username"`
		Role           Role       `json:"role"`
		Status         string     `json:"status"`
		IsPrimary      bool       `json:"isPrimary"`
		IsOwner        bool       `json:"is_owner"`
		TOTPEnabled    bool       `json:"totpEnabled"`
		AccessScope    string     `json:"accessScope"`
		AllowedGroups  []ScopeRef `json:"allowedGroups"`
		AllowedTags    []ScopeRef `json:"allowedTags"`
		DisabledAt     *time.Time `json:"disabledAt"`
		ActiveSessions int64      `json:"activeSessions"`
		LastLoginAt    *time.Time `json:"lastLoginAt"`
		CreatedAt      time.Time  `json:"createdAt"`
		UpdatedAt      time.Time  `json:"updatedAt"`
	}{
		ID:             r.ID,
		Username:       r.Username,
		Role:           r.Role,
		Status:         status,
		IsPrimary:      r.IsPrimary,
		IsOwner:        r.IsPrimary,
		TOTPEnabled:    r.TOTPEnabled,
		AccessScope:    normalizeAccessScope(r.AccessScope),
		AllowedGroups:  nonNilScopeRefs(r.AllowedGroups),
		AllowedTags:    nonNilScopeRefs(r.AllowedTags),
		DisabledAt:     r.DisabledAt,
		ActiveSessions: r.ActiveSessions,
		LastLoginAt:    r.LastLoginAt,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
	})
}

// UserListQuery filters user listings.
type UserListQuery struct {
	Q      string
	Role   string
	Status string
}

// UserSummary reports fleet-wide account totals across all users.
type UserSummary struct {
	Total    int64 `json:"total"`
	Active   int64 `json:"active"`
	Disabled int64 `json:"disabled"`
	Admins   int64 `json:"admins"`
}

// UserListResult holds filtered users alongside fleet-wide summary counts.
type UserListResult struct {
	Users   []UserRecord
	Summary UserSummary
}

// UserService coordinates administrative user management, self-service password
// changes, session invalidation, and transactional audit logging.
type UserService struct {
	store *Store
	audit auditWriter
	now   func() time.Time
}

// NewUserService builds a UserService over store and auditStore.
func NewUserService(store *Store, auditStore auditWriter) *UserService {
	return &UserService{
		store: store,
		audit: auditStore,
		now:   time.Now,
	}
}

// SetClock replaces the time source (tests only).
func (s *UserService) SetClock(now func() time.Time) { s.now = now }

const safeUserColumns = `id, username, role, access_scope, disabled_at, last_login_at, created_at, updated_at`

func scanSafeUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var role string
	var disabledAt, lastLoginAt sql.NullTime
	if err := row.Scan(&u.ID, &u.Username, &role, &u.AccessScope, &disabledAt, &lastLoginAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
		return User{}, err
	}
	u.Role = Role(role)
	u.AccessScope = normalizeAccessScope(u.AccessScope)
	u.AllowedGroups = []ScopeRef{}
	u.AllowedTags = []ScopeRef{}
	if disabledAt.Valid {
		t := disabledAt.Time.UTC()
		u.DisabledAt = &t
	}
	if lastLoginAt.Valid {
		t := lastLoginAt.Time.UTC()
		u.LastLoginAt = &t
	}
	u.CreatedAt = u.CreatedAt.UTC()
	u.UpdatedAt = u.UpdatedAt.UTC()
	return u, nil
}

func escapeLike(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func newCorrelationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func isTransientPGError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return pgErr.Code == "40001" || pgErr.Code == "40P01" || pgErr.Code == "55P03"
}

func isUniquePGError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func waitTxBackoff(ctx context.Context, attempt int) error {
	delay := 10 * time.Millisecond
	if attempt == 1 {
		delay = 30 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *UserService) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return runDBTx(ctx, s.store.db, fn)
}

func runDBTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	for attempt := 0; attempt < userTxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := runDBTxAttempt(ctx, db, fn)
		if err == nil {
			return nil
		}
		if isTransientPGError(err) && attempt+1 < userTxAttempts {
			if err := waitTxBackoff(ctx, attempt); err != nil {
				return err
			}
			continue
		}
		return err
	}
	return fmt.Errorf("transaction retry limit reached")
}

func runDBTxAttempt(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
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

func (s *UserService) writeAuditTx(
	ctx context.Context,
	tx *sql.Tx,
	actorID int64,
	action string,
	targetID int64,
	metadata map[string]any,
	at time.Time,
) error {
	return writeUserAuditTx(ctx, s.audit, tx, actorID, action, targetID, metadata, at)
}

func writeUserAuditTx(
	ctx context.Context,
	auditStore auditWriter,
	tx *sql.Tx,
	actorID int64,
	action string,
	targetID int64,
	metadata map[string]any,
	at time.Time,
) error {
	if auditStore == nil {
		return ErrAuditUnavailable
	}
	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	uid := actorID
	rid := targetID
	err = auditStore.InsertTx(ctx, tx, audit.Event{
		UserID:        &uid,
		Action:        action,
		ResourceType:  audit.ResourceTypeUser,
		ResourceID:    &rid,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: corr,
		Metadata:      metadata,
		CreatedAt:     at.UTC(),
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

func userRecordByIDTx(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) (UserRecord, error) {
	var u User
	var role string
	var disabledAt, lastLoginAt sql.NullTime
	var activeSessions int64
	err := tx.QueryRowContext(ctx,
		`SELECT u.id, u.username, u.role, u.access_scope, u.disabled_at, u.last_login_at, u.created_at, u.updated_at,
			COALESCE(ut.enabled, FALSE) AS totp_enabled,
			COUNT(s.token_hash) FILTER (WHERE s.expires_at > $2) AS active_sessions
		FROM users u
		LEFT JOIN user_totp ut ON ut.user_id = u.id
		LEFT JOIN sessions s ON s.user_id = u.id
		WHERE u.id = $1
		GROUP BY u.id, ut.enabled`,
		userID, now.UTC(),
	).Scan(
		&u.ID, &u.Username, &role, &u.AccessScope, &disabledAt, &lastLoginAt,
		&u.CreatedAt, &u.UpdatedAt, &u.TOTPEnabled, &activeSessions,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrNoUser
	}
	if err != nil {
		return UserRecord{}, err
	}
	u.Role = Role(role)
	if disabledAt.Valid {
		t := disabledAt.Time.UTC()
		u.DisabledAt = &t
	}
	if lastLoginAt.Valid {
		t := lastLoginAt.Time.UTC()
		u.LastLoginAt = &t
	}
	u.CreatedAt = u.CreatedAt.UTC()
	u.UpdatedAt = u.UpdatedAt.UTC()
	if err := loadUserScopeExec(ctx, tx, &u); err != nil {
		return UserRecord{}, err
	}
	primaryID, err := primaryAdminIDTx(ctx, tx)
	if err != nil {
		return UserRecord{}, err
	}
	isPrimary := primaryID > 0 && u.ID == primaryID
	u.IsOwner = isPrimary
	return UserRecord{
		User:           u,
		ActiveSessions: activeSessions,
		IsPrimary:      isPrimary,
	}, nil
}

func primaryAdminIDTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var primaryID int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(id), 0) FROM users WHERE role = 'admin'`).Scan(&primaryID); err != nil {
		return 0, err
	}
	return primaryID, nil
}

// lockTargetAndActiveAdmins locks the target user row and all active admin rows
// in ascending ID order to prevent lock-order deadlocks under concurrent updates.
func lockTargetAndActiveAdmins(ctx context.Context, tx *sql.Tx, targetID int64) (target User, activeAdminIDs []int64, found bool, err error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+safeUserColumns+`
		FROM users
		WHERE id = $1 OR (role = 'admin' AND disabled_at IS NULL)
		ORDER BY id ASC
		FOR UPDATE`,
		targetID,
	)
	if err != nil {
		return User{}, nil, false, err
	}
	defer rows.Close()

	for rows.Next() {
		u, err := scanSafeUser(rows)
		if err != nil {
			return User{}, nil, false, err
		}
		if u.ID == targetID {
			target = u
			found = true
		}
		if u.Role == RoleAdmin && !u.Disabled() {
			activeAdminIDs = append(activeAdminIDs, u.ID)
		}
	}
	if err := rows.Err(); err != nil {
		return User{}, nil, false, err
	}
	return target, activeAdminIDs, found, nil
}

func lockUserForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (User, error) {
	row := tx.QueryRowContext(ctx,
		`SELECT `+safeUserColumns+` FROM users WHERE id = $1 FOR UPDATE`,
		userID,
	)
	u, err := scanSafeUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	return u, err
}

func isRoleDowngrade(oldRole, newRole Role) bool {
	switch oldRole {
	case RoleAdmin:
		return newRole == RoleOperator || newRole == RoleViewer
	case RoleOperator:
		return newRole == RoleViewer
	default:
		return false
	}
}

// ListUsers returns users matching q with active session counts alongside
// fleet-wide account summary counts.
func (s *UserService) ListUsers(ctx context.Context, q UserListQuery) (UserListResult, error) {
	q.Q = strings.TrimSpace(q.Q)
	q.Role = strings.TrimSpace(q.Role)
	q.Status = strings.TrimSpace(q.Status)

	if utf8.RuneCountInString(q.Q) > MaxUserQueryRunes {
		return UserListResult{}, fmt.Errorf("%w: search query too long", ErrInvalidUserInput)
	}
	if q.Role != "" {
		if _, err := ParseRole(q.Role); err != nil {
			return UserListResult{}, fmt.Errorf("%w: invalid role", ErrInvalidUserInput)
		}
	}
	if q.Status != "" && q.Status != "active" && q.Status != "disabled" {
		return UserListResult{}, fmt.Errorf("%w: invalid status", ErrInvalidUserInput)
	}

	now := s.now().UTC()
	tx, err := s.store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return UserListResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var summary UserSummary
	err = tx.QueryRowContext(ctx,
		`SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN disabled_at IS NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN disabled_at IS NOT NULL THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN role = 'admin' AND disabled_at IS NULL THEN 1 ELSE 0 END), 0)
		FROM users`,
	).Scan(&summary.Total, &summary.Active, &summary.Disabled, &summary.Admins)
	if err != nil {
		return UserListResult{}, err
	}

	args := []any{now}
	clauses := make([]string, 0, 3)
	nextParam := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if q.Q != "" {
		p := nextParam("%" + escapeLike(q.Q) + "%")
		clauses = append(clauses, fmt.Sprintf(`u.username ILIKE %s ESCAPE '\'`, p))
	}
	if q.Role != "" {
		p := nextParam(q.Role)
		clauses = append(clauses, fmt.Sprintf(`u.role = %s`, p))
	}
	switch q.Status {
	case "active":
		clauses = append(clauses, `u.disabled_at IS NULL`)
	case "disabled":
		clauses = append(clauses, `u.disabled_at IS NOT NULL`)
	}

	query := `SELECT u.id, u.username, u.role, u.access_scope, u.disabled_at, u.last_login_at, u.created_at, u.updated_at,
		COALESCE(ut.enabled, FALSE) AS totp_enabled,
		COUNT(s.token_hash) FILTER (WHERE s.expires_at > $1) AS active_sessions
		FROM users u
		LEFT JOIN user_totp ut ON ut.user_id = u.id
		LEFT JOIN sessions s ON s.user_id = u.id`
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, " AND ")
	}
	query += ` GROUP BY u.id, ut.enabled ORDER BY LOWER(u.username) ASC, u.id ASC`

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return UserListResult{}, err
	}
	defer rows.Close()

	users := make([]UserRecord, 0)
	byID := make(map[int64]*UserRecord)
	restrictedIDs := make([]int64, 0)
	for rows.Next() {
		var u User
		var role string
		var disabledAt, lastLoginAt sql.NullTime
		var activeSessions int64
		if err := rows.Scan(
			&u.ID, &u.Username, &role, &u.AccessScope, &disabledAt, &lastLoginAt,
			&u.CreatedAt, &u.UpdatedAt, &u.TOTPEnabled, &activeSessions,
		); err != nil {
			return UserListResult{}, err
		}
		u.Role = Role(role)
		u.AccessScope = normalizeAccessScope(u.AccessScope)
		u.AllowedGroups = []ScopeRef{}
		u.AllowedTags = []ScopeRef{}
		if disabledAt.Valid {
			t := disabledAt.Time.UTC()
			u.DisabledAt = &t
		}
		if lastLoginAt.Valid {
			t := lastLoginAt.Time.UTC()
			u.LastLoginAt = &t
		}
		u.CreatedAt = u.CreatedAt.UTC()
		u.UpdatedAt = u.UpdatedAt.UTC()
		users = append(users, UserRecord{User: u, ActiveSessions: activeSessions})
	}
	if err := rows.Err(); err != nil {
		return UserListResult{}, err
	}
	primaryID, err := primaryAdminIDTx(ctx, tx)
	if err != nil {
		return UserListResult{}, err
	}

	for i := range users {
		users[i].IsPrimary = primaryID > 0 && users[i].ID == primaryID
		byID[users[i].ID] = &users[i]
		if users[i].Role != RoleAdmin && users[i].AccessScope == AccessScopeRestricted {
			restrictedIDs = append(restrictedIDs, users[i].ID)
		}
	}
	if len(restrictedIDs) > 0 {
		if err := batchLoadUserScopesTx(ctx, tx, restrictedIDs, byID); err != nil {
			return UserListResult{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return UserListResult{}, err
	}

	return UserListResult{Users: users, Summary: summary}, nil
}

func batchLoadUserScopesTx(ctx context.Context, tx *sql.Tx, userIDs []int64, byID map[int64]*UserRecord) error {
	gRows, err := tx.QueryContext(ctx, `
		SELECT usg.user_id, g.id, g.name
		FROM user_server_groups usg
		JOIN server_groups g ON g.id = usg.group_id
		WHERE usg.user_id = ANY($1)
		ORDER BY LOWER(g.name) ASC, g.id ASC`, userIDs)
	if err != nil {
		return err
	}
	defer gRows.Close()
	for gRows.Next() {
		var uid int64
		var ref ScopeRef
		if err := gRows.Scan(&uid, &ref.ID, &ref.Name); err != nil {
			return err
		}
		if rec := byID[uid]; rec != nil {
			rec.AllowedGroups = append(rec.AllowedGroups, ref)
		}
	}
	if err := gRows.Err(); err != nil {
		return err
	}

	tRows, err := tx.QueryContext(ctx, `
		SELECT ust.user_id, t.id, t.name
		FROM user_server_tags ust
		JOIN server_tags t ON t.id = ust.tag_id
		WHERE ust.user_id = ANY($1)
		ORDER BY LOWER(t.name) ASC, t.id ASC`, userIDs)
	if err != nil {
		return err
	}
	defer tRows.Close()
	for tRows.Next() {
		var uid int64
		var ref ScopeRef
		if err := tRows.Scan(&uid, &ref.ID, &ref.Name); err != nil {
			return err
		}
		if rec := byID[uid]; rec != nil {
			rec.AllowedTags = append(rec.AllowedTags, ref)
		}
	}
	return tRows.Err()
}

// CreateUser creates a new account with an Argon2id password hash and writes
// a transactional users.created audit event.
func (s *UserService) CreateUser(ctx context.Context, actorID int64, username, password string, role Role) (UserRecord, error) {
	if actorID <= 0 {
		return UserRecord{}, fmt.Errorf("%w: invalid actor id", ErrInvalidUserInput)
	}
	cleanUsername := strings.TrimSpace(username)
	if !ValidUsername(cleanUsername) {
		return UserRecord{}, fmt.Errorf("%w: invalid username", ErrInvalidUserInput)
	}
	parsedRole, err := ParseRole(string(role))
	if err != nil {
		return UserRecord{}, fmt.Errorf("%w: invalid role", ErrInvalidUserInput)
	}
	if !ValidPassword(password) {
		return UserRecord{}, fmt.Errorf("%w: invalid password", ErrInvalidUserInput)
	}

	hash, err := HashPassword(password)
	if err != nil {
		return UserRecord{}, err
	}

	var rec UserRecord
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		now := s.now().UTC()
		u, err := scanSafeUser(tx.QueryRowContext(ctx,
			`INSERT INTO users (username, password_hash, role, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING `+safeUserColumns,
			cleanUsername, hash, string(parsedRole), now, now,
		))
		if err != nil {
			if isUniquePGError(err) {
				return ErrDuplicateUsername
			}
			return err
		}
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserCreated, u.ID, map[string]any{
			"target_user_id":  u.ID,
			"target_username": u.Username,
			"role":            string(u.Role),
		}, now); err != nil {
			return err
		}
		var isPrimary bool
		if u.Role == RoleAdmin {
			primaryID, err := primaryAdminIDTx(ctx, tx)
			if err != nil {
				return err
			}
			isPrimary = primaryID > 0 && u.ID == primaryID
			u.IsOwner = isPrimary
		}
		rec = UserRecord{User: u, ActiveSessions: 0, IsPrimary: isPrimary}
		return nil
	})
	return rec, err
}

// UpdateRole changes targetID's role, enforcing self-action and last-admin guards,
// and reports whether the role change was a permission downgrade.
func (s *UserService) UpdateRole(ctx context.Context, actorID, targetID int64, role Role) (bool, UserRecord, error) {
	if actorID <= 0 || targetID <= 0 {
		return false, UserRecord{}, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	if actorID == targetID {
		return false, UserRecord{}, ErrSelfActionForbidden
	}
	parsedRole, err := ParseRole(string(role))
	if err != nil {
		return false, UserRecord{}, fmt.Errorf("%w: invalid role", ErrInvalidUserInput)
	}

	var downgraded bool
	var rec UserRecord
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		target, activeAdminIDs, found, err := lockTargetAndActiveAdmins(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNoUser
		}

		now := s.now().UTC()
		if target.Role == parsedRole {
			rec, err = userRecordByIDTx(ctx, tx, targetID, now)
			if err != nil {
				return err
			}
			downgraded = false
			return nil
		}

		if target.Role == RoleAdmin && parsedRole != RoleAdmin {
			primaryID, err := primaryAdminIDTx(ctx, tx)
			if err != nil {
				return err
			}
			if primaryID > 0 && target.ID == primaryID {
				return ErrPrimaryAdminRoleProtected
			}
			if !target.Disabled() && len(activeAdminIDs) <= 1 {
				return ErrLastAdminProtected
			}
			if !target.Disabled() && len(activeAdminIDs) <= 2 {
				hasJIT, err := hasJITEnforcedAdminServerTx(ctx, tx)
				if err != nil {
					return err
				}
				if hasJIT {
					return ErrSoloAdminLockout
				}
			}
		}

		var updated User
		if parsedRole == RoleAdmin {
			updated, err = scanSafeUser(tx.QueryRowContext(ctx,
				`UPDATE users SET role = $1, access_scope = 'all', updated_at = $2 WHERE id = $3 RETURNING `+safeUserColumns,
				string(parsedRole), now, targetID,
			))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_server_groups WHERE user_id = $1`, targetID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_server_tags WHERE user_id = $1`, targetID); err != nil {
				return err
			}
		} else {
			updated, err = scanSafeUser(tx.QueryRowContext(ctx,
				`UPDATE users SET role = $1, updated_at = $2 WHERE id = $3 RETURNING `+safeUserColumns,
				string(parsedRole), now, targetID,
			))
			if err != nil {
				return err
			}
		}
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserRoleUpdated, updated.ID, map[string]any{
			"target_user_id":  updated.ID,
			"target_username": updated.Username,
			"previous_role":   string(target.Role),
			"role":            string(updated.Role),
		}, now); err != nil {
			return err
		}

		downgraded = isRoleDowngrade(target.Role, parsedRole)
		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		return err
	})
	return downgraded, rec, err
}

func normalizeScopeIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: scope id must be positive", ErrInvalidUserInput)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

func isForeignKeyPGError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// UpdateScope updates targetID's access_scope and allowed server group/tag
// memberships, rejecting attempts to restrict administrators or reference
// missing groups/tags, and writes a fail-closed users.scope_updated audit event.
func (s *UserService) UpdateScope(ctx context.Context, actorID, targetID int64, accessScope string, groupIDs, tagIDs []int64) (UserRecord, error) {
	if actorID <= 0 || targetID <= 0 {
		return UserRecord{}, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	scope := strings.TrimSpace(accessScope)
	if scope != AccessScopeAll && scope != AccessScopeRestricted {
		return UserRecord{}, fmt.Errorf("%w: invalid accessScope", ErrInvalidUserInput)
	}
	cleanGroupIDs, err := normalizeScopeIDs(groupIDs)
	if err != nil {
		return UserRecord{}, err
	}
	cleanTagIDs, err := normalizeScopeIDs(tagIDs)
	if err != nil {
		return UserRecord{}, err
	}
	if scope == AccessScopeAll {
		cleanGroupIDs = []int64{}
		cleanTagIDs = []int64{}
	}

	var rec UserRecord
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		target, err := lockUserForUpdate(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if target.Role == RoleAdmin && scope == AccessScopeRestricted {
			return fmt.Errorf("%w: cannot restrict administrator access scope", ErrInvalidUserInput)
		}

		if scope == AccessScopeRestricted {
			if len(cleanGroupIDs) > 0 {
				var count int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM server_groups WHERE id = ANY($1)`,
					cleanGroupIDs,
				).Scan(&count); err != nil {
					return err
				}
				if count != len(cleanGroupIDs) {
					return fmt.Errorf("%w: one or more server groups not found", ErrInvalidUserInput)
				}
			}
			if len(cleanTagIDs) > 0 {
				var count int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM server_tags WHERE id = ANY($1)`,
					cleanTagIDs,
				).Scan(&count); err != nil {
					return err
				}
				if count != len(cleanTagIDs) {
					return fmt.Errorf("%w: one or more server tags not found", ErrInvalidUserInput)
				}
			}
		}

		now := s.now().UTC()
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET access_scope = $1, updated_at = $2 WHERE id = $3`,
			scope, now, targetID,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_server_groups WHERE user_id = $1`, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_server_tags WHERE user_id = $1`, targetID); err != nil {
			return err
		}

		if scope == AccessScopeRestricted {
			for _, gid := range cleanGroupIDs {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO user_server_groups (user_id, group_id, created_at) VALUES ($1, $2, $3)`,
					targetID, gid, now,
				); err != nil {
					if isForeignKeyPGError(err) {
						return fmt.Errorf("%w: server group not found", ErrInvalidUserInput)
					}
					return err
				}
			}
			for _, tid := range cleanTagIDs {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO user_server_tags (user_id, tag_id, created_at) VALUES ($1, $2, $3)`,
					targetID, tid, now,
				); err != nil {
					if isForeignKeyPGError(err) {
						return fmt.Errorf("%w: server tag not found", ErrInvalidUserInput)
					}
					return err
				}
			}
		}

		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserScopeUpdated, target.ID, map[string]any{
			"target_username": target.Username,
			"access_scope":    scope,
			"group_ids":       cleanGroupIDs,
			"tag_ids":         cleanTagIDs,
		}, now); err != nil {
			return err
		}

		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		return err
	})
	return rec, err
}

// DisableUser disables targetID, deletes all of their sessions, and writes an
// audit event. Disabling an already-disabled user is idempotent with 0 revoked sessions.
func (s *UserService) DisableUser(ctx context.Context, actorID, targetID int64) (UserRecord, int64, error) {
	if actorID <= 0 || targetID <= 0 {
		return UserRecord{}, 0, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	if actorID == targetID {
		return UserRecord{}, 0, ErrSelfActionForbidden
	}

	var rec UserRecord
	var revoked int64
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		target, activeAdminIDs, found, err := lockTargetAndActiveAdmins(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNoUser
		}

		now := s.now().UTC()
		if target.Disabled() {
			rec, err = userRecordByIDTx(ctx, tx, targetID, now)
			if err != nil {
				return err
			}
			revoked = 0
			return nil
		}

		primaryID, err := primaryAdminIDTx(ctx, tx)
		if err != nil {
			return err
		}
		if primaryID > 0 && target.ID == primaryID {
			return ErrPrimaryAdminProtected
		}
		if target.Role == RoleAdmin && len(activeAdminIDs) <= 1 {
			return ErrLastAdminProtected
		}
		if target.Role == RoleAdmin && len(activeAdminIDs) <= 2 {
			hasJIT, err := hasJITEnforcedAdminServerTx(ctx, tx)
			if err != nil {
				return err
			}
			if hasJIT {
				return ErrSoloAdminLockout
			}
		}

		updated, err := scanSafeUser(tx.QueryRowContext(ctx,
			`UPDATE users SET disabled_at = COALESCE(disabled_at, $1), updated_at = $1 WHERE id = $2 RETURNING `+safeUserColumns,
			now, targetID,
		))
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, targetID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserDisabled, updated.ID, map[string]any{
			"target_user_id":   updated.ID,
			"target_username":  updated.Username,
			"revoked_sessions": n,
		}, now); err != nil {
			return err
		}
		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		if err != nil {
			return err
		}
		revoked = n
		return nil
	})
	return rec, revoked, err
}

// DeleteUser permanently removes a non-primary user account, revoking sessions
// and recording a fail-closed audit event.
func (s *UserService) DeleteUser(ctx context.Context, actorID, targetID int64) error {
	if actorID <= 0 || targetID <= 0 {
		return fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	if actorID == targetID {
		return ErrSelfActionForbidden
	}

	return s.runTx(ctx, func(tx *sql.Tx) error {
		target, activeAdminIDs, found, err := lockTargetAndActiveAdmins(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNoUser
		}

		primaryID, err := primaryAdminIDTx(ctx, tx)
		if err != nil {
			return err
		}
		if primaryID > 0 && target.ID == primaryID {
			return ErrPrimaryAdminProtected
		}
		if target.Role == RoleAdmin && !target.Disabled() && len(activeAdminIDs) <= 1 {
			return ErrLastAdminProtected
		}
		if target.Role == RoleAdmin && !target.Disabled() && len(activeAdminIDs) <= 2 {
			hasJIT, err := hasJITEnforcedAdminServerTx(ctx, tx)
			if err != nil {
				return err
			}
			if hasJIT {
				return ErrSoloAdminLockout
			}
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, targetID); err != nil {
			return err
		}

		now := s.now().UTC()
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionUserDeleted, target.ID, map[string]any{
			"target_user_id":  target.ID,
			"target_username": target.Username,
			"target_role":     string(target.Role),
		}, now)
	})
}

// EnableUser clears disabled_at for targetID and writes an audit event.
func hasJITEnforcedAdminServerTx(ctx context.Context, tx *sql.Tx) (bool, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM servers WHERE jit_enforce_for_admins = TRUE)`,
	).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func (s *UserService) EnableUser(ctx context.Context, actorID, targetID int64) (UserRecord, error) {
	if actorID <= 0 || targetID <= 0 {
		return UserRecord{}, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}

	var rec UserRecord
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		target, err := lockUserForUpdate(ctx, tx, targetID)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if !target.Disabled() {
			rec, err = userRecordByIDTx(ctx, tx, targetID, now)
			return err
		}

		updated, err := scanSafeUser(tx.QueryRowContext(ctx,
			`UPDATE users SET disabled_at = NULL, updated_at = $1 WHERE id = $2 RETURNING `+safeUserColumns,
			now, targetID,
		))
		if err != nil {
			return err
		}
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserEnabled, updated.ID, map[string]any{
			"target_user_id":  updated.ID,
			"target_username": updated.Username,
		}, now); err != nil {
			return err
		}
		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		return err
	})
	return rec, err
}

// ResetPassword replaces targetID's password hash and revokes their sessions
// (preserving the caller's current session when resetting their own password).
func (s *UserService) ResetPassword(ctx context.Context, actorID, targetID int64, currentTokenHash, newPassword string) (UserRecord, int64, error) {
	if actorID <= 0 || targetID <= 0 {
		return UserRecord{}, 0, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	if !ValidPassword(newPassword) {
		return UserRecord{}, 0, fmt.Errorf("%w: invalid password", ErrInvalidUserInput)
	}

	hash, err := HashPassword(newPassword)
	if err != nil {
		return UserRecord{}, 0, err
	}

	var rec UserRecord
	var revoked int64
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		if _, err := lockUserForUpdate(ctx, tx, targetID); err != nil {
			return err
		}
		primaryID, err := primaryAdminIDTx(ctx, tx)
		if err != nil {
			return err
		}
		if primaryID > 0 && targetID == primaryID && actorID != primaryID {
			return ErrPrimaryAdminProtected
		}

		now := s.now().UTC()
		updated, err := scanSafeUser(tx.QueryRowContext(ctx,
			`UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3 RETURNING `+safeUserColumns,
			hash, now, targetID,
		))
		if err != nil {
			return err
		}

		var res sql.Result
		if actorID == targetID && currentTokenHash != "" {
			res, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, targetID, currentTokenHash)
		} else {
			res, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, targetID)
		}
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserPasswordReset, updated.ID, map[string]any{
			"target_user_id":   updated.ID,
			"target_username":  updated.Username,
			"revoked_sessions": n,
		}, now); err != nil {
			return err
		}

		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		if err != nil {
			return err
		}
		revoked = n
		return nil
	})
	return rec, revoked, err
}

// RevokeSessions deletes all sessions for targetID and writes an audit event.
func (s *UserService) RevokeSessions(ctx context.Context, actorID, targetID int64) (UserRecord, int64, error) {
	if actorID <= 0 || targetID <= 0 {
		return UserRecord{}, 0, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}

	var rec UserRecord
	var revoked int64
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		target, err := lockUserForUpdate(ctx, tx, targetID)
		if err != nil {
			return err
		}
		primaryID, err := primaryAdminIDTx(ctx, tx)
		if err != nil {
			return err
		}
		if primaryID > 0 && targetID == primaryID && actorID != primaryID {
			return ErrPrimaryAdminProtected
		}

		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, targetID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUserSessionsRevoked, target.ID, map[string]any{
			"target_user_id":   target.ID,
			"target_username":  target.Username,
			"revoked_sessions": n,
		}, now); err != nil {
			return err
		}
		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		if err != nil {
			return err
		}
		revoked = n
		return nil
	})
	return rec, revoked, err
}

// ChangePassword lets an active user change their own password after verifying
// currentPassword, revoking all other sessions and writing an audit event.
func (s *UserService) ChangePassword(ctx context.Context, userID int64, currentTokenHash, currentPassword, newPassword string) (int64, error) {
	if userID <= 0 {
		return 0, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	if currentPassword == "" {
		return 0, fmt.Errorf("%w: current password is required", ErrInvalidUserInput)
	}
	if !ValidPassword(newPassword) {
		return 0, fmt.Errorf("%w: invalid new password", ErrInvalidUserInput)
	}

	var revoked int64
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx,
			`SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`,
			userID,
		)
		u, err := scanUser(row)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoUser
		}
		if err != nil {
			return err
		}
		if err := VerifyPassword(currentPassword, u.PasswordHash); err != nil {
			return ErrInvalidCredentials
		}
		if u.Disabled() {
			return ErrInvalidCredentials
		}

		newHash, err := HashPassword(newPassword)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3`,
			newHash, now, userID,
		); err != nil {
			return err
		}

		var res sql.Result
		if currentTokenHash != "" {
			res, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, currentTokenHash)
		} else {
			res, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
		}
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if err := s.writeAuditTx(ctx, tx, userID, audit.ActionAuthPasswordChanged, u.ID, map[string]any{
			"target_user_id":   u.ID,
			"target_username":  u.Username,
			"revoked_sessions": n,
		}, now); err != nil {
			return err
		}
		revoked = n
		return nil
	})
	return revoked, err
}

// ResetTwoFactor removes targetID's TOTP secret, recovery codes, pending
// login challenges, and all active sessions, writing a fail-closed audit event.
func (s *UserService) ResetTwoFactor(ctx context.Context, actorID, targetID int64) (UserRecord, int64, error) {
	if actorID <= 0 || targetID <= 0 {
		return UserRecord{}, 0, fmt.Errorf("%w: invalid user id", ErrInvalidUserInput)
	}
	if actorID == targetID {
		return UserRecord{}, 0, ErrSelfActionForbidden
	}

	var rec UserRecord
	var revoked int64
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		target, err := lockUserForUpdate(ctx, tx, targetID)
		if err != nil {
			return err
		}
		primaryID, err := primaryAdminIDTx(ctx, tx)
		if err != nil {
			return err
		}
		if primaryID > 0 && targetID == primaryID && actorID != primaryID {
			return ErrPrimaryAdminProtected
		}

		var hadTOTP bool
		err = tx.QueryRowContext(ctx,
			`SELECT enabled FROM user_totp WHERE user_id = $1 FOR UPDATE`,
			targetID,
		).Scan(&hadTOTP)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = $1`, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE user_id = $1`, targetID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, targetID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}

		now := s.now().UTC()
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionUser2FAReset, target.ID, map[string]any{
			"target_user_id":   target.ID,
			"target_username":  target.Username,
			"had_totp":         hadTOTP,
			"revoked_sessions": n,
		}, now); err != nil {
			return err
		}
		rec, err = userRecordByIDTx(ctx, tx, targetID, now)
		if err != nil {
			return err
		}
		revoked = n
		return nil
	})
	return rec, revoked, err
}
