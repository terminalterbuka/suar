package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Store persists users and sessions in PostgreSQL with TIMESTAMPTZ UTC
// timestamps.
type Store struct {
	db *sql.DB
}

// NewStore wraps db for user and session persistence.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

var (
	// ErrNoUser is returned when a lookup finds nothing.
	ErrNoUser = errors.New("user not found")
	// ErrNoSession is returned when a session lookup finds nothing.
	ErrNoSession = errors.New("session not found")
)

// CreateUser inserts a new account. Caller validates username, password hash
// and role; uniqueness is enforced by the schema.
func (s *Store) CreateUser(ctx context.Context, u User) (User, error) {
	u.CreatedAt = u.CreatedAt.UTC().Truncate(time.Second)
	u.UpdatedAt = u.CreatedAt
	u.AccessScope = normalizeAccessScope(u.AccessScope)
	u.AllowedGroups = []ScopeRef{}
	u.AllowedTags = []ScopeRef{}
	err := s.db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, access_scope, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		u.Username, u.PasswordHash, string(u.Role), u.AccessScope, u.CreatedAt, u.UpdatedAt,
	).Scan(&u.ID)
	if err != nil {
		return User{}, err
	}
	return u, nil
}

const userColumns = `id, username, password_hash, role, access_scope, disabled_at, last_login_at, created_at, updated_at`

const userWithTOTPColumns = `u.id, u.username, u.password_hash, u.role, u.access_scope, u.disabled_at, u.last_login_at, u.created_at, u.updated_at, COALESCE(ut.enabled, FALSE)`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var disabledAt, lastLoginAt sql.NullTime
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.AccessScope, &disabledAt, &lastLoginAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
		return User{}, err
	}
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
	u.Role = Role(u.Role)
	u.AccessScope = normalizeAccessScope(u.AccessScope)
	u.AllowedGroups = []ScopeRef{}
	u.AllowedTags = []ScopeRef{}
	return u, nil
}

func scanUserWithTOTP(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var disabledAt, lastLoginAt sql.NullTime
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.AccessScope, &disabledAt, &lastLoginAt, &u.CreatedAt, &u.UpdatedAt, &u.TOTPEnabled); err != nil {
		return User{}, err
	}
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
	u.Role = Role(u.Role)
	u.AccessScope = normalizeAccessScope(u.AccessScope)
	u.AllowedGroups = []ScopeRef{}
	u.AllowedTags = []ScopeRef{}
	return u, nil
}

type queryExecer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func loadUserScopeExec(ctx context.Context, exec queryExecer, u *User) error {
	u.AccessScope = normalizeAccessScope(u.AccessScope)
	u.AllowedGroups = []ScopeRef{}
	u.AllowedTags = []ScopeRef{}
	if u.Role == RoleAdmin || u.AccessScope != AccessScopeRestricted {
		return nil
	}

	gRows, err := exec.QueryContext(ctx, `
		SELECT g.id, g.name
		FROM user_server_groups usg
		JOIN server_groups g ON g.id = usg.group_id
		WHERE usg.user_id = $1
		ORDER BY LOWER(g.name) ASC, g.id ASC`, u.ID)
	if err != nil {
		return err
	}
	defer gRows.Close()
	for gRows.Next() {
		var ref ScopeRef
		if err := gRows.Scan(&ref.ID, &ref.Name); err != nil {
			return err
		}
		u.AllowedGroups = append(u.AllowedGroups, ref)
	}
	if err := gRows.Err(); err != nil {
		return err
	}

	tRows, err := exec.QueryContext(ctx, `
		SELECT t.id, t.name
		FROM user_server_tags ust
		JOIN server_tags t ON t.id = ust.tag_id
		WHERE ust.user_id = $1
		ORDER BY LOWER(t.name) ASC, t.id ASC`, u.ID)
	if err != nil {
		return err
	}
	defer tRows.Close()
	for tRows.Next() {
		var ref ScopeRef
		if err := tRows.Scan(&ref.ID, &ref.Name); err != nil {
			return err
		}
		u.AllowedTags = append(u.AllowedTags, ref)
	}
	return tRows.Err()
}

// TouchLastLogin records the timestamp of a user's most recent successful login.
func (s *Store) TouchLastLogin(ctx context.Context, userID int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = $2 WHERE id = $1`, userID, at.UTC())
	return err
}

// PrimaryAdminID returns the lowest user ID among accounts with role = 'admin'
// (the bootstrap primary administrator), or 0 when none exists.
func (s *Store) PrimaryAdminID(ctx context.Context) (int64, error) {
	var primaryID int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(id), 0) FROM users WHERE role = 'admin'`).Scan(&primaryID); err != nil {
		return 0, err
	}
	return primaryID, nil
}

// UserByUsername looks a user up case-insensitively, matching the unique
// index on LOWER(username).
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+userWithTOTPColumns+` FROM users u LEFT JOIN user_totp ut ON ut.user_id = u.id WHERE LOWER(u.username) = LOWER($1)`, username)
	u, err := scanUserWithTOTP(row)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	if err != nil {
		return User{}, err
	}
	if err := loadUserScopeExec(ctx, s.db, &u); err != nil {
		return User{}, err
	}
	if u.Role == RoleAdmin {
		primaryID, err := s.PrimaryAdminID(ctx)
		if err != nil {
			return User{}, err
		}
		u.IsOwner = primaryID > 0 && u.ID == primaryID
	}
	return u, nil
}

// UserByID fetches a single user by primary key.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+userWithTOTPColumns+` FROM users u LEFT JOIN user_totp ut ON ut.user_id = u.id WHERE u.id = $1`, id)
	u, err := scanUserWithTOTP(row)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	if err != nil {
		return User{}, err
	}
	if err := loadUserScopeExec(ctx, s.db, &u); err != nil {
		return User{}, err
	}
	if u.Role == RoleAdmin {
		primaryID, err := s.PrimaryAdminID(ctx)
		if err != nil {
			return User{}, err
		}
		u.IsOwner = primaryID > 0 && u.ID == primaryID
	}
	return u, nil
}

// CountUsers returns the number of accounts. It decides first-run bootstrap.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return n, nil
}

// Session is a server-side session row. token_hash is the SHA-256 hex of the
// session token; the raw token never touches the database.
type Session struct {
	ID             int64
	TokenHash      string
	UserID         int64
	CreatedAt      time.Time
	ExpiresAt      time.Time
	LastActivityAt time.Time
	IPAddress      string
	UserAgent      string
}

func sanitizeSessionText(raw string, maxBytes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if maxBytes <= 0 || len(cleaned) <= maxBytes {
		return cleaned
	}
	cut := 0
	for i, r := range cleaned {
		next := i + utf8.RuneLen(r)
		if next > maxBytes {
			break
		}
		cut = next
	}
	return strings.TrimSpace(cleaned[:cut])
}

// CreateSession records a new session. Caller validates the inputs.
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	createdAt := sess.CreatedAt.UTC()
	lastActivity := sess.LastActivityAt.UTC()
	if lastActivity.IsZero() {
		lastActivity = createdAt
	}
	ip := sanitizeSessionText(sess.IPAddress, 128)
	ua := sanitizeSessionText(sess.UserAgent, 512)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_activity_at, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), NULLIF($7, ''))`,
		sess.TokenHash, sess.UserID, createdAt, sess.ExpiresAt.UTC(), lastActivity, ip, ua,
	)
	return err
}

// SessionByTokenHash fetches a session by its hashed token.
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash string) (Session, error) {
	var sess Session
	err := s.db.QueryRowContext(ctx,
		`SELECT id, token_hash, user_id, created_at, expires_at, last_activity_at, COALESCE(ip_address, ''), COALESCE(user_agent, '')
		FROM sessions WHERE token_hash = $1`,
		tokenHash,
	).Scan(&sess.ID, &sess.TokenHash, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastActivityAt, &sess.IPAddress, &sess.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	sess.CreatedAt = sess.CreatedAt.UTC()
	sess.ExpiresAt = sess.ExpiresAt.UTC()
	sess.LastActivityAt = sess.LastActivityAt.UTC()
	return sess, nil
}

// TouchSessionActivity advances last_activity_at monotonically when now is newer.
func (s *Store) TouchSessionActivity(ctx context.Context, tokenHash string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_activity_at = $2 WHERE token_hash = $1 AND last_activity_at < $2`,
		tokenHash, now.UTC(),
	)
	return err
}

// TouchActiveSessionActivity updates last_activity_at in one statement when the
// session is active (neither absolute-expired nor idle-expired) and throttle has
// elapsed since the stored activity timestamp.
func (s *Store) TouchActiveSessionActivity(ctx context.Context, tokenHash string, now time.Time, idleTimeout, throttle time.Duration) error {
	utcNow := now.UTC()
	args := []any{tokenHash, utcNow}
	query := `UPDATE sessions SET last_activity_at = $2 WHERE token_hash = $1 AND expires_at > $2`
	if idleTimeout > 0 {
		args = append(args, utcNow.Add(-idleTimeout))
		query += fmt.Sprintf(" AND last_activity_at >= $%d", len(args))
	}
	if throttle > 0 {
		args = append(args, utcNow.Add(-throttle))
		query += fmt.Sprintf(" AND last_activity_at <= $%d", len(args))
	} else {
		query += ` AND last_activity_at < $2`
	}
	_, err := s.db.ExecContext(ctx, query, args...)
	return err
}

// ListActiveSessionsByUser returns active sessions for userID ordered by most
// recent activity first.
func (s *Store) ListActiveSessionsByUser(ctx context.Context, userID int64, now time.Time, idleCutoff *time.Time) ([]Session, error) {
	utcNow := now.UTC()
	args := []any{userID, utcNow}
	query := `SELECT id, token_hash, user_id, created_at, expires_at, last_activity_at, COALESCE(ip_address, ''), COALESCE(user_agent, '')
		FROM sessions
		WHERE user_id = $1 AND expires_at > $2`
	if idleCutoff != nil {
		args = append(args, idleCutoff.UTC())
		query += ` AND last_activity_at >= $3`
	}
	query += ` ORDER BY last_activity_at DESC, id DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Session, 0)
	for rows.Next() {
		var sess Session
		if err := rows.Scan(
			&sess.ID, &sess.TokenHash, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt,
			&sess.LastActivityAt, &sess.IPAddress, &sess.UserAgent,
		); err != nil {
			return nil, err
		}
		sess.CreatedAt = sess.CreatedAt.UTC()
		sess.ExpiresAt = sess.ExpiresAt.UTC()
		sess.LastActivityAt = sess.LastActivityAt.UTC()
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteSession removes a single session (logout).
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// DeleteExpiredSessions removes every expired session and reports how many
// rows went away. It is called by the periodic cleanup loop.
func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return n, err
}

// DeleteIdleExpiredSessions removes every session whose last_activity_at is
// older than idleCutoff.
func (s *Store) DeleteIdleExpiredSessions(ctx context.Context, idleCutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE last_activity_at < $1`, idleCutoff.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredChallenges removes every expired login 2FA challenge.
func (s *Store) DeleteExpiredChallenges(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return n, err
}
