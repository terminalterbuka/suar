package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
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
	TokenHash string
	UserID    int64
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CreateSession records a new session. Caller validates the inputs.
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)`,
		sess.TokenHash, sess.UserID, sess.CreatedAt.UTC(), sess.ExpiresAt.UTC(),
	)
	return err
}

// SessionByTokenHash fetches a session by its hashed token.
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash string) (Session, error) {
	var sess Session
	err := s.db.QueryRowContext(ctx,
		`SELECT token_hash, user_id, created_at, expires_at FROM sessions WHERE token_hash = $1`,
		tokenHash,
	).Scan(&sess.TokenHash, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	sess.CreatedAt = sess.CreatedAt.UTC()
	sess.ExpiresAt = sess.ExpiresAt.UTC()
	return sess, nil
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

// DeleteExpiredChallenges removes every expired login 2FA challenge.
func (s *Store) DeleteExpiredChallenges(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return n, err
}
