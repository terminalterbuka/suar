package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Store persists users and sessions over a plain *sql.DB. SQL stays close to
// the portable subset (ADR-005); timestamps are RFC 3339 UTC strings, the
// same convention schema_migrations uses.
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

func toTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}

func fromTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// CreateUser inserts a new account. Caller validates username, password hash
// and role; uniqueness is enforced by the schema.
func (s *Store) CreateUser(ctx context.Context, u User) (User, error) {
	u.CreatedAt = u.CreatedAt.UTC().Truncate(time.Second)
	u.UpdatedAt = u.CreatedAt
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, string(u.Role), fromTime(u.CreatedAt), fromTime(u.UpdatedAt),
	)
	if err != nil {
		return User{}, err
	}
	u.ID, err = res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return u, nil
}

const userColumns = `id, username, password_hash, role, created_at, updated_at`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var createdAt, updatedAt string
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &createdAt, &updatedAt); err != nil {
		return User{}, err
	}
	var err error
	if u.CreatedAt, err = toTime(createdAt); err != nil {
		return User{}, err
	}
	if u.UpdatedAt, err = toTime(updatedAt); err != nil {
		return User{}, err
	}
	u.Role = Role(u.Role)
	return u, nil
}

// UserByUsername looks a user up case-insensitively, matching the unique
// index on LOWER(username).
func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE LOWER(username) = LOWER(?)`, username)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	return u, err
}

// UserByID fetches a single user by primary key.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNoUser
	}
	return u, err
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
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, fromTime(sess.CreatedAt), fromTime(sess.ExpiresAt),
	)
	return err
}

// SessionByTokenHash fetches a session by its hashed token.
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash string) (Session, error) {
	var sess Session
	var createdAt, expiresAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT token_hash, user_id, created_at, expires_at FROM sessions WHERE token_hash = ?`,
		tokenHash,
	).Scan(&sess.TokenHash, &sess.UserID, &createdAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	if sess.CreatedAt, err = toTime(createdAt); err != nil {
		return Session{}, err
	}
	if sess.ExpiresAt, err = toTime(expiresAt); err != nil {
		return Session{}, err
	}
	return sess, nil
}

// DeleteSession removes a single session (logout).
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteExpiredSessions removes every expired session and reports how many
// rows went away. It is called by the periodic cleanup loop.
func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, fromTime(now))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return n, err
}
