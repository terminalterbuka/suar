package auth

import (
	"context"
	"fmt"
	"strings"
)

// Bootstrap environment variables. Documented in docs/DEPLOYMENT.md; they
// are the only supported way to create the first administrator.
const (
	EnvBootstrapUsername = "SUAR_BOOTSTRAP_ADMIN_USERNAME"
	EnvBootstrapPassword = "SUAR_BOOTSTRAP_ADMIN_PASSWORD"
)

// Bootstrap errors are startup errors and must name the offending variable
// so operators get an actionable message.
var (
	ErrBootstrapMissing = fmt.Errorf(
		"first-run administrator required: set %s and %s (protect them like secrets; see docs/DEPLOYMENT.md)",
		EnvBootstrapUsername, EnvBootstrapPassword)
	ErrBootstrapPartial = fmt.Errorf(
		"%s and %s must be set together", EnvBootstrapUsername, EnvBootstrapPassword)
)

// Bootstrap creates the initial administrator on first run.
//
//   - No users and no credentials configured: ErrBootstrapMissing (the
//     instance would otherwise start with no way to log in).
//   - No users and valid credentials: the admin user is created with the
//     admin role.
//   - Any users already present: a no-op. Existing credentials are never
//     overwritten when the variables change later.
//
// The check-then-insert runs inside one transaction serialized by a
// schema-scoped PostgreSQL advisory lock (pg_advisory_xact_lock), so repeated
// startups and concurrent initializers cannot create duplicate administrators.
func (s *Service) Bootstrap(ctx context.Context, username, password string) error {
	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("bootstrap begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtext('suar.bootstrap'), hashtext(current_schema()))`,
	); err != nil {
		return fmt.Errorf("bootstrap lock: %w", err)
	}

	var users int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
		return fmt.Errorf("bootstrap count users: %w", err)
	}
	if users > 0 {
		s.log.Debug("bootstrap skipped: users already exist")
		return nil
	}

	if strings.TrimSpace(username) == "" && password == "" {
		return ErrBootstrapMissing
	}
	if strings.TrimSpace(username) == "" || password == "" {
		return ErrBootstrapPartial
	}
	if !ValidUsername(username) {
		return fmt.Errorf("%s: username must be 3-64 characters of letters, digits, '.', '_' or '-'", EnvBootstrapUsername)
	}
	if !ValidPassword(password) {
		return fmt.Errorf("%s: password must be at least %d characters and contain no leading or trailing whitespace", EnvBootstrapPassword, MinPasswordLength)
	}

	hash, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("bootstrap hash password: %w", err)
	}
	now := s.now().UTC()
	var adminID int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		username, hash, string(RoleAdmin), now, now,
	).Scan(&adminID); err != nil {
		return fmt.Errorf("bootstrap create admin: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("bootstrap commit: %w", err)
	}
	if s.onBootstrapAdmin != nil {
		s.onBootstrapAdmin(ctx, adminID)
	}
	s.log.InfoContext(ctx, "initial administrator created")
	return nil
}
