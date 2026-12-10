// Package database provides the PostgreSQL connection pool and schema
// migrations.
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // pure-Go PostgreSQL driver, no CGO required
)

// PoolConfig configures the database/sql connection pool.
type PoolConfig struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
}

// DefaultPoolConfig returns conservative production defaults for PostgreSQL.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MaxOpenConns:    25,
		MaxIdleConns:    5,
		ConnMaxLifetime: 30 * time.Minute,
		ConnMaxIdleTime: 5 * time.Minute,
	}
}

// RedactDSN returns a log-safe representation of dsn with any password
// (userinfo or password query parameter) replaced. Unparseable DSNs collapse
// to a fixed placeholder.
func RedactDSN(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<redacted-invalid-dsn>"
	}
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for key := range q {
			if strings.EqualFold(key, "password") {
				q.Set(key, "xxxxx")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.Redacted()
}

func extractSecrets(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	var secrets []string
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			secrets = append(secrets, pw)
		}
	}
	for key, vals := range u.Query() {
		if strings.EqualFold(key, "password") {
			for _, v := range vals {
				if v != "" {
					secrets = append(secrets, v)
				}
			}
		}
	}
	return secrets
}

func sanitizeError(err error, dsn string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	redacted := false
	for _, secret := range extractSecrets(dsn) {
		if strings.Contains(msg, secret) {
			msg = strings.ReplaceAll(msg, secret, "xxxxx")
			redacted = true
		}
	}
	if !redacted {
		return err
	}
	return errors.New(msg)
}

// Open opens a PostgreSQL connection pool using pgx/v5/stdlib and verifies
// connectivity with PingContext. Returned errors never expose DSN passwords.
func Open(ctx context.Context, dsn string, pool ...PoolConfig) (*sql.DB, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil, errors.New("open database: empty DSN")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("open database: invalid DSN")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "postgres" && scheme != "postgresql" {
		return nil, fmt.Errorf("open database: unsupported scheme %q (want postgres or postgresql)", u.Scheme)
	}

	db, err := sql.Open("pgx", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open database (%s): %w", RedactDSN(trimmed), sanitizeError(err, trimmed))
	}

	cfg := DefaultPoolConfig()
	if len(pool) > 0 {
		cfg = pool[0]
		if cfg.MaxOpenConns <= 0 {
			cfg.MaxOpenConns = DefaultPoolConfig().MaxOpenConns
		}
	}
	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(cfg.MaxIdleConns)
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pingCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		pingCtx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping database (%s): %w", RedactDSN(trimmed), sanitizeError(err, trimmed))
	}
	return db, nil
}
