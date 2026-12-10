package alerts

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrNotFound is returned when an alert channel, rule, or firing state does not exist.
	ErrNotFound = errors.New("alert resource not found")
	// ErrInvalidInput is returned when request or configuration fields fail validation.
	ErrInvalidInput = errors.New("invalid alert input")
	// ErrInvalidReference is returned when a referenced server, group, tag, or channel does not exist.
	ErrInvalidReference = errors.New("invalid alert reference")
	// ErrKindImmutable is returned when a channel update attempts to change channel kind.
	ErrKindImmutable = errors.New("alert channel kind cannot be changed")
	// ErrDuplicateName is returned when a channel or rule name already exists.
	ErrDuplicateName = errors.New("alert name already exists")
	// ErrVaultUnavailable is returned when the AES-256-GCM master key is not configured.
	ErrVaultUnavailable = errors.New("credential encryption key not available")
	// ErrAuditUnavailable is returned when a fail-closed audit write fails.
	ErrAuditUnavailable = errors.New("audit write failed")
	// ErrDatabaseFailure is returned for classified database constraint or driver failures.
	ErrDatabaseFailure = errors.New("database failure")
	// ErrUnsafeTarget is returned when an outbound URL or resolved IP fails SSRF checks.
	ErrUnsafeTarget = errors.New("unsafe notification target")
)

func classifyDBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch {
	case pgErr.Code == "23505":
		return ErrDuplicateName
	case pgErr.Code == "23503":
		return ErrInvalidReference
	case strings.HasPrefix(pgErr.Code, "23"):
		return fmt.Errorf("%w: constraint %s", ErrDatabaseFailure, pgErr.Code)
	default:
		return fmt.Errorf("%w: code %s", ErrDatabaseFailure, pgErr.Code)
	}
}
