package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrConcurrentUpdate is returned for transient lock or serialization conflicts.
	ErrConcurrentUpdate = errors.New("concurrent database update")
	// ErrForeignKeyConflict is returned for FK constraint violations that
	// were not resolved by explicit reference validation.
	ErrForeignKeyConflict = errors.New("foreign key conflict")
	// ErrDatabaseFailure is the stable fallback for classified database errors.
	ErrDatabaseFailure = errors.New("database failure")
	// ErrAuditWrite marks an audit write failure during a service transaction.
	ErrAuditWrite = errors.New("audit write failed")
)

// classifyDBError maps driver errors to stable sentinels. duplicateConstraint
// is supplied by the caller when a UNIQUE violation maps to a known domain
// conflict. Raw driver text is never returned to HTTP handlers.
func classifyDBError(err error, duplicateConstraint string) error {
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
	case pgErr.Code == "40001" || pgErr.Code == "40P01" || pgErr.Code == "55P03":
		return fmt.Errorf("%w: %s", ErrConcurrentUpdate, pgErr.Code)
	case pgErr.Code == "23503":
		return fmt.Errorf("%w: %s", ErrForeignKeyConflict, pgErr.Code)
	case pgErr.Code == "23505":
		if duplicateConstraint == "" {
			return ErrDuplicate{Constraint: "unique"}
		}
		return ErrDuplicate{Constraint: duplicateConstraint}
	case strings.HasPrefix(pgErr.Code, "23"):
		return fmt.Errorf("%w: constraint %s", ErrDatabaseFailure, pgErr.Code)
	default:
		return fmt.Errorf("%w: code %s", ErrDatabaseFailure, pgErr.Code)
	}
}

func isUniqueViolation(err error) bool {
	var dup ErrDuplicate
	return errors.As(classifyDBError(err, ""), &dup)
}

func isConcurrentUpdate(err error) bool {
	return errors.Is(err, ErrConcurrentUpdate)
}
