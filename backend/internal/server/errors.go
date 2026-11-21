package server

import (
	"context"
	"errors"
	"fmt"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	// ErrConcurrentUpdate is returned for SQLITE_BUSY or SQLITE_LOCKED.
	ErrConcurrentUpdate = errors.New("concurrent database update")
	// ErrForeignKeyConflict is returned for FK constraint violations that
	// were not resolved by explicit reference validation.
	ErrForeignKeyConflict = errors.New("foreign key conflict")
	// ErrDatabaseFailure is the stable fallback for classified SQLite errors.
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

	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return err
	}

	code := sqliteErr.Code()
	primary := code & 0xff
	switch {
	case primary == sqlite3.SQLITE_BUSY || primary == sqlite3.SQLITE_LOCKED:
		return fmt.Errorf("%w: %v", ErrConcurrentUpdate, code)
	case code == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
		return fmt.Errorf("%w: %v", ErrForeignKeyConflict, code)
	case code == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
		if duplicateConstraint == "" {
			return ErrDuplicate{Constraint: "unique"}
		}
		return ErrDuplicate{Constraint: duplicateConstraint}
	case primary == sqlite3.SQLITE_CONSTRAINT:
		return fmt.Errorf("%w: constraint %v", ErrDatabaseFailure, code)
	default:
		return fmt.Errorf("%w: code %v", ErrDatabaseFailure, code)
	}
}

func isUniqueViolation(err error) bool {
	var dup ErrDuplicate
	return errors.As(classifyDBError(err, ""), &dup)
}

func isConcurrentUpdate(err error) bool {
	return errors.Is(err, ErrConcurrentUpdate)
}
