package auth

import (
	"io"
	"log/slog"
)

// discardLogger is shared by tests that do not need log output.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
