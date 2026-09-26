package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
)

type pingFunc func(context.Context) error

func (f pingFunc) PingContext(ctx context.Context) error { return f(ctx) }

func TestCheck(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ok := pingFunc(func(context.Context) error { return nil })
	bad := pingFunc(func(context.Context) error { return errors.New("disk on fire at /secret/path") })

	r := NewService(log, map[string]Pinger{"database": ok}).Check(context.Background())
	if !r.Healthy() || r.Checks["database"].Status != StatusOK {
		t.Fatalf("expected healthy, got %+v", r)
	}

	r = NewService(log, map[string]Pinger{"database": ok, "other": bad}).Check(context.Background())
	if r.Healthy() {
		t.Fatal("expected unhealthy")
	}
	if r.Checks["other"].Status != StatusUnavailable || r.Checks["database"].Status != StatusOK {
		t.Fatalf("unexpected checks: %+v", r.Checks)
	}
}
