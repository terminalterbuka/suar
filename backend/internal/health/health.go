// Package health implements the application-level health check use case.
package health

import (
	"context"
	"log/slog"
	"time"
)

// Status values reported by the health service.
const (
	StatusOK          = "ok"
	StatusUnavailable = "unavailable"
)

// Pinger is a dependency whose liveness can be verified (e.g. *sql.DB).
type Pinger interface {
	PingContext(ctx context.Context) error
}

// CheckResult is the outcome of a single dependency check. It intentionally
// carries no raw error text so internal details are not exposed publicly.
type CheckResult struct {
	Status string `json:"status"`
}

// Report is the aggregated health state.
type Report struct {
	Status string                 `json:"status"`
	Checks map[string]CheckResult `json:"checks"`
	Time   time.Time              `json:"time"`
}

// Healthy reports whether every check passed.
func (r Report) Healthy() bool { return r.Status == StatusOK }

// Service checks the health of registered dependencies.
type Service struct {
	checks  map[string]Pinger
	timeout time.Duration
	log     *slog.Logger
	now     func() time.Time
}

// NewService builds a health service over the named dependencies.
func NewService(log *slog.Logger, checks map[string]Pinger) *Service {
	return &Service{checks: checks, timeout: 2 * time.Second, log: log, now: time.Now}
}

// Check runs all dependency checks with a bounded timeout.
func (s *Service) Check(ctx context.Context) Report {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	r := Report{Status: StatusOK, Checks: make(map[string]CheckResult, len(s.checks)), Time: s.now().UTC()}
	for name, p := range s.checks {
		if err := p.PingContext(ctx); err != nil {
			s.log.WarnContext(ctx, "health check failed", "check", name, "error", err)
			r.Checks[name] = CheckResult{Status: StatusUnavailable}
			r.Status = StatusUnavailable
			continue
		}
		r.Checks[name] = CheckResult{Status: StatusOK}
	}
	return r
}
