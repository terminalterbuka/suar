package auth

import (
	"sync"
	"time"
)

// Login rate limiting defaults: a fixed window per client of
// DefaultLoginWindow after DefaultLoginLimit consecutive failures. The
// counter is process-local; see docs/SECURITY.md for the implications.
const (
	DefaultLoginLimit   = 10
	DefaultLoginWindow  = 5 * time.Minute
	pruneThresholdCalls = 64
)

type bucket struct {
	window   int64 // window start, unix nanos
	failures int
}

// Limiter throttles repeated failed logins with a fixed-size window per key.
// It is deliberately simple: a single Suar instance is one process with one
// SQLite file, so there is no shared state to coordinate. Multi-instance
// deployments would need a shared limiter; see docs/SECURITY.md.
type Limiter struct {
	limit  int
	window time.Duration
	// now is injectable for tests.
	now func() time.Time

	mu      sync.Mutex
	buckets map[string]bucket
	calls   int
}

// NewLimiter builds a limiter allowing `limit` failures per key per window.
func NewLimiter(limit int, window time.Duration, now func() time.Time) *Limiter {
	return &Limiter{limit: limit, window: window, now: now, buckets: map[string]bucket{}}
}

func (l *Limiter) current() (now time.Time, start int64) {
	now = l.now()
	return now, now.Truncate(l.window).UnixNano()
}

// Throttled reports whether key reached the failure limit within the
// current window. It only counts failures, so a probe of the endpoint
// without credentials cannot lock anyone out.
func (l *Limiter) Throttled(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, start := l.current()
	b, ok := l.buckets[key]
	return ok && b.window == start && b.failures >= l.limit
}

// Add records a failed attempt for key.
func (l *Limiter) Add(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, start := l.current()
	l.calls++
	if l.calls%pruneThresholdCalls == 0 {
		l.pruneLocked(now)
	}
	b, ok := l.buckets[key]
	if !ok || b.window != start {
		b = bucket{window: start}
	}
	b.failures++
	l.buckets[key] = b
}

// Reset clears the failure record for key (successful login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

func (l *Limiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-l.window).Truncate(l.window).UnixNano()
	for k, b := range l.buckets {
		if b.window < cutoff {
			delete(l.buckets, k)
		}
	}
}
