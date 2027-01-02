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
	DefaultMaxBuckets   = 10000
	pruneThresholdCalls = 64
)

type bucket struct {
	window   int64 // window start, unix nanos
	lastSeen int64 // last update, unix nanos
	failures int
}

// Limiter throttles repeated failed logins with a fixed-size window per key.
// It is deliberately simple: a single Suar instance is one process, so there
// is no shared state to coordinate. Multi-instance deployments would need a
// shared limiter; see docs/SECURITY.md.
type Limiter struct {
	limit      int
	window     time.Duration
	maxEntries int
	// now is injectable for tests.
	now func() time.Time

	mu      sync.Mutex
	buckets map[string]bucket
	calls   int
}

// NewLimiter builds a limiter allowing `limit` failures per key per window,
// capped at DefaultMaxBuckets distinct keys in memory.
func NewLimiter(limit int, window time.Duration, now func() time.Time) *Limiter {
	return NewLimiterWithMax(limit, window, DefaultMaxBuckets, now)
}

// NewLimiterWithMax builds a limiter with an explicit maximum bucket cap.
func NewLimiterWithMax(limit int, window time.Duration, maxEntries int, now func() time.Time) *Limiter {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxBuckets
	}
	return &Limiter{
		limit:      limit,
		window:     window,
		maxEntries: maxEntries,
		now:        now,
		buckets:    map[string]bucket{},
	}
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

// AllowOrRecord atomically checks whether key is within its current-window
// budget and reserves one attempt slot BEFORE expensive password hashing.
// It returns false when key has already reached the limit.
func (l *Limiter) AllowOrRecord(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, start := l.current()
	l.calls++
	if l.calls%pruneThresholdCalls == 0 {
		l.pruneLocked(now)
	}
	b, ok := l.buckets[key]
	if ok && b.window == start && b.failures >= l.limit {
		return false
	}
	if !ok || b.window != start {
		if !ok {
			l.ensureCapacityLocked(now, start)
		}
		b = bucket{window: start}
	}
	b.failures++
	b.lastSeen = now.UnixNano()
	l.buckets[key] = b
	return true
}

// Release refunds one reserved attempt in the current window (for example
// when step-1 password verification succeeded and MFA step 2 is required, or
// when a transient DB error occurred before checking credentials).
func (l *Limiter) Release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, start := l.current()
	b, ok := l.buckets[key]
	if !ok || b.window != start {
		return
	}
	b.failures--
	if b.failures <= 0 {
		delete(l.buckets, key)
		return
	}
	l.buckets[key] = b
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
		if !ok {
			l.ensureCapacityLocked(now, start)
		}
		b = bucket{window: start}
	}
	b.failures++
	b.lastSeen = now.UnixNano()
	l.buckets[key] = b
}

// Reset clears the failure record for key (successful login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

// Len returns the number of keys currently tracked in the limiter map.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) ensureCapacityLocked(now time.Time, currentStart int64) {
	maxEntries := l.maxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxBuckets
	}
	if len(l.buckets) < maxEntries {
		return
	}
	// First evict all buckets from earlier windows.
	for k, b := range l.buckets {
		if b.window < currentStart {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < maxEntries {
		return
	}
	// Still full within the active window: evict the oldest-seen bucket(s).
	for len(l.buckets) >= maxEntries {
		var oldestKey string
		var oldestSeen int64
		first := true
		for k, b := range l.buckets {
			if first || b.lastSeen < oldestSeen {
				oldestKey, oldestSeen, first = k, b.lastSeen, false
			}
		}
		if first {
			break
		}
		delete(l.buckets, oldestKey)
	}
	_ = now
}

func (l *Limiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-l.window).Truncate(l.window).UnixNano()
	for k, b := range l.buckets {
		if b.window < cutoff {
			delete(l.buckets, k)
		}
	}
}
