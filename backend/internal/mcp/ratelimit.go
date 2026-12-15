package mcp

import (
	"sync"
	"time"
)

const limiterPruneInterval = 64

type rateBucket struct {
	window int64
	count  int
}

// Limiter enforces a fixed 1-minute per-token request quota.
type Limiter struct {
	rpm int
	now func() time.Time

	mu      sync.Mutex
	buckets map[int64]rateBucket
	calls   int
}

// NewLimiter constructs a per-token fixed-window rate limiter.
func NewLimiter(rpm int, now func() time.Time) *Limiter {
	if rpm < 1 {
		rpm = 1
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		rpm:     rpm,
		now:     now,
		buckets: make(map[int64]rateBucket),
	}
}

// Allow consumes one request slot for tokenID. When denied, retryAfterSeconds
// indicates how many seconds remain in the current 1-minute window.
func (l *Limiter) Allow(tokenID int64) (allowed bool, retryAfterSeconds int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now().UTC()
	win := now.Truncate(time.Minute)
	winUnix := win.Unix()

	l.calls++
	if l.calls%limiterPruneInterval == 0 {
		for k, b := range l.buckets {
			if b.window < winUnix {
				delete(l.buckets, k)
			}
		}
	}

	b, ok := l.buckets[tokenID]
	if !ok || b.window != winUnix {
		b = rateBucket{window: winUnix, count: 0}
	}
	if b.count >= l.rpm {
		rem := int(win.Add(time.Minute).Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		return false, rem
	}
	b.count++
	l.buckets[tokenID] = b
	return true, 0
}
