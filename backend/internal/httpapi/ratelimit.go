package httpapi

import (
	"sync"
	"time"
)

const rateLimiterPruneInterval = 64

// dualActionLimiter enforces an optional per-target cooldown and a per-user
// sliding-window burst limit, with periodic map pruning to prevent unbounded
// memory growth.
type dualActionLimiter struct {
	mu             sync.Mutex
	targetCooldown time.Duration
	userWindow     time.Duration
	userMaxHits    int
	now            func() time.Time
	lastByTarget   map[int64]time.Time
	hitsByUser     map[int64][]time.Time
	calls          uint64
}

func newDualActionLimiter(targetCooldown, userWindow time.Duration, userMaxHits int, now func() time.Time) *dualActionLimiter {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &dualActionLimiter{
		targetCooldown: targetCooldown,
		userWindow:     userWindow,
		userMaxHits:    userMaxHits,
		now:            now,
		lastByTarget:   make(map[int64]time.Time),
		hitsByUser:     make(map[int64][]time.Time),
	}
}

// allow checks per-target cooldown (when targetCooldown > 0 and targetID > 0)
// and per-user burst limit. Returns (true, 0) when allowed, or
// (false, retryAfterSeconds) when rate limited.
func (l *dualActionLimiter) allow(userID, targetID int64) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.calls++
	if l.calls%rateLimiterPruneInterval == 0 {
		l.pruneLocked(now)
	}

	if l.targetCooldown > 0 && targetID > 0 {
		if last, ok := l.lastByTarget[targetID]; ok {
			elapsed := now.Sub(last)
			if elapsed < l.targetCooldown {
				return false, ceilSeconds(l.targetCooldown - elapsed)
			}
		}
	}

	cutoff := now.Add(-l.userWindow)
	prev := l.hitsByUser[userID]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= l.userMaxHits {
		l.hitsByUser[userID] = kept
		wait := kept[0].Add(l.userWindow).Sub(now)
		return false, ceilSeconds(wait)
	}

	if l.targetCooldown > 0 && targetID > 0 {
		l.lastByTarget[targetID] = now
	}
	l.hitsByUser[userID] = append(kept, now)
	return true, 0
}

func (l *dualActionLimiter) pruneLocked(now time.Time) {
	if l.targetCooldown > 0 {
		for id, last := range l.lastByTarget {
			if now.Sub(last) >= l.targetCooldown {
				delete(l.lastByTarget, id)
			}
		}
	}
	cutoff := now.Add(-l.userWindow)
	for uid, hits := range l.hitsByUser {
		kept := hits[:0]
		for _, ts := range hits {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(l.hitsByUser, uid)
		} else {
			l.hitsByUser[uid] = kept
		}
	}
}

func ceilSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	sec := int(d / time.Second)
	if d%time.Second != 0 {
		sec++
	}
	if sec < 1 {
		return 1
	}
	return sec
}
