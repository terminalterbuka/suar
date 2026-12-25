package httpapi

import (
	"testing"
	"time"
)

func TestDualActionLimiterCooldownBurstRecoveryAndPruning(t *testing.T) {
	cur := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	lim := newDualActionLimiter(30*time.Second, time.Minute, 6, func() time.Time { return cur })

	// First request allowed.
	if ok, retry := lim.allow(1, 100); !ok || retry != 0 {
		t.Fatalf("first allow = (%v, %d), want (true, 0)", ok, retry)
	}
	// Same target within 30s cooldown is blocked with Retry-After=20.
	cur = cur.Add(10 * time.Second)
	if ok, retry := lim.allow(2, 100); ok || retry != 20 {
		t.Fatalf("cooldown allow = (%v, %d), want (false, 20)", ok, retry)
	}
	// After cooldown expires, allowed again.
	cur = cur.Add(20 * time.Second)
	if ok, retry := lim.allow(1, 100); !ok || retry != 0 {
		t.Fatalf("post-cooldown allow = (%v, %d), want (true, 0)", ok, retry)
	}

	// Exhaust user 1 burst (4 more distinct targets -> total 6 within 1 minute).
	for i := int64(101); i <= 104; i++ {
		if ok, retry := lim.allow(1, i); !ok || retry != 0 {
			t.Fatalf("burst target %d = (%v, %d), want (true, 0)", i, ok, retry)
		}
	}
	// 7th request for user 1 within window is blocked.
	if ok, retry := lim.allow(1, 105); ok || retry <= 0 {
		t.Fatalf("7th burst allow = (%v, %d), want (false, >0)", ok, retry)
	}

	// Advance past window -> user 1 recovers.
	cur = cur.Add(61 * time.Second)
	if ok, retry := lim.allow(1, 105); !ok || retry != 0 {
		t.Fatalf("post-window allow = (%v, %d), want (true, 0)", ok, retry)
	}

	// Trigger periodic pruning (>= 64 calls) after all previous keys expire.
	cur = cur.Add(2 * time.Minute)
	for i := int64(200); i < 200+rateLimiterPruneInterval; i++ {
		if ok, _ := lim.allow(i, i); !ok {
			t.Fatalf("prune call %d unexpectedly denied", i)
		}
	}
	// Advance past expiry and run one more prune cycle; old keys must be evicted.
	cur = cur.Add(2 * time.Minute)
	for i := 0; i < rateLimiterPruneInterval; i++ {
		_, _ = lim.allow(9999, 9999)
	}
	lim.mu.Lock()
	defer lim.mu.Unlock()
	if _, stillPresent := lim.lastByTarget[100]; stillPresent {
		t.Fatalf("expected expired target 100 to be pruned, remaining=%d", len(lim.lastByTarget))
	}
	if _, stillPresent := lim.hitsByUser[1]; stillPresent {
		t.Fatalf("expected expired user 1 to be pruned, remaining=%d", len(lim.hitsByUser))
	}
}

func TestDualActionLimiterUserOnlyMode(t *testing.T) {
	cur := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	lim := newDualActionLimiter(0, time.Minute, 2, func() time.Time { return cur })

	if ok, _ := lim.allow(7, 0); !ok {
		t.Fatal("first user-only call denied")
	}
	if ok, _ := lim.allow(7, 0); !ok {
		t.Fatal("second user-only call denied")
	}
	if ok, retry := lim.allow(7, 0); ok || retry != 60 {
		t.Fatalf("third user-only call = (%v, %d), want (false, 60)", ok, retry)
	}
	if ceilSeconds(0) != 1 || ceilSeconds(-time.Second) != 1 || ceilSeconds(1500*time.Millisecond) != 2 {
		t.Fatal("unexpected ceilSeconds edge behavior")
	}
}
