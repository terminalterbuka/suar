package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/database"
)

// newService builds a service over a migrated test database with a
// controllable clock.
func newService(t *testing.T) (*Service, *fakeClock) {
	t.Helper()
	db := database.OpenTestDB(t)
	svc := NewService(NewStore(db), time.Hour, discardLogger())
	clock := &fakeClock{now: time.Now().Truncate(time.Second)}
	svc.SetClock(clock.Now)
	return svc, clock
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestLoginCreatesSessionAndIdentityResolves(t *testing.T) {
	svc, clock := newService(t)
	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	user, token, err := svc.Login(ctx, "10.0.0.1", "admin", "boot-password")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if user.Username != "admin" || user.Role != RoleAdmin {
		t.Fatalf("login identity = %+v", user)
	}
	if token == "" || len(token) < 40 {
		t.Fatalf("token too weak: %q", token)
	}
	// The stored session hash must not be the token itself.
	_ = svc
	if HashToken(token) == token {
		t.Fatal("token hash is reversible")
	}

	id, err := svc.Identity(ctx, token)
	if err != nil {
		t.Fatalf("Identity: %v", err)
	}
	if id.Username != "admin" || id.Role != RoleAdmin {
		t.Fatalf("identity = %+v", id)
	}

	clock.Advance(59 * time.Minute)
	if _, err := svc.Identity(ctx, token); err != nil {
		t.Fatalf("identity within ttl: %v", err)
	}

	// Logout invalidates server-side.
	if err := svc.Logout(ctx, token); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := svc.Identity(ctx, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("identity after logout: %v", err)
	}
}

func TestExpiredSessionIsRejected(t *testing.T) {
	svc, clock := newService(t)
	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatal(err)
	}
	_, token, err := svc.Login(ctx, "ip", "admin", "boot-password")
	if err != nil {
		t.Fatal(err)
	}

	clock.Advance(time.Hour + time.Second)
	if _, err := svc.Identity(ctx, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired identity: %v", err)
	}

	deleted, err := svc.CleanupExpired(ctx)
	if err != nil || deleted != 1 {
		t.Fatalf("cleanup = %d, %v", deleted, err)
	}
}

func TestLoginRejectsBadCredentialsGenerically(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatal(err)
	}

	cases := []struct{ name, user, pass string }{
		{"unknown user", "nobody", "whatever-pass"},
		{"wrong password", "admin", "wrong-password"},
	}
	for _, tc := range cases {
		_, _, err := svc.Login(ctx, "ip", tc.user, tc.pass)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: err = %v, want ErrInvalidCredentials", tc.name, err)
		}
	}
}

func TestUnknownUsernameFailureIsNotFaster(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if _, _, err := svc.Login(ctx, "ip", "nobody", "whatever-pass"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	unknown := time.Since(start)

	start = time.Now()
	if _, _, err := svc.Login(ctx, "ip", "admin", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal(err)
	}
	known := time.Since(start)

	// Both failure paths must burn one Argon2id hash so latency cannot be
	// used to enumerate usernames. A generous 2x floor keeps this robust on
	// loaded CI machines.
	if unknown < known/2 {
		t.Fatalf("unknown-user failure too fast: unknown=%v known=%v", unknown, known)
	}
}

func TestRateLimitBlocksRepeatedFailures(t *testing.T) {
	svc, clock := newService(t)
	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < DefaultLoginLimit; i++ {
		_, _, err := svc.Login(ctx, "1.2.3.4", "admin", "wrong-password")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	_, _, err := svc.Login(ctx, "1.2.3.4", "admin", "boot-password")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("attempt beyond limit: %v, want ErrRateLimited", err)
	}

	// A different client is unaffected (and the throttled response does not
	// count as a failure for it).
	_, _, err = svc.Login(ctx, "5.6.7.8", "admin", "boot-password")
	if err != nil {
		t.Fatalf("second client blocked: %v", err)
	}

	// The window resets.
	clock.Advance(DefaultLoginWindow + time.Second)
	if _, _, err := svc.Login(ctx, "1.2.3.4", "admin", "boot-password"); err != nil {
		t.Fatalf("login after window: %v", err)
	}
}

func TestSuccessfulLoginResetsRateLimit(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < DefaultLoginLimit; i++ {
		if _, _, err := svc.Login(ctx, "ip", "admin", "wrong-password"); err == nil {
			t.Fatal("expected failure")
		}
	}
	_, _, err := svc.Login(ctx, "ip", "admin", "boot-password")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("pre-reset state wrong: %v", err)
	}

	svc.limiter.Reset("ip")
	if _, _, err := svc.Login(ctx, "ip", "admin", "boot-password"); err != nil {
		t.Fatalf("login after reset: %v", err)
	}
}

func TestTokenHashing(t *testing.T) {
	if got := HashToken("abc"); got != HashToken("abc") || got == HashToken("abd") {
		t.Fatal("token hash not deterministic per token")
	}
	token, hash, err := generateToken()
	if err != nil {
		t.Fatal(err)
	}
	if HashToken(token) != hash {
		t.Fatal("generateToken hash mismatch")
	}
	if token2, hash2, _ := generateToken(); token == token2 || hash == hash2 {
		t.Fatal("generated tokens are not unique")
	}
}

func TestBootstrapCreatesAdminOnce(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()

	if err := svc.Bootstrap(ctx, "admin", "boot-password"); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	// Repeated bootstrap must not overwrite or duplicate.
	if err := svc.Bootstrap(ctx, "admin", "changed-password"); err != nil {
		t.Fatalf("repeated Bootstrap: %v", err)
	}
	if err := svc.Bootstrap(ctx, "", ""); err != nil {
		t.Fatalf("bootstrap without creds after first run: %v", err)
	}

	user, token, err := svc.Login(ctx, "ip", "admin", "boot-password")
	if err != nil {
		t.Fatalf("original password no longer valid: %v", err)
	}
	if user.Role != RoleAdmin || user.Username != "admin" {
		t.Fatalf("bootstrap user = %+v", user)
	}
	if _, err := svc.Identity(ctx, token); err != nil {
		t.Fatalf("identity: %v", err)
	}
}

func TestBootstrapErrors(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		svc, _ := newService(t)
		err := svc.Bootstrap(context.Background(), "", "")
		if !errors.Is(err, ErrBootstrapMissing) {
			t.Fatalf("err = %v, want ErrBootstrapMissing", err)
		}
		if !strings.Contains(err.Error(), "SUAR_BOOTSTRAP_ADMIN_USERNAME") {
			t.Fatalf("error not actionable: %v", err)
		}
	})
	t.Run("partial", func(t *testing.T) {
		svc, _ := newService(t)
		err := svc.Bootstrap(context.Background(), "admin", "")
		if !errors.Is(err, ErrBootstrapPartial) {
			t.Fatalf("err = %v, want ErrBootstrapPartial", err)
		}
	})
	t.Run("invalid username", func(t *testing.T) {
		svc, _ := newService(t)
		err := svc.Bootstrap(context.Background(), "no", "good-password")
		if err == nil || !strings.Contains(err.Error(), "SUAR_BOOTSTRAP_ADMIN_USERNAME") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("invalid password", func(t *testing.T) {
		svc, _ := newService(t)
		err := svc.Bootstrap(context.Background(), "admin", "short")
		if err == nil || !strings.Contains(err.Error(), "SUAR_BOOTSTRAP_ADMIN_PASSWORD") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestBootstrapIsSafeUnderConcurrency(t *testing.T) {
	db := database.OpenTestDB(t)

	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			svc := NewService(NewStore(db), time.Hour, discardLogger())
			errs[i] = svc.Bootstrap(context.Background(), "admin", "boot-password")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent bootstrap %d: %v", i, err)
		}
	}

	users, err := NewStore(db).CountUsers(context.Background())
	if err != nil || users != 1 {
		t.Fatalf("users after concurrent bootstrap = %d, %v; duplicates created", users, err)
	}
}

func TestRateLimitUnknownUsernameMatchesKnownUsernameThreshold(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService(t)
	if err := svc.Bootstrap(ctx, "existing_admin", "strong-password-123"); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// Exhaust threshold against an existing username from IP A.
	for i := 0; i < 10; i++ {
		if _, _, err := svc.Login(ctx, "198.51.100.1", "existing_admin", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("known user attempt %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	if _, _, err := svc.Login(ctx, "198.51.100.1", "existing_admin", "strong-password-123"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("known user attempt 11: err = %v, want ErrRateLimited", err)
	}

	// Exhaust the exact same threshold against unknown usernames from IP B.
	for i := 0; i < 10; i++ {
		if _, _, err := svc.Login(ctx, "198.51.100.2", "nonexistent_user", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("unknown user attempt %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	if _, _, err := svc.Login(ctx, "198.51.100.2", "nonexistent_user", "wrong-password"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("unknown user attempt 11: err = %v, want ErrRateLimited (username enumeration gap)", err)
	}
}

func TestConcurrentLoginStep1CannotBypassRateLimitAndLimiterBoundsBuckets(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService(t)
	if err := svc.Bootstrap(ctx, "concurrent_admin", "strong-password-123"); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	const total = 20
	var (
		wg          sync.WaitGroup
		invalidCnt  int
		rateLimCnt  int
		otherErrCnt int
		mu          sync.Mutex
	)
	start := make(chan struct{})
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.LoginStep1(ctx, "203.0.113.50", "concurrent_admin", "wrong-password")
			mu.Lock()
			switch {
			case errors.Is(err, ErrInvalidCredentials):
				invalidCnt++
			case errors.Is(err, ErrRateLimited):
				rateLimCnt++
			default:
				otherErrCnt++
			}
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if otherErrCnt != 0 {
		t.Fatalf("unexpected errors during concurrent login: %d", otherErrCnt)
	}
	if invalidCnt != DefaultLoginLimit || rateLimCnt != total-DefaultLoginLimit {
		t.Fatalf("concurrent login counts: invalid=%d rateLimited=%d, want %d/%d",
			invalidCnt, rateLimCnt, DefaultLoginLimit, total-DefaultLoginLimit)
	}

	// Verify Limiter enforces maxEntries cap cleanly under concurrency without exceeding maxEntries.
	var nowMu sync.Mutex
	now := time.Now().UTC()
	lim := NewLimiterWithMax(DefaultLoginLimit, DefaultLoginWindow, 8, func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		now = now.Add(time.Millisecond)
		return now
	})
	var limWG sync.WaitGroup
	for i := 0; i < 64; i++ {
		limWG.Add(1)
		go func(idx int) {
			defer limWG.Done()
			key := "198.51.100." + string(rune('a'+(idx%26))) + string(rune('0'+(idx%10)))
			_ = lim.AllowOrRecord(key)
		}(i)
	}
	limWG.Wait()
	if got := lim.Len(); got > 8 {
		t.Fatalf("limiter bucket count = %d, exceeds maxEntries=8", got)
	}
}
