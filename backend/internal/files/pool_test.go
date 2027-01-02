package files

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"suar/internal/server"
)

func TestSessionPool_ReuseIsolationAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	pool := NewSessionPool(PoolOptions{
		IdleTTL:      60 * time.Second,
		ReapInterval: 10 * time.Millisecond,
		MaxPerUser:   2,
		MaxTotal:     4,
		Now:          func() time.Time { return now },
	})
	defer pool.Close()

	var dials atomic.Int32
	var closes atomic.Int32
	opener := func(_ context.Context) (*sftp.Client, func() error, error) {
		dials.Add(1)
		return nil, func() error {
			closes.Add(1)
			return nil
		}, nil
	}

	reqA := server.TestRequest{Host: "10.0.0.1", Port: 22, Username: "ops"}
	reqB := server.TestRequest{Host: "10.0.0.1", Port: 22, Username: "deploy"}

	keyU1A := poolKey{userID: 1, serverID: 10, fingerprint: dialFingerprint(reqA)}
	keyU2A := poolKey{userID: 2, serverID: 10, fingerprint: dialFingerprint(reqA)}
	keyU1B := poolKey{userID: 1, serverID: 10, fingerprint: dialFingerprint(reqB)}

	// First acquire dials.
	_, rel, reused, err := pool.Acquire(context.Background(), keyU1A, opener)
	if err != nil || reused || dials.Load() != 1 {
		t.Fatalf("expected initial dial, got reused=%v dials=%d err=%v", reused, dials.Load(), err)
	}
	rel(false)

	// Second acquire with same (user, server, fingerprint) reuses.
	_, rel, reused, err = pool.Acquire(context.Background(), keyU1A, opener)
	if err != nil || !reused || dials.Load() != 1 {
		t.Fatalf("expected cache reuse, got reused=%v dials=%d err=%v", reused, dials.Load(), err)
	}
	rel(false)

	// Different user MUST NOT reuse.
	_, rel, reused, err = pool.Acquire(context.Background(), keyU2A, opener)
	if err != nil || reused || dials.Load() != 2 {
		t.Fatalf("expected separate dial for user 2, got reused=%v dials=%d err=%v", reused, dials.Load(), err)
	}
	rel(false)

	// Changed dialFingerprint MUST NOT reuse.
	_, rel, reused, err = pool.Acquire(context.Background(), keyU1B, opener)
	if err != nil || reused || dials.Load() != 3 {
		t.Fatalf("expected separate dial for changed fingerprint, got reused=%v dials=%d err=%v", reused, dials.Load(), err)
	}
	rel(false)

	// Advance clock past IdleTTL and verify reaper closes all idle sessions.
	now = now.Add(61 * time.Second)
	pool.evictExpired()
	if closes.Load() != 3 {
		t.Fatalf("expected 3 idle closes, got %d", closes.Load())
	}
}

func TestSessionPool_DiscardAndClose(t *testing.T) {
	pool := NewSessionPool(PoolOptions{
		IdleTTL:      60 * time.Second,
		ReapInterval: time.Hour,
		MaxPerUser:   4,
		MaxTotal:     8,
	})

	var closes atomic.Int32
	opener := func(_ context.Context) (*sftp.Client, func() error, error) {
		return nil, func() error {
			closes.Add(1)
			return nil
		}, nil
	}

	req := server.TestRequest{Host: "10.0.0.2", Port: 22, Username: "ops"}
	key := poolKey{userID: 1, serverID: 20, fingerprint: dialFingerprint(req)}

	_, rel, _, err := pool.Acquire(context.Background(), key, opener)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	rel(true) // discard simulates stale connection eviction
	if closes.Load() != 1 {
		t.Fatalf("expected discard to close immediately, got %d", closes.Load())
	}

	// Acquire again, keep idle, then Close() must tear it down.
	_, rel, reused, err := pool.Acquire(context.Background(), key, opener)
	if err != nil || reused {
		t.Fatalf("expected fresh dial after discard, got reused=%v err=%v", reused, err)
	}
	rel(false)

	pool.Close()
	if closes.Load() != 2 {
		t.Fatalf("expected Close() to close remaining session, got %d", closes.Load())
	}
}

func TestIsStaleConnError(t *testing.T) {
	if !isStaleConnError(io.EOF) {
		t.Fatal("expected io.EOF to be treated as stale")
	}
	if !isStaleConnError(sftp.ErrSSHFxConnectionLost) {
		t.Fatal("expected ErrSSHFxConnectionLost to be treated as stale")
	}
	if isStaleConnError(ErrNotFound) {
		t.Fatal("did not expect ErrNotFound to be treated as stale")
	}
}

func TestSessionPool_ConcurrentAcquireReleaseEvictAndInvalidate(t *testing.T) {
	pool := NewSessionPool(PoolOptions{
		IdleTTL:      5 * time.Millisecond,
		ReapInterval: 2 * time.Millisecond,
		MaxPerUser:   2,
		MaxTotal:     4,
	})
	defer pool.Close()

	opener := func(_ context.Context) (*sftp.Client, func() error, error) {
		return nil, func() error { return nil }, nil
	}
	keys := []poolKey{
		{userID: 1, serverID: 10, fingerprint: "fp1"},
		{userID: 1, serverID: 11, fingerprint: "fp2"},
		{userID: 2, serverID: 10, fingerprint: "fp1"},
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				k := keys[(idx+i)%len(keys)]
				_, rel, _, err := pool.Acquire(context.Background(), k, opener)
				if err != nil {
					return
				}
				rel(i%9 == 0)
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			pool.evictExpired()
			pool.InvalidateUser(1)
			pool.InvalidateServer(10)
		}
	}()
	wg.Wait()
}
