package notifications

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestHubPublishScopeIsolation(t *testing.T) {
	hub := NewHub(HubOptions{MaxPerUser: 4, BufSize: 8})
	defer hub.Close()

	srv1 := int64(101)
	srv2 := int64(202)

	allSub, err := hub.Subscribe(1, nil)
	if err != nil {
		t.Fatalf("Subscribe unrestricted: %v", err)
	}
	defer allSub.Unsubscribe()

	restrictedScope := ScopeIDs{ServerIDs: []int64{srv1}}
	resSub, err := hub.Subscribe(2, restrictedScope.Allows)
	if err != nil {
		t.Fatalf("Subscribe restricted: %v", err)
	}
	defer resSub.Unsubscribe()

	nAllowed := Notification{ID: 1, Kind: KindAlertFiring, Severity: SeverityCritical, Title: "srv1", ServerID: &srv1}
	nDenied := Notification{ID: 2, Kind: KindAlertFiring, Severity: SeverityCritical, Title: "srv2", ServerID: &srv2}

	hub.Publish(nDenied)
	hub.Publish(nAllowed)

	// Unrestricted receives both in order.
	got1 := <-allSub.Events()
	got2 := <-allSub.Events()
	if got1.ID != 2 || got2.ID != 1 {
		t.Fatalf("unrestricted received IDs [%d, %d], want [2, 1]", got1.ID, got2.ID)
	}

	// Restricted receives only nAllowed.
	gotRes := <-resSub.Events()
	if gotRes.ID != 1 {
		t.Fatalf("restricted received ID %d, want 1", gotRes.ID)
	}
	select {
	case extra := <-resSub.Events():
		t.Fatalf("restricted received unexpected extra notification: %+v", extra)
	default:
	}
}

func TestHubSlowConsumerNeverBlocksPublish(t *testing.T) {
	hub := NewHub(HubOptions{MaxPerUser: 4, BufSize: 2})
	defer hub.Close()

	slowSub, err := hub.Subscribe(1, nil)
	if err != nil {
		t.Fatalf("Subscribe slow: %v", err)
	}
	defer slowSub.Unsubscribe()

	fastSub, err := hub.Subscribe(2, nil)
	if err != nil {
		t.Fatalf("Subscribe fast: %v", err)
	}
	defer fastSub.Unsubscribe()

	// Publish 10 events without reading from slowSub (buffer size 2).
	for i := int64(1); i <= 10; i++ {
		hub.Publish(Notification{ID: i, Kind: KindSystemInfo, Severity: SeverityInfo, Title: "burst"})
		// Drain fastSub concurrently/immediately.
		got := <-fastSub.Events()
		if got.ID != i {
			t.Fatalf("fastSub got %d, want %d", got.ID, i)
		}
	}

	// slowSub holds first 2 buffered events; remaining were dropped cleanly.
	if len(slowSub.Events()) != 2 {
		t.Fatalf("slowSub buffered = %d, want 2", len(slowSub.Events()))
	}
}

func TestHubMaxConnectionsPerUserAndUnsubscribe(t *testing.T) {
	hub := NewHub(HubOptions{MaxPerUser: 2, BufSize: 4})
	defer hub.Close()

	s1, err := hub.Subscribe(42, nil)
	if err != nil {
		t.Fatalf("Subscribe 1: %v", err)
	}
	s2, err := hub.Subscribe(42, nil)
	if err != nil {
		t.Fatalf("Subscribe 2: %v", err)
	}
	if _, err := hub.Subscribe(42, nil); !errors.Is(err, ErrTooManyConnections) {
		t.Fatalf("Subscribe 3 err = %v, want ErrTooManyConnections", err)
	}

	// Different user still succeeds.
	other, err := hub.Subscribe(99, nil)
	if err != nil {
		t.Fatalf("Subscribe other user: %v", err)
	}
	defer other.Unsubscribe()

	// Unsubscribe is idempotent and frees slot.
	s1.Unsubscribe()
	s1.Unsubscribe()

	s3, err := hub.Subscribe(42, nil)
	if err != nil {
		t.Fatalf("Subscribe after Unsubscribe: %v", err)
	}
	s2.Unsubscribe()
	s3.Unsubscribe()
}

func TestHubCloseIsIdempotentAndUnblocksSubscribers(t *testing.T) {
	hub := NewHub(HubOptions{})
	sub, err := hub.Subscribe(1, nil)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	hub.Close()
	hub.Close() // idempotent

	if _, ok := <-sub.Events(); ok {
		t.Fatal("expected subscriber channel to be closed on Hub.Close")
	}
	if _, err := hub.Subscribe(1, nil); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("Subscribe after Close err = %v, want ErrHubClosed", err)
	}
	// Publish after Close is a safe no-op.
	hub.Publish(Notification{ID: 99, Kind: KindSystemInfo, Severity: SeverityInfo, Title: "ignored"})

	// Nil hub & nil subscription safety.
	var nilHub *Hub
	if _, err := nilHub.Subscribe(1, nil); !errors.Is(err, ErrHubClosed) {
		t.Fatalf("nil Hub Subscribe err = %v, want ErrHubClosed", err)
	}
	nilHub.Publish(Notification{ID: 1})
	nilHub.Close()
	var nilSub *Subscription
	nilSub.Unsubscribe()
}

func TestHubConcurrentPublishSubscribeUnsubscribeClose(t *testing.T) {
	hub := NewHub(HubOptions{MaxPerUser: 16, BufSize: 4})
	var wg sync.WaitGroup

	// Publishers
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func(base int64) {
			defer wg.Done()
			for i := int64(0); i < 50; i++ {
				hub.Publish(Notification{
					ID:       base*100 + i,
					Kind:     KindSystemInfo,
					Severity: SeverityInfo,
					Title:    "concurrent",
				})
			}
		}(int64(p + 1))
	}

	// Subscribers attaching, reading, and detaching concurrently.
	for u := 0; u < 6; u++ {
		wg.Add(1)
		go func(uid int64) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				sub, err := hub.Subscribe(uid, func(n Notification) bool { return n.ID%2 == 0 })
				if err != nil {
					return
				}
				select {
				case <-sub.Events():
				default:
				}
				sub.Unsubscribe()
			}
		}(int64(u + 1))
	}

	// Close midway while publishers and subscribers are active.
	wg.Add(1)
	go func() {
		defer wg.Done()
		hub.Close()
	}()

	wg.Wait()
}

func TestHubKillUserSessionAndDynamicScope(t *testing.T) {
	hub := NewHub(HubOptions{MaxPerUser: 8, BufSize: 4})
	defer hub.Close()

	var u1s1Cancelled, u1s2Cancelled, u2s1Cancelled atomic.Bool
	_, cancel1 := context.WithCancel(context.Background())
	_, cancel2 := context.WithCancel(context.Background())
	_, cancel3 := context.WithCancel(context.Background())

	sub1, err := hub.SubscribeWithSession(1, "sess-1a", func() {
		cancel1()
		u1s1Cancelled.Store(true)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := hub.SubscribeWithSession(1, "sess-1b", func() {
		cancel2()
		u1s2Cancelled.Store(true)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv1 := int64(10)
	srv2 := int64(20)
	sub3, err := hub.SubscribeWithSession(2, "sess-2a", func() {
		cancel3()
		u2s1Cancelled.Store(true)
	}, ScopeIDs{ServerIDs: []int64{srv1}}.Allows)
	if err != nil {
		t.Fatal(err)
	}
	defer sub3.Unsubscribe()

	// KillSession disconnects only sess-1a.
	if n := hub.KillSession("sess-1a"); n != 1 {
		t.Fatalf("KillSession(sess-1a) = %d, want 1", n)
	}
	if _, open := <-sub1.Events(); open || !u1s1Cancelled.Load() {
		t.Fatalf("sub1 expected closed+cancelled, open=%v cancelled=%v", open, u1s1Cancelled.Load())
	}
	if u1s2Cancelled.Load() || u2s1Cancelled.Load() {
		t.Fatal("KillSession must not affect other sessions")
	}

	// KillUser disconnects remaining streams for user 1 only.
	if n := hub.KillUser(1); n != 1 {
		t.Fatalf("KillUser(1) = %d, want 1", n)
	}
	if _, open := <-sub2.Events(); open || !u1s2Cancelled.Load() {
		t.Fatalf("sub2 expected closed+cancelled, open=%v cancelled=%v", open, u1s2Cancelled.Load())
	}
	if u2s1Cancelled.Load() {
		t.Fatal("KillUser(1) must not affect user 2")
	}

	// SetAllow dynamically updates scope filter on live subscriber.
	sub3.SetAllow(ScopeIDs{ServerIDs: []int64{srv2}}.Allows)
	hub.Publish(Notification{ID: 1, ServerID: &srv1})
	hub.Publish(Notification{ID: 2, ServerID: &srv2})
	got := <-sub3.Events()
	if got.ID != 2 {
		t.Fatalf("SetAllow expected notification 2 only, got %d", got.ID)
	}
}
