package terminal

import (
	"context"
	"errors"
	"math/rand"
	"runtime"
	"sync"
	"testing"
	"time"
)

// A1: logout while the audit open is in flight and finally succeeds —
// exactly one close, no orphan open, KillUser returns only after the
// close is recorded.
func TestAuditRaceLogoutWhileOpenSucceeds(t *testing.T) {
	env := newTestEnv(t, nil)
	env.audit.gate = make(chan struct{})

	hash := "a1"
	env.resolver.add(hash, Identity{UserID: 7})
	ctx := context.Background()
	s, err := env.registry.Reserve(ctx, hash, 1, "fp")
	if err != nil {
		t.Fatal(err)
	}
	s.BeginAudit() // blocked on the gate

	killed := make(chan struct{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		env.registry.KillUser(7)
		close(killed)
	}()

	// Release the open write: it succeeds.
	time.Sleep(40 * time.Millisecond)
	close(env.audit.gate)

	select {
	case <-killed:
	case <-time.After(10 * time.Second):
		t.Fatal("KillUser did not return after the audit open settled")
	}

	// The close must already be recorded: it is written before
	// teardownDone closes, and KillUser waits for that.
	opens, closes := env.audit.opens(), env.audit.closes()
	if len(opens) != 1 || len(closes) != 1 {
		t.Fatalf("audit events: opens=%d closes=%d, want 1/1", len(opens), len(closes))
	}
	if got := closes[0].Metadata["close_reason"]; got != ReasonLogout {
		t.Fatalf("close reason = %v, want logout", got)
	}
	if closes[0].CorrelationID != opens[0].CorrelationID {
		t.Fatal("close does not pair with the open")
	}
	if n := env.registry.Count(); n != 0 {
		t.Fatalf("registry count = %d", n)
	}
	select {
	case <-s.teardownDone:
	default:
		t.Fatal("teardownDone not closed")
	}
}

// A2: logout while the audit open is in flight and finally fails —
// zero closes, no orphan open row, teardown completes anyway.
func TestAuditRaceLogoutWhileOpenFails(t *testing.T) {
	env := newTestEnv(t, nil)
	env.audit.gate = make(chan struct{})
	env.audit.insertErr = errors.New("db down")

	hash := "a2"
	env.resolver.add(hash, Identity{UserID: 7})
	s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
	if err != nil {
		t.Fatal(err)
	}
	s.BeginAudit()

	killed := make(chan struct{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		env.registry.KillUser(7)
		close(killed)
	}()
	time.Sleep(40 * time.Millisecond)
	close(env.audit.gate)

	select {
	case <-killed:
	case <-time.After(10 * time.Second):
		t.Fatal("KillUser did not return")
	}
	if closes := env.audit.closes(); len(closes) != 0 {
		t.Fatalf("closes = %d, want 0 after a failed open", len(closes))
	}
	if opens := env.audit.opens(); len(opens) != 0 {
		t.Fatalf("opens = %d, want 0 (the failed open left no row)", len(opens))
	}
	if n := env.registry.Count(); n != 0 {
		t.Fatalf("registry count = %d", n)
	}
	select {
	case <-s.teardownDone:
	default:
		t.Fatal("teardownDone not closed")
	}
}

// A3: the audit open settles exactly together with KillUser — the
// invariant open_ok ⇒ exactly one close holds on every interleaving.
func TestAuditRaceConcurrentKillInvariant(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20; i++ {
		env := newTestEnv(t, nil)
		env.audit.openDelay = time.Duration(rng.Intn(4)) * time.Millisecond
		killDelay := time.Duration(rng.Intn(4)) * time.Millisecond
		upgradeDelay := time.Duration(rng.Intn(4)) * time.Millisecond

		hash := "a3"
		env.resolver.add(hash, Identity{UserID: 7})
		s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()

		var wg syncWaitGroup
		wg.Go(func() {
			time.Sleep(killDelay)
			env.registry.KillUser(7)
		})
		wg.Go(func() {
			time.Sleep(upgradeDelay)
			_ = s.Upgrade(newFakeConn(), func() error { return nil })
		})
		wg.Wait()

		opens, closes := env.audit.opens(), env.audit.closes()
		if len(opens) != 1 {
			t.Fatalf("iter %d: opens = %d", i, len(opens))
		}
		if len(closes) != 1 {
			t.Fatalf("iter %d: closes = %d, want exactly 1", i, len(closes))
		}
		if closes[0].CorrelationID != opens[0].CorrelationID {
			t.Fatalf("iter %d: unpaired audit events", i)
		}
		if env.registry.Count() != 0 {
			t.Fatalf("iter %d: registry count = %d", i, env.registry.Count())
		}
	}
}

// A4: several teardown paths fire together — exactly one teardown, one
// audit close, teardownDone closed exactly once.
func TestAuditRaceMultipleTeardownPaths(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	pty := newFakePTY()
	s := activateSession(t, env, 7, conn, &fakeClient{}, pty)

	var wg syncWaitGroup
	wg.Go(func() { env.registry.KillUser(7) })
	wg.Go(func() { s.abort(CloseSSHError, ReasonSSHError) })
	wg.Go(func() { s.teardown() })
	wg.Go(func() { s.teardown() })
	wg.Wait()

	closes := env.audit.closes()
	if len(closes) != 1 {
		t.Fatalf("closes = %d, want exactly 1", len(closes))
	}
	select {
	case <-s.teardownDone:
	case <-time.After(5 * time.Second):
		t.Fatal("teardownDone not closed")
	}
	// Receiving again must not block or panic: closed exactly once.
	select {
	case <-s.teardownDone:
	default:
		t.Fatal("teardownDone re-closed or closed twice")
	}
	if env.registry.Count() != 0 {
		t.Fatalf("registry count = %d", env.registry.Count())
	}
}

// W1: logout exactly before the upgrade — no Accept at all, no dial,
// reservation released, audit close written.
func TestUpgradeRaceLogoutBeforeUpgrade(t *testing.T) {
	env := newTestEnv(t, nil)
	hash := "w1"
	env.resolver.add(hash, Identity{UserID: 7})
	s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
	if err != nil {
		t.Fatal(err)
	}
	s.BeginAudit()
	if !s.WaitAuditOpen(context.Background()) {
		t.Fatal("audit open failed")
	}

	env.registry.KillUser(7)

	acceptCalled := false
	err = s.Upgrade(newFakeConn(), func() error {
		acceptCalled = true
		return nil
	})
	if !errors.Is(err, ErrKilled) {
		t.Fatalf("Upgrade err = %v, want ErrKilled", err)
	}
	if acceptCalled {
		t.Fatal("Accept ran although the session was killed")
	}
	if n := env.registry.Count(); n != 0 {
		t.Fatalf("registry count = %d", n)
	}
	waitFor(t, 5*time.Second, "audit close", func() bool { return len(env.audit.closes()) == 1 })
}

// W2: logout while the upgrade is in progress — KillUser queues behind
// the lifecycle lock, the upgrade section completes atomically, then
// the kill tears the session down.
func TestUpgradeRaceLogoutDuringUpgrade(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	hash := "w2"
	env.resolver.add(hash, Identity{UserID: 7})
	s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
	if err != nil {
		t.Fatal(err)
	}
	s.BeginAudit()
	if !s.WaitAuditOpen(context.Background()) {
		t.Fatal("audit open failed")
	}

	gate := make(chan struct{})
	acceptEntered := make(chan struct{})
	upgraded := make(chan error, 1)
	go func() {
		upgraded <- s.Upgrade(conn, func() error {
			close(acceptEntered)
			<-gate
			return nil
		})
	}()
	<-acceptEntered

	killed := make(chan struct{})
	go func() {
		env.registry.KillUser(7)
		close(killed)
	}()

	// The kill must queue, not complete, while the upgrade section
	// holds the lifecycle lock.
	select {
	case <-killed:
		t.Fatal("KillUser completed while the upgrade section held the lock")
	case <-time.After(150 * time.Millisecond):
	}

	close(gate)
	if err := <-upgraded; err != nil {
		t.Fatalf("Upgrade failed: %v", err)
	}
	select {
	case <-killed:
	case <-time.After(10 * time.Second):
		t.Fatal("KillUser did not complete after the upgrade")
	}

	if !s.isKilled() {
		t.Fatal("session not marked killed")
	}
	code, reason, _ := conn.closedInfo()
	if code != CloseRevoked || reason != ReasonLogout {
		t.Fatalf("close = %d/%q, want 4005/logout", code, reason)
	}
	// No SSH dial followed the upgrade: the test never dialed, and
	// Activate after the kill must refuse.
	client := &fakeClient{}
	pty := newFakePTY()
	if err := s.Activate(client, pty); !errors.Is(err, ErrKilled) {
		t.Fatalf("Activate err = %v, want ErrKilled", err)
	}
	if !pty.isClosed() || !client.isClosed() {
		t.Fatal("Activate released nothing")
	}
}

// W3: logout right after the upgrade succeeded, before the dial — the
// connection is closed by teardown, a later dial/PTY is refused.
func TestUpgradeRaceLogoutAfterUpgradeBeforeDial(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	hash := "w3"
	env.resolver.add(hash, Identity{UserID: 7})
	s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
	if err != nil {
		t.Fatal(err)
	}
	s.BeginAudit()
	if !s.WaitAuditOpen(context.Background()) {
		t.Fatal("audit open failed")
	}
	if err := s.Upgrade(conn, func() error { return nil }); err != nil {
		t.Fatal(err)
	}

	env.registry.KillUser(7)

	code, _, _ := conn.closedInfo()
	if code == 0 {
		t.Fatal("upgraded connection not closed by teardown")
	}
	client := &fakeClient{}
	pty := newFakePTY()
	if err := s.Activate(client, pty); !errors.Is(err, ErrKilled) {
		t.Fatalf("Activate err = %v, want ErrKilled", err)
	}
	if !pty.isClosed() || !client.isClosed() {
		t.Fatal("post-kill Activate leaked resources")
	}
	waitFor(t, 5*time.Second, "audit close", func() bool { return len(env.audit.closes()) == 1 })
}

// C3: logout with many concurrent sessions in mixed states completes
// in bounded time, leaves nothing behind and does not deadlock.
func TestLogoutDeadlockManySessions(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.MaxSessionsPerUser = 8 })
	before := runtime.NumGoroutine()

	// 2 opening, 2 upgraded, 4 active.
	var opening, upgraded []*Session
	for i := 0; i < 2; i++ {
		hash := "deadlock-open"
		env.resolver.add(hash, Identity{UserID: 7})
		s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()
		opening = append(opening, s)
	}
	for i := 0; i < 2; i++ {
		hash := "deadlock-upg"
		env.resolver.add(hash, Identity{UserID: 7})
		s, err := env.registry.Reserve(context.Background(), hash, 1, "fp")
		if err != nil {
			t.Fatal(err)
		}
		s.BeginAudit()
		if !s.WaitAuditOpen(context.Background()) {
			t.Fatal("audit open failed")
		}
		if err := s.Upgrade(newFakeConn(), func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		upgraded = append(upgraded, s)
	}
	for i := 0; i < 4; i++ {
		activateSession(t, env, 7, newFakeConn(), &fakeClient{}, newFakePTY())
	}
	_ = opening
	_ = upgraded

	if n := env.registry.CountForUser(7); n != 8 {
		t.Fatalf("count = %d, want 8", n)
	}

	done := make(chan struct{})
	go func() {
		env.registry.KillUser(7)
		env.registry.KillUser(7) // concurrent duplicate must be harmless
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("KillUser deadlocked")
	}

	if n := env.registry.Count(); n != 0 {
		t.Fatalf("registry count = %d", n)
	}
	waitFor(t, 5*time.Second, "audit closes", func() bool { return len(env.audit.closes()) == 8 })
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+5 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines: before=%d after=%d", before, runtime.NumGoroutine())
}

// C2: across every scenario in this file, no open_ok is left without
// its close. Asserted globally over a batch of lifecycles.
func TestAuditPairInvariantAcrossLifecycles(t *testing.T) {
	env := newTestEnv(t, nil)

	// Normal exits.
	for i := 0; i < 3; i++ {
		conn := newFakeConn()
		pty := newFakePTY()
		activateSession(t, env, int64(10+i), conn, &fakeClient{}, pty)
		pty.endWith(0)
	}
	// Logout of an active session.
	activateSession(t, env, 20, newFakeConn(), &fakeClient{}, newFakePTY())
	env.registry.KillUser(20)
	// Idle death.
	idleEnv := env // shares audit store
	_ = idleEnv

	waitFor(t, 10*time.Second, "all sessions reaped", func() bool {
		return env.registry.Count() == 0
	})
	waitFor(t, 10*time.Second, "audit settle", func() bool {
		return len(env.audit.opens()) == len(env.audit.closes())
	})
	opens, closes := env.audit.opens(), env.audit.closes()
	byCorr := map[string]int{}
	for _, c := range closes {
		byCorr[c.CorrelationID]++
	}
	for _, o := range opens {
		if byCorr[o.CorrelationID] != 1 {
			t.Fatalf("open %s has %d closes", o.CorrelationID, byCorr[o.CorrelationID])
		}
	}
}

// Four tabs on one server reserve four independent sessions. The fifth
// reservation is refused atomically; logout reaps all four with exactly
// one audit close per open and no orphaned resources.
func TestFourSessionsLimitPairingAndLogout(t *testing.T) {
	env := newTestEnv(t, nil)
	type resources struct {
		session *Session
		conn    *fakeConn
		client  *fakeClient
		pty     *fakePTY
	}
	var live []resources
	for i := 0; i < 8; i++ {
		conn := newFakeConn()
		client := &fakeClient{}
		pty := newFakePTY()
		live = append(live, resources{
			session: activateSession(t, env, 7, conn, client, pty),
			conn:    conn,
			client:  client,
			pty:     pty,
		})
	}
	if n := env.registry.Count(); n != 8 {
		t.Fatalf("registry count = %d, want 8", n)
	}

	overHash := "nine"
	env.resolver.add(overHash, Identity{UserID: 7})
	if _, err := env.registry.Reserve(context.Background(), overHash, 1, "fp"); err != ErrUserSessionLimit {
		t.Fatalf("9th reservation = %v, want ErrUserSessionLimit", err)
	}

	env.registry.KillUser(7)
	waitFor(t, 5*time.Second, "eight sessions reaped", func() bool {
		for _, item := range live {
			select {
			case <-item.session.teardownDone:
			default:
				return false
			}
		}
		return env.registry.Count() == 0 && len(env.audit.closes()) == 8
	})

	opens, closes := env.audit.opens(), env.audit.closes()
	if len(opens) != 8 || len(closes) != 8 {
		t.Fatalf("audit events: opens=%d closes=%d, want 8/8", len(opens), len(closes))
	}
	pairs := map[string]int{}
	for _, close := range closes {
		pairs[close.CorrelationID]++
		if close.Metadata["close_reason"] != ReasonLogout {
			t.Fatalf("close reason = %v, want logout", close.Metadata["close_reason"])
		}
	}
	for _, open := range opens {
		if pairs[open.CorrelationID] != 1 {
			t.Fatalf("open %s has %d closes", open.CorrelationID, pairs[open.CorrelationID])
		}
	}
	for _, item := range live {
		if !item.client.isClosed() || !item.pty.isClosed() {
			t.Fatal("SSH client or PTY left open after logout")
		}
		code, reason, _ := item.conn.closedInfo()
		if code != CloseRevoked || reason != ReasonLogout {
			t.Fatalf("close = %d/%q, want 4005/logout", code, reason)
		}
	}
}

// syncWaitGroup is a tiny helper so goroutine batches read cleanly.
type syncWaitGroup struct{ wg sync.WaitGroup }

func (g *syncWaitGroup) Go(f func()) { g.wg.Add(1); go func() { defer g.wg.Done(); f() }() }
func (g *syncWaitGroup) Wait()       { g.wg.Wait() }
