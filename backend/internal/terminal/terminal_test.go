package terminal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestReserveLimits checks the three reservation bounds atomically.
func TestReserveLimits(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	// Per-user limit: 8.
	for i := 0; i < 8; i++ {
		hash := fmtHash(i)
		env.resolver.add(hash, Identity{UserID: 1})
		if _, err := env.registry.Reserve(ctx, hash, 1, "fp"); err != nil {
			t.Fatalf("reserve %d: %v", i, err)
		}
	}
	hash := fmtHash(99)
	env.resolver.add(hash, Identity{UserID: 1})
	if _, err := env.registry.Reserve(ctx, hash, 1, "fp"); err != ErrUserSessionLimit {
		t.Fatalf("per-user limit: %v, want ErrUserSessionLimit", err)
	}

	// Per-server limit: 8 across distinct users.
	for i := 0; i < 8; i++ {
		hash := fmtHash(1000 + i)
		env.resolver.add(hash, Identity{UserID: int64(100 + i)})
		if _, err := env.registry.Reserve(ctx, hash, 2, "fp"); err != nil {
			t.Fatalf("server reserve %d: %v", i, err)
		}
	}
	hash = fmtHash(1099)
	env.resolver.add(hash, Identity{UserID: 999})
	if _, err := env.registry.Reserve(ctx, hash, 2, "fp"); err != ErrServerSessionLimit {
		t.Fatalf("per-server limit: %v, want ErrServerSessionLimit", err)
	}

	// Global limit: 32 total (8 + 8 used so far; add 16 more on fresh
	// servers to stay under the per-server bound).
	for i := 0; i < 16; i++ {
		hash := fmt.Sprintf("hash-g%d", i)
		env.resolver.add(hash, Identity{UserID: int64(200 + i)})
		if _, err := env.registry.Reserve(ctx, hash, int64(10+i), "fp"); err != nil {
			t.Fatalf("global reserve %d: %v", i, err)
		}
	}
	hash = "hash-over"
	env.resolver.add(hash, Identity{UserID: 888})
	if _, err := env.registry.Reserve(ctx, hash, 4, "fp"); err != ErrGlobalSessionLimit {
		t.Fatalf("global limit: %v, want ErrGlobalSessionLimit", err)
	}
	if n := env.registry.Count(); n != 32 {
		t.Fatalf("count = %d, want 32", n)
	}
}

func fmtHash(i int) string { return fmt.Sprintf("hash-%d", i) }

// TestReserveRejectsInvalidatedSession (C4): after the auth session is
// invalidated (hash removed), reservation is denied; a fresh login hash
// still works.
func TestReserveRejectsInvalidatedSession(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	env.resolver.add("live", Identity{UserID: 7})
	if _, err := env.registry.Reserve(ctx, "live", 1, "fp"); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	env.resolver.invalidate("live")
	if _, err := env.registry.Reserve(ctx, "live", 1, "fp"); err == nil {
		t.Fatal("reservation accepted after invalidation")
	}

	// A re-login issues a new hash.
	env.resolver.add("fresh", Identity{UserID: 7})
	if _, err := env.registry.Reserve(ctx, "fresh", 1, "fp"); err != nil {
		t.Fatalf("fresh login rejected: %v", err)
	}
}

// TestNormalLifecycleOrdering: data → exit → closed, then the close
// frame and the audit pair.
func TestNormalLifecycleOrdering(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	pty := newFakePTY()
	client := &fakeClient{}
	s := activateSession(t, env, 7, conn, client, pty)

	pty.emit("abc")
	pty.endWith(0)

	waitFor(t, 5*time.Second, "lifecycle end", func() bool {
		_, _, closes := conn.closedInfo()
		return closes > 0 && env.registry.Count() == 0
	})

	code, reason, _ := conn.closedInfo()
	if code != CloseNormalExit || reason != ReasonNormalExit {
		t.Fatalf("close = %d/%q, want 4000/exit", code, reason)
	}
	writes := conn.written()
	if len(writes) != 3 {
		t.Fatalf("writes = %d (%v), want 3", len(writes), writes)
	}
	if !writes[0].binary || writes[0].data != "abc" {
		t.Fatalf("first write = %+v, want binary abc", writes[0])
	}
	var exit exitFrame
	if writes[1].binary || json.Unmarshal([]byte(writes[1].data), &exit) != nil ||
		exit.Type != "exit" || exit.Status != 0 {
		t.Fatalf("second write = %+v, want exit status 0", writes[1])
	}
	var closed closedFrame
	if writes[2].binary || json.Unmarshal([]byte(writes[2].data), &closed) != nil ||
		closed.Type != "closed" {
		t.Fatalf("third write = %+v, want closed", writes[2])
	}

	// Audit pair: exactly one open, exactly one close with reason exit.
	waitFor(t, 5*time.Second, "audit close", func() bool { return len(env.audit.closes()) == 1 })
	if n := len(env.audit.opens()); n != 1 {
		t.Fatalf("audit opens = %d, want 1", n)
	}
	if reason := env.audit.closes()[0].Metadata["close_reason"]; reason != ReasonNormalExit {
		t.Fatalf("audit close reason = %v, want exit", reason)
	}
	if !client.isClosed() || !pty.isClosed() {
		t.Fatal("resources not released after normal exit")
	}
	select {
	case <-s.teardownDone:
	default:
		t.Fatal("teardownDone not closed")
	}
}

// TestIdleTimeoutInputOnlyReset: remote output, resize and ping never
// reset the idle timer; only input does.
func TestIdleTimeoutInputOnlyReset(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.IdleTimeout = 150 * time.Millisecond })
	conn := newFakeConn()
	pty := newFakePTY()
	activateSession(t, env, 7, conn, &fakeClient{}, pty)

	// Remote output at 50ms and 100ms must not keep the session alive.
	time.Sleep(50 * time.Millisecond)
	pty.emit("out1")
	time.Sleep(50 * time.Millisecond)
	conn.send(`{"type":"resize","cols":100,"rows":30}`)
	conn.send(`{"type":"ping"}`)
	pty.emit("out2")

	waitFor(t, 5*time.Second, "idle close", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseIdleTimeout
	})
	if _, reason, _ := conn.closedInfo(); reason != ReasonIdleTimeout {
		t.Fatalf("close reason = %q", reason)
	}
	waitFor(t, 5*time.Second, "audit close", func() bool { return len(env.audit.closes()) == 1 })
	if reason := env.audit.closes()[0].Metadata["close_reason"]; reason != ReasonIdleTimeout {
		t.Fatalf("audit close reason = %v", reason)
	}
}

// TestInputKeepsSessionAlive: input resets the idle timer.
func TestInputKeepsSessionAlive(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.IdleTimeout = 200 * time.Millisecond })
	conn := newFakeConn()
	pty := newFakePTY()
	activateSession(t, env, 7, conn, &fakeClient{}, pty)

	stop := make(chan struct{})
	go func() {
		tick := time.NewTicker(60 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				conn.send(`{"type":"input","data":"x"}`)
			}
		}
	}()
	time.Sleep(600 * time.Millisecond)
	if _, _, closes := conn.closedInfo(); closes != 0 {
		t.Fatal("session closed despite ongoing input")
	}
	close(stop)
	waitFor(t, 5*time.Second, "idle close after input stops", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseIdleTimeout
	})
}

// TestLifetimeExceeded.
func TestLifetimeExceeded(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.SessionLifetime = 150 * time.Millisecond })
	conn := newFakeConn()
	pty := newFakePTY()
	activateSession(t, env, 7, conn, &fakeClient{}, pty)

	waitFor(t, 5*time.Second, "lifetime close", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseLifetimeExceeded
	})
	if _, reason, _ := conn.closedInfo(); reason != ReasonLifetimeExceeded {
		t.Fatalf("close reason = %q", reason)
	}
}

// TestRevalidationDenialClosesSession: permission revoked → 4005.
func TestRevalidationDenialClosesSession(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.RevalidationInterval = 40 * time.Millisecond })
	conn := newFakeConn()
	pty := newFakePTY()
	s := activateSession(t, env, 7, conn, &fakeClient{}, pty)
	env.revalidator.deny(RevocationPermission)

	waitFor(t, 5*time.Second, "revocation close", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseRevoked
	})
	if _, reason, _ := conn.closedInfo(); reason != string(RevocationPermission) {
		t.Fatalf("close reason = %q", reason)
	}
	select {
	case <-s.teardownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("teardown not complete")
	}
}

// TestRevalidationFailClosed: an error from the revalidator is a denial.
func TestRevalidationFailClosed(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.RevalidationInterval = 40 * time.Millisecond })
	conn := newFakeConn()
	activateSession(t, env, 7, conn, &fakeClient{}, newFakePTY())
	env.revalidator.fail(io.ErrUnexpectedEOF)

	waitFor(t, 5*time.Second, "fail-closed revocation", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseRevoked
	})
}

// TestKeepaliveMissesCloseSession: 3 misses → ssh_error.
func TestKeepaliveMissesCloseSession(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) {
		l.SSHKeepaliveInterval = 40 * time.Millisecond
	})
	conn := newFakeConn()
	client := &fakeClient{keepaliveErr: io.ErrUnexpectedEOF}
	activateSession(t, env, 7, conn, client, newFakePTY())

	waitFor(t, 5*time.Second, "ssh_error close", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseSSHError
	})
	if _, reason, _ := conn.closedInfo(); reason != ReasonSSHError {
		t.Fatalf("close reason = %q", reason)
	}
}

// TestKeepaliveRecovery: a successful probe resets the miss counter.
func TestKeepaliveRecovery(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) {
		l.SSHKeepaliveInterval = 40 * time.Millisecond
	})
	conn := newFakeConn()
	client := &fakeClient{}
	s := activateSession(t, env, 7, conn, client, newFakePTY())

	time.Sleep(200 * time.Millisecond)
	if _, _, closes := conn.closedInfo(); closes != 0 {
		t.Fatalf("healthy keepalives closed the session")
	}
	if client.keepaliveCount() < 3 {
		t.Fatalf("keepalives = %d, want >= 3", client.keepaliveCount())
	}
	s.cancel()
}

// TestPingMissesCloseSession: 2 misses → client_unresponsive.
func TestPingMissesCloseSession(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.WSPingInterval = 40 * time.Millisecond })
	conn := newFakeConn()
	conn.pingErr = io.ErrUnexpectedEOF
	activateSession(t, env, 7, conn, &fakeClient{}, newFakePTY())

	waitFor(t, 5*time.Second, "unresponsive close", func() bool {
		code, _, closes := conn.closedInfo()
		return closes > 0 && code == CloseNormalExit
	})
	if _, reason, _ := conn.closedInfo(); reason != ReasonClientUnresponsive {
		t.Fatalf("close reason = %q", reason)
	}
}

// TestInputDispatch: input reaches the PTY, resize is forwarded, ping
// is answered with pong, unknown types are ignored.
func TestInputDispatch(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	pty := newFakePTY()
	s := activateSession(t, env, 7, conn, &fakeClient{}, pty)

	conn.send(`{"type":"input","data":"ls\n"}`)
	conn.send(`{"type":"resize","cols":120,"rows":40}`)
	conn.send(`{"type":"ping"}`)
	conn.send(`{"type":"future-type","x":1}`)

	waitFor(t, 5*time.Second, "input written", func() bool {
		pty.mu.Lock()
		defer pty.mu.Unlock()
		return len(pty.writes) >= 1
	})
	pty.mu.Lock()
	written := append([]string(nil), pty.writes...)
	resizes := append([][2]int(nil), pty.resizes...)
	pty.mu.Unlock()
	if len(written) != 1 || written[0] != "ls\n" {
		t.Fatalf("pty writes = %v", written)
	}
	if len(resizes) != 1 || resizes[0] != [2]int{120, 40} {
		t.Fatalf("resizes = %v", resizes)
	}
	waitFor(t, 5*time.Second, "pong", func() bool {
		for _, w := range conn.written() {
			if !w.binary && w.data == `{"type":"pong"}` {
				return true
			}
		}
		return false
	})

	// Remote output still flows.
	pty.emit("pong output")
	waitFor(t, 5*time.Second, "output write", func() bool {
		for _, w := range conn.written() {
			if w.binary && w.data == "pong output" {
				return true
			}
		}
		return false
	})
	s.cancel()
}

// TestProtocolViolations: binary client frames and oversized input end
// the session.
func TestProtocolViolations(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.ReadLimit = 64 })
	conn := newFakeConn()
	activateSession(t, env, 7, conn, &fakeClient{}, newFakePTY())

	// Binary frame from the client.
	conn.readCh <- fakeRead{data: []byte("raw"), binary: true}
	waitFor(t, 5*time.Second, "protocol violation close", func() bool {
		_, reason, closes := conn.closedInfo()
		return closes > 0 && reason == ReasonProtocolViolation
	})
}

// TestOversizedInputClosed.
func TestOversizedInputClosed(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.ReadLimit = 64 })
	conn := newFakeConn()
	activateSession(t, env, 7, conn, &fakeClient{}, newFakePTY())

	big := `{"type":"input","data":"` + string(make([]byte, 200)) + `"}`
	conn.send(big)
	waitFor(t, 5*time.Second, "oversize close", func() bool {
		_, reason, closes := conn.closedInfo()
		return closes > 0 && reason == ReasonProtocolViolation
	})
}

// TestOutputQueueBackpressureAndOrdering.
func TestOutputQueueBackpressureAndOrdering(t *testing.T) {
	env := newTestEnv(t, func(l *Limits) { l.OutputQueueLimit = 200 })
	conn := newFakeConn()
	conn.writeGate = make(chan struct{})
	pty := newFakePTY()
	activateSession(t, env, 7, conn, &fakeClient{}, pty)

	pty.emit("a150") // 4 bytes: dequeued immediately; the writer blocks on the gate
	// Give the writer time to reach the gated Write: nothing is recorded.
	time.Sleep(100 * time.Millisecond)
	if got := len(conn.written()); got != 0 {
		t.Fatalf("writes = %d before gate release, want 0", got)
	}

	// Fill the queue beyond its limit; the reader (the producer's
	// downstream) must stall: with the writer gated, only two payloads
	// can ever be consumed (4-byte warmup + 150 bytes), the rest cannot
	// fit in the 200-byte queue.
	const total = 10
	sent := make(chan int, 1)
	go func() {
		payload := make([]byte, 150)
		n := 0
		for i := 0; i < total; i++ {
			pty.out <- payload
			n++
		}
		sent <- n
	}()
	select {
	case n := <-sent:
		t.Fatalf("reader consumed %d payloads despite a full queue", n)
	case <-time.After(250 * time.Millisecond):
	}

	// Release the writer: the queue drains and the producer unblocks.
	close(conn.writeGate)
	select {
	case n := <-sent:
		if n != total {
			t.Fatalf("sent = %d, want %d", n, total)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("producer stayed blocked after drain")
	}

	// EOF + exit status: ordering data → exit → closed holds.
	pty.endWith(0)
	waitFor(t, 5*time.Second, "lifecycle end", func() bool {
		_, _, closes := conn.closedInfo()
		return closes > 0
	})
	writes := conn.written()
	if len(writes) != 13 { // 1 warmup + 10 payloads + exit + closed
		t.Fatalf("writes = %d, want 13", len(writes))
	}
	if writes[11].binary || writes[12].binary {
		t.Fatalf("control frames must be text: %+v %+v", writes[11], writes[12])
	}
	var exit exitFrame
	if json.Unmarshal([]byte(writes[11].data), &exit) != nil || exit.Type != "exit" {
		t.Fatalf("12th write = %+v, want exit", writes[11])
	}
	var closed closedFrame
	if json.Unmarshal([]byte(writes[12].data), &closed) != nil || closed.Type != "closed" {
		t.Fatalf("13th write = %+v, want closed", writes[12])
	}
}

// TestQueueSemantics covers enqueue/dequeue/closeSend directly.
func TestQueueSemantics(t *testing.T) {
	q := newOutputQueue(100)
	if !q.enqueue(frame{data: []byte("x")}) {
		t.Fatal("enqueue failed")
	}
	f, ok := q.dequeue()
	if !ok || string(f.data) != "x" {
		t.Fatalf("dequeue = %v %v", f, ok)
	}
	// Oversized frame never fits: blocks until close, then reports false.
	blocked := make(chan bool, 1)
	go func() {
		blocked <- q.enqueue(frame{data: make([]byte, 200)})
	}()
	select {
	case v := <-blocked:
		t.Fatalf("oversized enqueue returned %v", v)
	case <-time.After(100 * time.Millisecond):
	}
	q.closeSend()
	if v := <-blocked; v {
		t.Fatal("oversized enqueue succeeded after close")
	}
	// Drained queue reports done.
	if _, ok := q.dequeue(); ok {
		t.Fatal("dequeue succeeded after close and drain")
	}
	if q.enqueue(frame{data: []byte("y")}) {
		t.Fatal("enqueue succeeded after close")
	}
}

// TestDialFailureBeforeActivate: FailBeforeActivate writes the error
// frame, closes with the given code and releases the reservation.
func TestDialFailureBeforeActivate(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	hash := "dial-fail"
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
	s.FailBeforeActivate(CloseSSHError, ReasonConnectFailed, "ssh_connect_failed")

	waitFor(t, 5*time.Second, "close + audit", func() bool {
		return len(env.audit.closes()) == 1 && env.registry.Count() == 0
	})
	if code, reason, _ := conn.closedInfo(); code != CloseSSHError || reason != ReasonConnectFailed {
		t.Fatalf("close = %d/%q", code, reason)
	}
	writes := conn.written()
	if len(writes) != 1 || writes[0].binary || writes[0].data != `{"type":"error","message":"ssh_connect_failed"}` {
		t.Fatalf("writes = %v", writes)
	}
	if reason := env.audit.closes()[0].Metadata["close_reason"]; reason != ReasonConnectFailed {
		t.Fatalf("audit close reason = %v", reason)
	}
}

// TestKillUserReapsActiveSession (C1 core): KillUser returns only after
// everything is closed and the audit bookkeeping is final.
func TestKillUserReapsActiveSession(t *testing.T) {
	env := newTestEnv(t, nil)
	conn := newFakeConn()
	pty := newFakePTY()
	client := &fakeClient{}
	activateSession(t, env, 7, conn, client, pty)

	start := time.Now()
	env.registry.KillUser(7)
	elapsed := time.Since(start)

	if elapsed > 5*time.Second {
		t.Fatalf("KillUser took %v", elapsed)
	}
	code, reason, _ := conn.closedInfo()
	if code != CloseRevoked || reason != ReasonLogout {
		t.Fatalf("close = %d/%q, want 4005/logout", code, reason)
	}
	if !pty.isClosed() || !client.isClosed() {
		t.Fatal("resources not released by logout")
	}
	if n := env.registry.Count(); n != 0 {
		t.Fatalf("registry count = %d", n)
	}
	waitFor(t, 5*time.Second, "audit close", func() bool { return len(env.audit.closes()) == 1 })
	if reason := env.audit.closes()[0].Metadata["close_reason"]; reason != ReasonLogout {
		t.Fatalf("audit close reason = %v", reason)
	}
}

// TestKillAllShutdown: close code 4009 for every session.
func TestKillAllShutdown(t *testing.T) {
	env := newTestEnv(t, nil)
	for i := 0; i < 3; i++ {
		activateSession(t, env, int64(7+i), newFakeConn(), &fakeClient{}, newFakePTY())
	}
	env.registry.KillAll()
	if n := env.registry.Count(); n != 0 {
		t.Fatalf("registry count = %d", n)
	}
	for _, c := range env.audit.closes() {
		if c.Metadata["close_reason"] != ReasonServerShutdown {
			t.Fatalf("close reason = %v", c.Metadata["close_reason"])
		}
	}
}

// TestNoGoroutineLeakAfterLifecycle: a full lifecycle returns goroutines
// to the baseline.
func TestNoGoroutineLeakAfterLifecycle(t *testing.T) {
	env := newTestEnv(t, nil)
	before := runtime.NumGoroutine()
	for i := 0; i < 4; i++ {
		conn := newFakeConn()
		pty := newFakePTY()
		activateSession(t, env, 7, conn, &fakeClient{}, pty)
		pty.endWith(0)
	}
	waitFor(t, 5*time.Second, "registry empty", func() bool { return env.registry.Count() == 0 })
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+5 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines: before=%d after=%d", before, runtime.NumGoroutine())
}

type fakeActivityRecorder struct {
	mu     sync.Mutex
	hashes []string
}

func (f *fakeActivityRecorder) TouchSessionActivityByHash(_ context.Context, tokenHash string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hashes = append(f.hashes, tokenHash)
}

func (f *fakeActivityRecorder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.hashes)
}

// TestSessionActivityRecorderAndSessionKill verifies that WebSSH input and
// resize record auth activity (throttled), ping does not, and KillSession/
// KillOtherSessions target only the matching auth sessions.
func TestSessionActivityRecorderAndSessionKill(t *testing.T) {
	rec := &fakeActivityRecorder{}
	nowMu := sync.Mutex{}
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env := newTestEnv(t, nil)
	env.registry = NewRegistry(Options{
		Limits:           env.registry.Limits(),
		IdentityResolver: env.resolver,
		ActivityRecorder: rec,
		Audit:            env.audit,
		Revalidator:      env.revalidator,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	})

	conn1 := newFakeConn()
	pty1 := newFakePTY()
	env.resolver.add("hash-keep", Identity{UserID: 7, Role: "admin"})
	s1, err := env.registry.Reserve(context.Background(), "hash-keep", 1, "fp-dial")
	if err != nil {
		t.Fatal(err)
	}
	s1.BeginAudit()
	if !s1.WaitAuditOpen(context.Background()) {
		t.Fatal("audit open failed")
	}
	if err := s1.Upgrade(conn1, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	client1 := &fakeClient{}
	if err := s1.Activate(client1, pty1); err != nil {
		t.Fatal(err)
	}
	go func() { <-s1.ctx.Done(); pty1.Close() }()

	// Second session for the same user under a different auth session hash.
	conn2 := newFakeConn()
	pty2 := newFakePTY()
	client2 := &fakeClient{}
	env.resolver.add("hash-drop", Identity{UserID: 7, Role: "admin"})
	s2, err := env.registry.Reserve(context.Background(), "hash-drop", 2, "fp-dial")
	if err != nil {
		t.Fatal(err)
	}
	s2.BeginAudit()
	if !s2.WaitAuditOpen(context.Background()) {
		t.Fatal("audit open 2 failed")
	}
	if err := s2.Upgrade(conn2, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s2.Activate(client2, pty2); err != nil {
		t.Fatal(err)
	}
	go func() { <-s2.ctx.Done(); pty2.Close() }()

	// Ping must NOT record auth activity.
	conn1.send(`{"type":"ping"}`)
	waitFor(t, 2*time.Second, "pong", func() bool { return len(conn1.written()) > 0 })
	if rec.count() != 0 {
		t.Fatalf("ping recorded activity: %d", rec.count())
	}

	// Input records activity once, throttled within 60s.
	conn1.send(`{"type":"input","data":"a"}`)
	waitFor(t, 2*time.Second, "activity recorded", func() bool { return rec.count() == 1 })
	conn1.send(`{"type":"resize","cols":100,"rows":30}`)
	time.Sleep(20 * time.Millisecond)
	if rec.count() != 1 {
		t.Fatalf("expected throttle within 60s, got %d", rec.count())
	}

	// After 61s, resize records auth activity.
	nowMu.Lock()
	now = now.Add(61 * time.Second)
	nowMu.Unlock()
	conn1.send(`{"type":"resize","cols":120,"rows":40}`)
	waitFor(t, 2*time.Second, "resize activity after throttle", func() bool { return rec.count() == 2 })

	// KillSession targets only hash-drop, leaving hash-keep open.
	env.registry.KillSession(7, "hash-drop")
	if env.registry.Count() != 1 {
		t.Fatalf("registry count = %d, want 1", env.registry.Count())
	}
	if code, reason, closes := conn2.closedInfo(); closes == 0 || code != CloseRevoked || reason != ReasonRevoked {
		t.Fatalf("s2 close = %d/%q/%d", code, reason, closes)
	}

	// Reserve another session for hash-drop-2 and test KillOtherSessions keeps hash-keep.
	conn3 := newFakeConn()
	pty3 := newFakePTY()
	client3 := &fakeClient{}
	env.resolver.add("hash-drop-2", Identity{UserID: 7, Role: "admin"})
	s3, err := env.registry.Reserve(context.Background(), "hash-drop-2", 3, "fp-dial")
	if err != nil {
		t.Fatal(err)
	}
	s3.BeginAudit()
	_ = s3.WaitAuditOpen(context.Background())
	_ = s3.Upgrade(conn3, func() error { return nil })
	_ = s3.Activate(client3, pty3)
	go func() { <-s3.ctx.Done(); pty3.Close() }()

	env.registry.KillOtherSessions(7, "hash-keep")
	if env.registry.Count() != 1 {
		t.Fatalf("registry count after KillOtherSessions = %d, want 1", env.registry.Count())
	}

	env.registry.KillUser(7)
}
