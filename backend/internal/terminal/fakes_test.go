package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
)

// errConnClosed is what a fake connection reports after Close.
var errConnClosed = errors.New("fake conn closed")

// errPTYClosed is what a fake PTY reports after Close.
var errPTYClosed = errors.New("fake pty closed")

// fakeResolver is an injectable IdentityResolver: a map from token hash
// to identity. Deleting a hash models an invalidated auth session.
type fakeResolver struct {
	mu       sync.Mutex
	sessions map[string]Identity
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{sessions: map[string]Identity{}}
}

func (f *fakeResolver) add(hash string, id Identity) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[hash] = id
}

func (f *fakeResolver) invalidate(hash string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, hash)
}

func (f *fakeResolver) BySessionHash(_ context.Context, hash string) (Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.sessions[hash]
	if !ok {
		return Identity{}, ErrNoSession
	}
	return id, nil
}

// fakeAudit is an injectable AuditStore with deterministic gates.
type fakeAudit struct {
	mu       sync.Mutex
	events   []audit.Event
	inserts  int
	failures int

	// gate, when set, blocks every Insert until closed (the A1/A2 hook:
	// audit open stays in flight across a logout).
	gate chan struct{}
	// openDelay slows successful open inserts (A3 stress).
	openDelay time.Duration
	// insertErr, when set, fails every insert (A2: open finally fails).
	insertErr error
}

func (f *fakeAudit) Insert(ctx context.Context, e audit.Event) error {
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	f.inserts++
	f.failuresIf(e, f.insertErr != nil)
	f.mu.Unlock()
	if f.openDelay > 0 && e.Action == audit.ActionSessionOpen {
		time.Sleep(f.openDelay)
	}
	if f.insertErr != nil {
		return f.insertErr
	}
	f.mu.Lock()
	f.events = append(f.events, e)
	f.mu.Unlock()
	return nil
}

func (f *fakeAudit) failuresIf(_ audit.Event, failed bool) {
	if failed {
		f.failures++
	}
}

func (f *fakeAudit) opens() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.filter(audit.ActionSessionOpen)
}

func (f *fakeAudit) closes() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.filter(audit.ActionSessionClose)
}

func (f *fakeAudit) filter(action string) []audit.Event {
	var out []audit.Event
	for _, e := range f.events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// fakeRevalidator is an injectable Revalidator.
type fakeRevalidator struct {
	mu     sync.Mutex
	reason RevocationReason
	err    error
}

func (f *fakeRevalidator) deny(reason RevocationReason) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reason = reason
}

func (f *fakeRevalidator) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeRevalidator) Revalidate(_ context.Context, _ string, _ int64, _ string) (RevocationReason, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reason, f.err
}

// writeRec records one Write call.
type writeRec struct {
	data   string
	binary bool
}

// fakeConn is an injectable Conn.
type fakeConn struct {
	readCh chan fakeRead

	mu          sync.Mutex
	writes      []writeRec
	writeGate   chan struct{} // when set, every Write blocks until closed
	writeErr    error
	pings       int
	pingErr     error
	closeCode   int
	closeReason string
	closes      int

	closeOnce sync.Once
}

type fakeRead struct {
	data   []byte
	binary bool
}

func newFakeConn() *fakeConn {
	return &fakeConn{readCh: make(chan fakeRead)}
}

func (c *fakeConn) send(data string) {
	c.readCh <- fakeRead{data: []byte(data)}
}

func (c *fakeConn) Read(ctx context.Context) ([]byte, bool, error) {
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case m, ok := <-c.readCh:
		if !ok {
			return nil, false, errConnClosed
		}
		return m.data, m.binary, nil
	}
}

func (c *fakeConn) Write(_ context.Context, data []byte, binary bool) error {
	if c.writeGate != nil {
		select {
		case <-c.writeGate:
		case <-time.After(10 * time.Second):
			return errors.New("write gate timeout")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	c.writes = append(c.writes, writeRec{data: string(data), binary: binary})
	return nil
}

func (c *fakeConn) Ping(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pings++
	return c.pingErr
}

func (c *fakeConn) Close(code int, reason string) error {
	c.mu.Lock()
	if c.closes == 0 {
		c.closeCode = code
		c.closeReason = reason
	}
	c.closes++
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.readCh) })
	return nil
}

func (c *fakeConn) closedInfo() (int, string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeCode, c.closeReason, c.closes
}

func (c *fakeConn) written() []writeRec {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]writeRec(nil), c.writes...)
}

// fakePTY is an injectable PTY.
type fakePTY struct {
	out chan []byte

	mu      sync.Mutex
	writes  []string
	resizes [][2]int
	status  int
	waitErr error
	closed  bool
	closes  int

	closeOnce sync.Once
	closedCh  chan struct{}
}

func newFakePTY() *fakePTY {
	return &fakePTY{out: make(chan []byte), closedCh: make(chan struct{})}
}

func (p *fakePTY) emit(data string) { p.out <- []byte(data) }

func (p *fakePTY) endWith(status int) {
	p.mu.Lock()
	p.status = status
	p.mu.Unlock()
	close(p.out)
}

func (p *fakePTY) Resize(cols, rows int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.resizes = append(p.resizes, [2]int{cols, rows})
	return nil
}

func (p *fakePTY) Write(data []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, errPTYClosed
	}
	p.writes = append(p.writes, string(data))
	return len(data), nil
}

func (p *fakePTY) Read(buf []byte) (int, error) {
	select {
	case <-p.closedCh:
		return 0, errPTYClosed
	case b, ok := <-p.out:
		if !ok {
			return 0, io.EOF
		}
		n := copy(buf, b)
		return n, nil
	}
}

func (p *fakePTY) Wait() (int, error) {
	p.mu.Lock()
	status, werr := p.status, p.waitErr
	p.mu.Unlock()
	return status, werr
}

func (p *fakePTY) Close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.closes++
		p.mu.Unlock()
		close(p.closedCh)
	})
}

func (p *fakePTY) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// fakeClient is an injectable SSHClient.
type fakeClient struct {
	mu           sync.Mutex
	openErr      error
	keepaliveErr error
	keepalives   int
	closed       bool
}

func (c *fakeClient) OpenPTY(_ context.Context, cols, rows int) (PTY, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = cols
	_ = rows
	if c.openErr != nil {
		return nil, c.openErr
	}
	return newFakePTY(), nil
}

func (c *fakeClient) Keepalive(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keepalives++
	return c.keepaliveErr
}

func (c *fakeClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *fakeClient) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *fakeClient) keepaliveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keepalives
}

// testEnv bundles a registry with injectable fakes.
type testEnv struct {
	resolver    *fakeResolver
	audit       *fakeAudit
	revalidator *fakeRevalidator
	registry    *Registry
}

func newTestEnv(t *testing.T, mutate func(*Limits)) *testEnv {
	t.Helper()
	limits := DefaultLimits()
	limits.WriteTimeout = 2 * time.Second
	if mutate != nil {
		mutate(&limits)
	}
	env := &testEnv{
		resolver:    newFakeResolver(),
		audit:       &fakeAudit{},
		revalidator: &fakeRevalidator{},
	}
	env.registry = NewRegistry(Options{
		Limits:           limits,
		IdentityResolver: env.resolver,
		Audit:            env.audit,
		Revalidator:      env.revalidator,
	})
	return env
}

var userSeq atomic.Int64

// activateSession drives the full pipeline against fakes and returns
// the live session.
func activateSession(t *testing.T, env *testEnv, userID int64, conn Conn, client SSHClient, pty PTY) *Session {
	t.Helper()
	hash := fmt.Sprintf("hash-%d", userSeq.Add(1))
	env.resolver.add(hash, Identity{UserID: userID, Role: "admin"})
	ctx := context.Background()
	s, err := env.registry.Reserve(ctx, hash, 1, "fp-dial")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	s.BeginAudit()
	if !s.WaitAuditOpen(ctx) {
		t.Fatal("audit open did not succeed")
	}
	if err := s.Upgrade(conn, func() error { return nil }); err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if err := s.Activate(client, pty); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	// Emulate the real ptySession watcher: session-ctx cancellation
	// frees a blocked PTY read (the ssh watcher closes the channel).
	go func() {
		<-s.ctx.Done()
		pty.Close()
	}()
	return s
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
