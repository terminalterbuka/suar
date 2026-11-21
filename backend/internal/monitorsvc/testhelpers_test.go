package monitorsvc

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/monitoring"
	"suar/internal/server"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type immediateRetry struct {
	mu     sync.Mutex
	delays []time.Duration
	calls  chan struct{}
}

func newImmediateRetry() *immediateRetry {
	return &immediateRetry{calls: make(chan struct{}, 16)}
}

func (r *immediateRetry) After(d time.Duration) <-chan time.Time {
	r.mu.Lock()
	r.delays = append(r.delays, d)
	r.mu.Unlock()
	select {
	case r.calls <- struct{}{}:
	default:
	}
	ch := make(chan time.Time)
	close(ch)
	return ch
}

func (r *immediateRetry) Delays() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.delays...)
}

type blockingRetry struct {
	delays chan time.Duration
	fired  []chan time.Time
}

func newBlockingRetry() *blockingRetry {
	return &blockingRetry{delays: make(chan time.Duration, 8)}
}

func (r *blockingRetry) After(d time.Duration) <-chan time.Time {
	r.delays <- d
	ch := make(chan time.Time, 1)
	r.fired = append(r.fired, ch)
	return ch
}

type fakeJitter struct{ value int }

func (f fakeJitter) IntN(n int) int {
	if n <= 0 || f.value <= 0 {
		return 0
	}
	if f.value >= n {
		return n - 1
	}
	return f.value
}

type enumCall struct {
	cursor int64
	limit  int
}

type fakeEnumerator struct {
	mu     sync.Mutex
	calls  []enumCall
	called chan enumCall
	fn     func(cursor int64, limit int) ([]server.Server, error)
}

func newFakeEnumerator(fn func(int64, int) ([]server.Server, error)) *fakeEnumerator {
	return &fakeEnumerator{called: make(chan enumCall, 1024), fn: fn}
}

func (e *fakeEnumerator) ListAfter(ctx context.Context, cursor int64, limit int) ([]server.Server, error) {
	call := enumCall{cursor: cursor, limit: limit}
	e.mu.Lock()
	e.calls = append(e.calls, call)
	e.mu.Unlock()
	select {
	case e.called <- call:
	default:
	}
	if e.fn == nil {
		return nil, nil
	}
	return e.fn(cursor, limit)
}

func (e *fakeEnumerator) Calls() []enumCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]enumCall(nil), e.calls...)
}

type fakeCollector struct {
	mu      sync.Mutex
	calls   int64
	gate    chan struct{}
	started chan int64
	err     error
}

func (c *fakeCollector) Collect(ctx context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	if c.started != nil {
		select {
		case c.started <- id:
		default:
		}
	}
	if c.gate != nil {
		select {
		case <-c.gate:
		case <-ctx.Done():
			return monitoring.EvaluationResult{}, ctx.Err()
		}
	}
	if c.err != nil {
		return monitoring.EvaluationResult{}, c.err
	}
	return monitoring.EvaluationResult{}, nil
}

func (c *fakeCollector) Count() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

type fakeGetter struct {
	err error
}

func (g *fakeGetter) Get(context.Context, int64) (server.Server, error) {
	if g.err != nil {
		return server.Server{}, g.err
	}
	return server.Server{}, nil
}

func newTestService(t *testing.T, mutate func(*Options), fc *fakeClock) (*Service, *fakeClock) {
	t.Helper()
	if fc == nil {
		fc = newFakeClock()
	}
	opts := Options{
		Interval:        60 * time.Second,
		JitterPercent:   10,
		MinInterval:     20 * time.Second,
		RefreshCooldown: 15 * time.Second,
		StaleAfter:      2 * time.Minute,
		Workers:         4,
		QueueSize:       64,
		Clock:           fc.Now,
		Retry:           newImmediateRetry(),
		Jitter:          fakeJitter{},
		Getter:          &fakeGetter{},
		SnapshotStore:   &fakeSnapshotStore{},
		AuditWriter:     &fakeAuditWriter{},
	}
	if mutate != nil {
		mutate(&opts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return NewService(opts, ctx, cancel), fc
}

type fakeSnapshotStore struct {
	mu          sync.Mutex
	calls       int
	err         error
	lastPatch   server.MonitoringSnapshotPatch
	patches     []server.MonitoringSnapshotPatch
	afterCommit func()
}

func (f *fakeSnapshotStore) UpsertMonitoringSnapshot(_ context.Context, _ *sql.Tx, patch server.MonitoringSnapshotPatch) error {
	f.mu.Lock()
	f.calls++
	f.lastPatch = patch
	f.patches = append(f.patches, patch)
	f.mu.Unlock()
	if f.afterCommit != nil {
		f.afterCommit()
	}
	return f.err
}

func (f *fakeSnapshotStore) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeSnapshotStore) Patches() []server.MonitoringSnapshotPatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]server.MonitoringSnapshotPatch(nil), f.patches...)
}

type fakeAuditWriter struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (f *fakeAuditWriter) Insert(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	f.events = append(f.events, e)
	f.mu.Unlock()
	return f.err
}

func (f *fakeAuditWriter) Events() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Event(nil), f.events...)
}
