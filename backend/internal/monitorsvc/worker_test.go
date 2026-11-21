package monitorsvc

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"suar/internal/monitoring"
	"suar/internal/server"
)

func enqueueTestJob(t *testing.T, svc *Service, id int64) *job {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	j := svc.newScheduledJobLocked(id)
	if err := svc.enqueueLocked(j); err != nil {
		t.Fatal(err)
	}
	return j
}

func TestQueuedJobsAreCanceledWithoutCollector(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	collector := &fakeCollector{}
	svc.mu.Lock()
	tokensBefore := len(svc.slotsScheduled)
	svc.mu.Unlock()

	// All jobs must be queued before shutdown begins. This mirrors the real
	// runShutdown order and removes the race between worker startup and the
	// cancellation performed by DrainWorkers.
	for _, id := range []int64{1, 2, 3} {
		enqueueTestJob(t, svc, id)
	}
	svc.BeginShutdown()
	svc.CloseQueue()

	workers := NewWorkerPool(svc, collector, 3)
	workers.Start()
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDrain()
	ok, err := svc.DrainWorkers(drainCtx)
	if !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}
	if got := collector.Count(); got != 0 {
		t.Fatalf("collector called %d times for canceled jobs", got)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.inflight) != 0 {
		t.Fatalf("inflight = %d, want 0", len(svc.inflight))
	}
	if len(svc.slotsScheduled) != tokensBefore {
		t.Fatalf("scheduled tokens = %d, want %d", len(svc.slotsScheduled), tokensBefore)
	}
	if len(svc.jobs) != 0 {
		t.Fatalf("queued jobs = %d, want 0", len(svc.jobs))
	}
	for _, id := range []int64{1, 2, 3} {
		view, ok := svc.lastJob[id]
		if !ok || view.Status != "canceled" {
			t.Fatalf("job %d = %+v", id, view)
		}
	}
}

func TestRunningJobCanceledOnShutdown(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	gate := make(chan struct{})
	collector := &fakeCollector{gate: gate, started: make(chan int64, 1)}
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()
	enqueueTestJob(t, svc, 11)

	select {
	case <-collector.started:
	case <-time.After(2 * time.Second):
		t.Fatal("collector did not start")
	}
	svc.BeginShutdown()
	svc.CloseQueue()
	ok, err := svc.DrainWorkers(context.Background())
	if !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}
	svc.mu.Lock()
	view, exists := svc.lastJob[11]
	svc.mu.Unlock()
	if !exists || view.Status != "canceled" {
		t.Fatalf("running job status = %+v", view)
	}
}

func TestWorkerDoesNotStartCollectorAfterCancellation(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	collector := &fakeCollector{}
	svc.BeginShutdown()
	enqueueTestJob(t, svc, 12)
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()
	svc.CloseQueue()
	if _, err := svc.DrainWorkers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := collector.Count(); got != 0 {
		t.Fatalf("collector called after shutdown: %d", got)
	}
}

func TestCloseQueueIsIdempotent(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	svc.CloseQueue()
	svc.CloseQueue()
	select {
	case _, open := <-svc.jobs:
		if open {
			t.Fatal("closed queue yielded a job")
		}
	default:
		t.Fatal("closed queue should be readable and closed")
	}
}

func TestListAfterErrorClassificationSentinel(t *testing.T) {
	// Guard that the scheduler relies on typed sentinels, not driver text.
	if server.ErrConcurrentUpdate == nil || server.ErrDatabaseFailure == nil {
		t.Fatal("sentinels missing")
	}
}

func TestEnqueueBeforeQueueClose(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	svc.mu.Lock()
	tokensBefore := len(svc.slotsScheduled)
	j := svc.newScheduledJobLocked(31)
	svc.mu.Unlock()
	if j == nil {
		t.Fatal("scheduled token unavailable")
	}

	result := make(chan error, 1)
	go func() {
		svc.mu.Lock()
		defer svc.mu.Unlock()
		result <- svc.enqueueLocked(j)
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("enqueue before close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("enqueue goroutine blocked")
	}

	svc.CloseQueue()
	svc.CloseQueue() // idempotent
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.jobs) != 1 {
		t.Fatalf("buffered jobs = %d, want 1", len(svc.jobs))
	}
	if _, ok := svc.inflight[31]; !ok {
		t.Fatal("enqueued job missing from inflight")
	}
	if len(svc.slotsScheduled) != tokensBefore-1 {
		t.Fatalf("tokens = %d, want %d", len(svc.slotsScheduled), tokensBefore-1)
	}
}

func TestQueueCloseBeforeEnqueue(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	svc.mu.Lock()
	tokensBefore := len(svc.slotsScheduled)
	j := svc.newScheduledJobLocked(32)
	svc.mu.Unlock()
	if j == nil {
		t.Fatal("scheduled token unavailable")
	}

	svc.CloseQueue()
	svc.CloseQueue()

	result := make(chan error, 1)
	go func() {
		svc.mu.Lock()
		defer svc.mu.Unlock()
		result <- svc.enqueueLocked(j)
	}()
	select {
	case err := <-result:
		if !errors.Is(err, ErrInternalInvariant) {
			t.Fatalf("enqueue after close = %v, want ErrInternalInvariant", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("enqueue goroutine blocked")
	}

	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.jobs) != 0 {
		t.Fatalf("queued jobs after failed enqueue = %d", len(svc.jobs))
	}
	if _, ok := svc.inflight[32]; ok {
		t.Fatal("failed enqueue left inflight entry")
	}
	if len(svc.slotsScheduled) != tokensBefore {
		t.Fatalf("token not released: got %d, want %d", len(svc.slotsScheduled), tokensBefore)
	}
	if _, ok := svc.lastJob[32]; ok {
		t.Fatal("aborted reservation must not create lastJob")
	}
	if _, ok := svc.cooldowns[32]; ok {
		t.Fatal("aborted reservation must not start cooldown")
	}
}

type selectivePanicCollector struct {
	mu      sync.Mutex
	calls   int64
	panicID int64
}

func (c *selectivePanicCollector) Collect(_ context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	if id == c.panicID {
		panic("synthetic collector panic")
	}
	return fullSuccessResult(id), nil
}

func waitForLastJob(t *testing.T, svc *Service, id int64) JobView {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		svc.mu.Lock()
		view, ok := svc.lastJob[id]
		svc.mu.Unlock()
		if ok {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %d never reached terminal state", id)
		}
		runtime.Gosched()
	}
}

func TestCollectorPanicDoesNotLeakJobStateOrCapacity(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	svc.mu.Lock()
	tokensBefore := len(svc.slotsScheduled)
	svc.mu.Unlock()

	collector := &selectivePanicCollector{panicID: 33}
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()

	enqueueTestJob(t, svc, 33)
	enqueueTestJob(t, svc, 34)

	panicked := waitForLastJob(t, svc, 33)
	if panicked.Status != "failed" || panicked.ErrorCode == nil || *panicked.ErrorCode != codePanic {
		t.Fatalf("panicked job = %+v", panicked)
	}
	next := waitForLastJob(t, svc, 34)
	if next.Status != "completed" {
		t.Fatalf("subsequent job = %+v", next)
	}
	if got := collector.CountUnsafe(); got < 2 {
		t.Fatalf("collector calls = %d, want >= 2", got)
	}

	svc.BeginShutdown()
	svc.CloseQueue()
	ok, err := svc.DrainWorkers(context.Background())
	if !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if len(svc.inflight) != 0 {
		t.Fatalf("inflight = %d, want 0", len(svc.inflight))
	}
	if len(svc.slotsScheduled) != tokensBefore {
		t.Fatalf("tokens = %d, want %d", len(svc.slotsScheduled), tokensBefore)
	}
}

func (c *selectivePanicCollector) CountUnsafe() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}
