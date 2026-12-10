package monitorsvc

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/server"
)

func waitProducer(t *testing.T, svc *Service) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ok, err := svc.WaitProducer(ctx)
	if err != nil || !ok {
		t.Fatalf("WaitProducer = %v, %v; want producer joined", ok, err)
	}
}

func TestListAfterRetryMaxThreeTotalAttempts(t *testing.T) {
	enum := newFakeEnumerator(func(int64, int) ([]server.Server, error) {
		return nil, server.ErrConcurrentUpdate
	})
	retry := newImmediateRetry()
	svc, _ := newTestService(t, func(o *Options) { o.Retry = retry }, nil)
	scheduler := NewScheduler(svc, enum)

	scheduler.Start()

	for i := 0; i < maxListAttempts; i++ {
		select {
		case <-enum.called:
		case <-time.After(2 * time.Second):
			t.Fatalf("missing ListAfter call %d", i+1)
		}
	}
	svc.BeginShutdown()
	waitProducer(t, svc)

	delays := retry.Delays()
	if len(delays) != 2 || delays[0] != 10*time.Millisecond || delays[1] != 30*time.Millisecond {
		t.Fatalf("retry delays = %v", delays)
	}
	svc.mu.Lock()
	cursor, active, pending := svc.cursorID, svc.scanActive, svc.retryPending
	svc.mu.Unlock()
	if cursor != 0 || active || pending {
		t.Fatalf("post-retry state cursor=%d active=%v retry=%v", cursor, active, pending)
	}
}

func TestListAfterFailThenSuccess(t *testing.T) {
	calls := 0
	enum := newFakeEnumerator(func(int64, int) ([]server.Server, error) {
		calls++
		if calls == 1 {
			return nil, server.ErrConcurrentUpdate
		}
		return []server.Server{{ID: 42}}, nil
	})
	svc, _ := newTestService(t, nil, nil)
	scheduler := NewScheduler(svc, enum)

	rows, err := scheduler.listWithRetry(context.Background(), 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != 42 || calls != 2 {
		t.Fatalf("rows=%+v calls=%d", rows, calls)
	}
}

func TestShutdownDuringRetry(t *testing.T) {
	enum := newFakeEnumerator(func(int64, int) ([]server.Server, error) {
		return nil, server.ErrConcurrentUpdate
	})
	retry := newBlockingRetry()
	svc, _ := newTestService(t, func(o *Options) { o.Retry = retry }, nil)
	scheduler := NewScheduler(svc, enum)

	scheduler.Start()
	select {
	case <-retry.delays:
	case <-time.After(2 * time.Second):
		t.Fatal("retry delay not requested")
	}
	svc.BeginShutdown()
	waitProducer(t, svc)
}

func TestCursorDoesNotSkipUnacceptedServer(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t, func(o *Options) { o.QueueSize, o.Workers = 6, 2 }, nil)
	// Leave exactly two scheduled tokens.
	svc.mu.Lock()
	for len(svc.slotsScheduled) > 2 {
		<-svc.slotsScheduled
	}
	svc.scanActive = true
	svc.cursorID = 0
	svc.mu.Unlock()

	calls := 0
	enum := newFakeEnumerator(func(cursor int64, limit int) ([]server.Server, error) {
		calls++
		if calls == 1 {
			return []server.Server{{ID: 101}, {ID: 102}}, nil
		}
		return []server.Server{{ID: 103}}, nil
	})
	scheduler := NewScheduler(svc, enum)
	scheduler.refill(ctx)

	svc.mu.Lock()
	cursor := svc.cursorID
	svc.mu.Unlock()
	if cursor != 102 {
		t.Fatalf("cursor after token exhaustion = %d, want 102", cursor)
	}

	// Complete one job to release a token and trigger wake logic.
	svc.mu.Lock()
	for _, j := range svc.inflight {
		svc.finalizeLocked(j, stateCompleted, "")
		break
	}
	svc.mu.Unlock()

	scheduler.refill(ctx)
	all := enum.Calls()
	if len(all) < 2 || all[1].cursor != 102 {
		t.Fatalf("enum calls = %+v, want second cursor 102", all)
	}
}

func TestIncrementalScanWithLargeFleet(t *testing.T) {
	const total = 500
	svc, _ := newTestService(t, func(o *Options) { o.QueueSize, o.Workers = 64, 4 }, nil)
	enum := newFakeEnumerator(func(cursor int64, limit int) ([]server.Server, error) {
		out := []server.Server{}
		for id := cursor + 1; id <= total && len(out) < limit; id++ {
			out = append(out, server.Server{ID: id})
		}
		return out, nil
	})
	collector := &fakeCollector{started: make(chan int64, total)}
	scheduler := NewScheduler(svc, enum)
	workers := NewWorkerPool(svc, collector, 4)

	scheduler.Start()
	workers.Start()

	for i := 0; i < total; i++ {
		select {
		case <-collector.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d collector calls, want %d", i, total)
		}
	}

	svc.BeginShutdown()
	waitProducer(t, svc)
	svc.CloseQueue()
	ok, err := svc.DrainWorkers(context.Background())
	if !ok || err != nil {
		t.Fatalf("drain = %v, %v", ok, err)
	}
}

func TestJitterRangeWithoutPositiveClamp(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	scheduler := NewScheduler(svc, newFakeEnumerator(nil))

	svc.opts.Jitter = fakeJitter{value: 0}
	if got := scheduler.nextInterval(); got != 54*time.Second {
		t.Fatalf("min jitter = %v, want 54s", got)
	}
	svc.opts.Jitter = fakeJitter{value: 1 << 40}
	if got := scheduler.nextInterval(); got != 66*time.Second {
		t.Fatalf("max jitter = %v, want 66s", got)
	}
}

func TestPermanentListErrorEndsScan(t *testing.T) {
	enum := newFakeEnumerator(func(int64, int) ([]server.Server, error) {
		return nil, server.ErrDatabaseFailure
	})
	svc, _ := newTestService(t, nil, nil)
	scheduler := NewScheduler(svc, enum)
	svc.mu.Lock()
	svc.scanActive = true
	svc.cursorID = 7
	svc.mu.Unlock()

	scheduler.refill(context.Background())
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.scanActive || svc.cursorID != 0 {
		t.Fatalf("state active=%v cursor=%d", svc.scanActive, svc.cursorID)
	}
	if len(enum.Calls()) != 1 {
		t.Fatalf("permanent error retried %d times", len(enum.Calls()))
	}
}

func TestRetryUsesOnlyConcurrentUpdate(t *testing.T) {
	if errors.Is(server.ErrDatabaseFailure, server.ErrConcurrentUpdate) {
		t.Fatal("test precondition failed")
	}
}

func TestSchedulerStartIsIdempotent(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	scheduler := NewScheduler(svc, newFakeEnumerator(nil))

	scheduler.Start()
	scheduler.Start()
	scheduler.Start()

	if !scheduler.Started() {
		t.Fatal("scheduler must report started")
	}
	if got := svc.ProducerStarts(); got != 1 {
		t.Fatalf("producer starts = %d, want 1 (duplicate scheduler loops)", got)
	}
	svc.BeginShutdown()
	waitProducer(t, svc)
}

func TestWaitProducerWaitsForStartedScheduler(t *testing.T) {
	entered := make(chan struct{}, 1)
	enum := newFakeEnumerator(func(_ int64, _ int) ([]server.Server, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		return nil, nil
	})
	svc, _ := newTestService(t, nil, nil)
	scheduler := NewScheduler(svc, enum)
	scheduler.Start()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not begin a scan")
	}

	// The producer is still active, so the wait must time out rather than
	// returning immediately as a zero-counter no-op would.
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	ok, err := svc.WaitProducer(short)
	if ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitProducer while active = %v, %v; want deadline", ok, err)
	}

	svc.BeginShutdown()
	waitProducer(t, svc)
}

func TestSchedulerCancellationStopsFurtherTicks(t *testing.T) {
	var calls atomic.Int32
	enum := newFakeEnumerator(func(int64, int) ([]server.Server, error) {
		calls.Add(1)
		return nil, nil
	})
	svc, _ := newTestService(t, func(o *Options) {
		o.Interval = 10 * time.Millisecond
		o.MinInterval = 5 * time.Millisecond
		o.JitterPercent = 0
	}, nil)
	scheduler := NewScheduler(svc, enum)
	scheduler.Start()

	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatalf("scheduler ticks = %d, want repeated scheduled execution", calls.Load())
	}

	svc.BeginShutdown()
	waitProducer(t, svc)
	stopped := calls.Load()
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != stopped {
		t.Fatalf("scheduler scheduled %d more ticks after cancellation", calls.Load()-stopped)
	}
}

func TestTickDoesNotRestartActiveScan(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	svc.mu.Lock()
	for len(svc.slotsScheduled) > 0 {
		<-svc.slotsScheduled
	}
	svc.scanActive = true
	svc.cursorID = 77
	svc.mu.Unlock()

	scheduler := NewScheduler(svc, newFakeEnumerator(nil))
	scheduler.onTick(context.Background())
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.cursorID != 77 || !svc.scanActive {
		t.Fatalf("cursor=%d active=%v", svc.cursorID, svc.scanActive)
	}
}

type fakeSamplePruner struct {
	mu      sync.Mutex
	calls   int
	cutoffs []time.Time
	batches []int
	deleted int64
	err     error
	ch      chan time.Time
}

func (f *fakeSamplePruner) PruneMetricSamples(ctx context.Context, olderThan time.Time, batchSize int) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f.mu.Lock()
	f.calls++
	f.cutoffs = append(f.cutoffs, olderThan)
	f.batches = append(f.batches, batchSize)
	del := f.deleted
	err := f.err
	f.mu.Unlock()
	if f.ch != nil {
		select {
		case f.ch <- olderThan:
		default:
		}
	}
	return del, err
}

func (f *fakeSamplePruner) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestPruneTelemetryUsesConfiguredRetentionAndClock(t *testing.T) {
	pruner := &fakeSamplePruner{deleted: 7}
	svc, clock := newTestService(t, func(o *Options) {
		o.SamplePruner = pruner
		o.TelemetryRetention = 720 * time.Hour
	}, nil)
	clock.Advance(2 * time.Hour)

	deleted, err := svc.PruneTelemetry(context.Background())
	if err != nil {
		t.Fatalf("PruneTelemetry: %v", err)
	}
	if deleted != 7 {
		t.Fatalf("deleted = %d, want 7", deleted)
	}
	pruner.mu.Lock()
	defer pruner.mu.Unlock()
	wantCutoff := clock.Now().UTC().Add(-720 * time.Hour)
	if len(pruner.cutoffs) != 1 || !pruner.cutoffs[0].Equal(wantCutoff) || pruner.batches[0] != telemetryPruneBatchSize {
		t.Fatalf("cutoffs=%v batches=%v, want cutoff=%v batch=%d", pruner.cutoffs, pruner.batches, wantCutoff, telemetryPruneBatchSize)
	}
}

func TestPruneTelemetryDisabledWhenUnconfigured(t *testing.T) {
	svc, _ := newTestService(t, nil, nil)
	deleted, err := svc.PruneTelemetry(context.Background())
	if err != nil || deleted != 0 {
		t.Fatalf("disabled prune = %d, %v; want 0, nil", deleted, err)
	}
}

func TestSchedulerPruneTickerRunsAndStopsCleanly(t *testing.T) {
	pruner := &fakeSamplePruner{deleted: 3, ch: make(chan time.Time, 16)}
	svc, _ := newTestService(t, func(o *Options) {
		o.SamplePruner = pruner
		o.TelemetryRetention = 24 * time.Hour
		o.TelemetryPruneInterval = 10 * time.Millisecond
		o.Interval = time.Hour
	}, nil)
	scheduler := NewScheduler(svc, newFakeEnumerator(nil))
	scheduler.Start()

	for i := 0; i < 2; i++ {
		select {
		case <-pruner.ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("expected prune tick %d", i+1)
		}
	}

	svc.BeginShutdown()
	waitProducer(t, svc)
	stoppedCount := pruner.CallCount()
	time.Sleep(40 * time.Millisecond)
	if pruner.CallCount() != stoppedCount {
		t.Fatalf("prune called after shutdown: %d -> %d", stoppedCount, pruner.CallCount())
	}
}
