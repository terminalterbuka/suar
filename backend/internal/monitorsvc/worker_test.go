package monitorsvc

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"suar/internal/database"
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

type recordingCollector struct {
	mu         sync.Mutex
	selections [][]monitoring.CollectorName
	now        func() time.Time
}

func (c *recordingCollector) Collect(_ context.Context, id int64, selected []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
	c.mu.Lock()
	c.selections = append(c.selections, append([]monitoring.CollectorName(nil), selected...))
	c.mu.Unlock()

	res := fullSuccessResult(id)
	res.CheckedAt = c.now().UTC()
	for _, name := range monitoring.AllCollectors {
		res.CollectorStatus[string(name)] = server.CollectorResult{State: monitoring.StateNotRun}
	}
	hasCaps := false
	for _, name := range selected {
		res.CollectorStatus[string(name)] = server.CollectorResult{State: monitoring.StateOK}
		if name == monitoring.CollectorCapabilities {
			hasCaps = true
		}
	}
	if hasCaps {
		cpuCount := 4
		dockerVer := "27.3.1"
		res.LogicalCPUCount = &cpuCount
		res.CapabilityData = &server.CapabilityData{
			CollectedAt: c.now().UTC().Format(time.RFC3339),
			Capabilities: []server.CapabilityEntry{
				{Capability: "docker", Available: true, Version: &dockerVer},
			},
			Errors:   []server.CapabilityError{},
			CPUCount: &cpuCount,
		}
	}
	return res, nil
}

func (c *recordingCollector) Selections() [][]monitoring.CollectorName {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]monitoring.CollectorName, len(c.selections))
	copy(out, c.selections)
	return out
}

func waitForLastJobID(t *testing.T, svc *Service, id int64, prevJobID string) JobView {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		svc.mu.Lock()
		view, ok := svc.lastJob[id]
		svc.mu.Unlock()
		if ok && view.ID != prevJobID {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %d never reached a new terminal state (prev=%q)", id, prevJobID)
		}
		runtime.Gosched()
	}
}

func TestCapabilitiesCadenceAndSQLitePreservation(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "cadence.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatal(err)
	}
	store := server.NewStore(db)
	srv, err := store.Create(ctx, nil, server.Server{
		Name: "cadence-01", Hostname: "10.0.0.50", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}

	svc, clock := newTestService(t, func(o *Options) {
		o.SnapshotStore = store
		o.RefreshCooldown = 15 * time.Second
	}, nil)
	if svc.opts.CapabilitiesInterval != 15*time.Minute {
		t.Fatalf("default CapabilitiesInterval = %v, want 15m", svc.opts.CapabilitiesInterval)
	}

	collector := &recordingCollector{now: clock.Now}
	workers := NewWorkerPool(svc, collector, 1)
	workers.Start()
	defer func() {
		svc.BeginShutdown()
		svc.CloseQueue()
		if _, err := svc.DrainWorkers(context.Background()); err != nil {
			t.Fatal(err)
		}
	}()

	// 1. First scheduled poll runs AllCollectors.
	enqueueTestJob(t, svc, srv.ID)
	j1 := waitForLastJobID(t, svc, srv.ID, "")
	if j1.Status != "completed" {
		t.Fatalf("first scheduled job = %+v", j1)
	}
	snap1, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap1.CapabilityData == nil || snap1.CapabilityData.CPUCount == nil || *snap1.CapabilityData.CPUCount != 4 {
		t.Fatalf("first snapshot capabilities = %+v", snap1.CapabilityData)
	}
	firstCollectedAt := snap1.CapabilityData.CollectedAt

	// 2. Subsequent scheduled poll within CapabilitiesInterval runs RoutineCollectors
	// and preserves cached CapabilityData in SQLite.
	clock.Advance(5 * time.Minute)
	enqueueTestJob(t, svc, srv.ID)
	j2 := waitForLastJobID(t, svc, srv.ID, j1.ID)
	if j2.Status != "completed" {
		t.Fatalf("second scheduled job = %+v", j2)
	}
	snap2, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.OperationalStatus != "online" {
		t.Fatalf("routine poll status = %q, want online", snap2.OperationalStatus)
	}
	if snap2.CapabilityData == nil || snap2.CapabilityData.CollectedAt != firstCollectedAt ||
		snap2.CapabilityData.CPUCount == nil || *snap2.CapabilityData.CPUCount != 4 {
		t.Fatalf("routine poll overwrote cached capabilities: %+v", snap2.CapabilityData)
	}

	// 3. On-demand manual refresh always runs AllCollectors even within CapabilitiesInterval.
	clock.Advance(time.Minute)
	resv, err := svc.ReserveManual(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := resv.Accept(); err != nil {
		t.Fatal(err)
	}
	resv.Done()
	j3 := waitForLastJobID(t, svc, srv.ID, j2.ID)
	if j3.Status != "completed" {
		t.Fatalf("manual job = %+v", j3)
	}
	snap3, err := store.GetMonitoringSnapshot(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	manualCollectedAt := snap3.CapabilityData.CollectedAt
	if manualCollectedAt == firstCollectedAt {
		t.Fatalf("manual refresh did not refresh capabilities timestamp: %q", manualCollectedAt)
	}

	// 4. Scheduled poll after CapabilitiesInterval elapses runs AllCollectors again.
	clock.Advance(15 * time.Minute)
	enqueueTestJob(t, svc, srv.ID)
	j4 := waitForLastJobID(t, svc, srv.ID, j3.ID)
	if j4.Status != "completed" {
		t.Fatalf("post-interval scheduled job = %+v", j4)
	}

	gotSelections := collector.Selections()
	wantSelections := [][]monitoring.CollectorName{
		monitoring.AllCollectors,
		monitoring.RoutineCollectors,
		monitoring.AllCollectors,
		monitoring.AllCollectors,
	}
	if !reflect.DeepEqual(gotSelections, wantSelections) {
		t.Fatalf("collector selections = %v, want %v", gotSelections, wantSelections)
	}
}
