package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/monitoring"
	"suar/internal/monitorsvc"
	"suar/internal/server"
)

func startLifecycleServer(t *testing.T, life *httpLifecycle) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = life.Server.Serve(ln) }()
	return ln.Addr().String()
}

func TestHTTPLifecycleContextIndependentOfSignal(t *testing.T) {
	signalCtx, cancelSignal := context.WithCancel(context.Background())
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)

	if life.Context().Err() != nil || life.Server.BaseContext(nil).Err() != nil {
		t.Fatal("HTTP lifecycle context must start active")
	}
	cancelSignal()
	if signalCtx.Err() == nil {
		t.Fatal("test signal context was not canceled")
	}
	if life.Context().Err() != nil {
		t.Fatalf("signal cancellation canceled HTTP lifecycle context: %v", life.Context().Err())
	}
	if life.Server.BaseContext(nil).Err() != nil {
		t.Fatal("signal cancellation canceled HTTP BaseContext")
	}

	life.Cancel()
	if !errors.Is(life.Context().Err(), context.Canceled) {
		t.Fatalf("lifecycle Cancel must cancel HTTP context, got %v", life.Context().Err())
	}
}

func TestSignalCancellationDoesNotCancelActiveHandler(t *testing.T) {
	signalCtx, cancelSignal := context.WithCancel(context.Background())
	started := make(chan struct{})
	release := make(chan struct{})
	handlerErr := make(chan error, 1)

	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		handlerErr <- r.Context().Err()
	}), time.Second, time.Second)
	addr := startLifecycleServer(t, life)

	go func() {
		resp, err := http.Get("http://" + addr)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started
	cancelSignal()
	if signalCtx.Err() == nil {
		t.Fatal("test signal context was not canceled")
	}
	close(release)
	if err := <-handlerErr; err != nil {
		t.Fatalf("active handler context was canceled by signal: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = life.Server.Shutdown(ctx)
	life.Cancel()
}

func TestHandlerTrackerRejectsAfterStopAndWaits(t *testing.T) {
	tracker := newHandlerTracker()
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	var calls atomic.Int32

	handler := tracker.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
		close(started)
		<-release
		close(done)
	}))
	ts := httptest.NewServer(handler)
	defer ts.Close()

	go func() {
		resp, err := http.Get(ts.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started

	tracker.stopAccepting()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-shutdown request = %d, want 503", rec.Code)
	}
	if calls.Load() != 1 {
		t.Fatalf("next handler called %d times, want 1", calls.Load())
	}

	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := tracker.wait(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait with active handler = %v, want deadline", err)
	}
	close(release)
	<-done
	if err := tracker.wait(context.Background()); err != nil {
		t.Fatalf("wait after handler finished: %v", err)
	}
}

func TestRunShutdownClosesDBOnSuccess(t *testing.T) {
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	startLifecycleServer(t, life)

	var dbClosed, dbSkipped, terminal, logsStopped, monitoringStopped bool
	err := runShutdown(shutdownDeps{
		HTTP:             life,
		Timeout:          time.Second,
		BeginShutdown:    func() {},
		CancelCleanup:    func() {},
		StopScheduler:    func(context.Context) (bool, error) { return true, nil },
		WaitReservations: func(context.Context) error { return nil },
		CloseQueue:       func() {},
		StopMonitoring:   func(context.Context) (bool, error) { monitoringStopped = true; return true, nil },
		KillTerminal:     func() { terminal = true },
		KillLogs:         func(context.Context) error { logsStopped = true; return nil },
		CloseDB:          func() error { dbClosed = true; return nil },
		SkipDBClose:      func() { dbSkipped = true },
	})
	if err != nil {
		t.Fatalf("shutdown = %v", err)
	}
	if !dbClosed || dbSkipped || !terminal || !logsStopped || !monitoringStopped {
		t.Fatalf("success shutdown: dbClosed=%v dbSkipped=%v terminal=%v logsStopped=%v monitoringStopped=%v",
			dbClosed, dbSkipped, terminal, logsStopped, monitoringStopped)
	}
}

func TestRunShutdownClosesNotificationsBeforeHTTPShutdown(t *testing.T) {
	started := make(chan struct{})
	hubClosed := make(chan struct{})
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-hubClosed:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}), time.Second, time.Second)
	addr := startLifecycleServer(t, life)

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		resp, err := http.Get("http://" + addr)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started

	var dbClosed, dbSkipped bool
	err := runShutdown(shutdownDeps{
		HTTP:               life,
		Timeout:            time.Second,
		BeginShutdown:      func() {},
		CancelCleanup:      func() {},
		CloseNotifications: func() { close(hubClosed) },
		KillTerminal:       func() {},
		CloseDB:            func() error { dbClosed = true; return nil },
		SkipDBClose:        func() { dbSkipped = true },
	})
	if err != nil {
		t.Fatalf("shutdown with SSE handler failed: %v", err)
	}
	<-reqDone
	if !dbClosed || dbSkipped {
		t.Fatalf("expected clean DB close after SSE unblock: dbClosed=%v dbSkipped=%v", dbClosed, dbSkipped)
	}
}

func TestRunShutdownDoesNotCloseDBWithActiveHandler(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	requestDone := make(chan struct{})
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	}), time.Second, time.Second)
	addr := startLifecycleServer(t, life)

	go func() {
		defer close(requestDone)
		resp, err := http.Get("http://" + addr)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started

	var dbClosed, dbSkipped, terminal, monitoringStopped bool
	err := runShutdown(shutdownDeps{
		HTTP:             life,
		Timeout:          50 * time.Millisecond,
		BeginShutdown:    func() {},
		CancelCleanup:    func() {},
		StopScheduler:    func(context.Context) (bool, error) { return true, nil },
		WaitReservations: func(context.Context) error { return nil },
		CloseQueue:       func() {},
		StopMonitoring:   func(context.Context) (bool, error) { monitoringStopped = true; return true, nil },
		KillTerminal:     func() { terminal = true },
		CloseDB:          func() error { dbClosed = true; return nil },
		SkipDBClose:      func() { dbSkipped = true },
	})
	if err == nil {
		t.Fatal("timeout shutdown must return an error")
	}
	if dbClosed || !dbSkipped {
		t.Fatalf("premature DB close: dbClosed=%v dbSkipped=%v", dbClosed, dbSkipped)
	}
	if !terminal || !monitoringStopped {
		t.Fatalf("cleanup skipped: terminal=%v monitoringStopped=%v", terminal, monitoringStopped)
	}

	close(release)
	<-requestDone
}

func TestRunShutdownJoinsActiveSchedulerBeforeHTTPAndDB(t *testing.T) {
	entered := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := monitorsvc.NewService(monitorsvc.Options{
		Interval:        time.Minute,
		JitterPercent:   10,
		MinInterval:     time.Second,
		RefreshCooldown: time.Second,
		StaleAfter:      time.Minute,
		Workers:         1,
		QueueSize:       4,
	}, ctx, cancel)
	scheduler := monitorsvc.NewScheduler(svc, enumeratorFunc(func(ctx context.Context, _ int64, _ int) ([]server.Server, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}))
	scheduler.Start()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("active scheduler did not begin a scan")
	}

	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	startLifecycleServer(t, life)

	var mu sync.Mutex
	var order []string
	mark := func(step string) {
		mu.Lock()
		order = append(order, step)
		mu.Unlock()
	}
	var dbClosed, dbSkipped bool
	err := runShutdown(shutdownDeps{
		HTTP:          life,
		Timeout:       3 * time.Second,
		BeginShutdown: func() { mark("begin"); svc.BeginShutdown() },
		CancelCleanup: func() {},
		StopScheduler: func(stopCtx context.Context) (bool, error) {
			mark("scheduler")
			return svc.WaitProducer(stopCtx)
		},
		WaitReservations: func(context.Context) error { mark("reservations"); return nil },
		CloseQueue:       func() { mark("queue") },
		StopMonitoring:   func(context.Context) (bool, error) { mark("workers"); return true, nil },
		KillTerminal:     func() { mark("terminal") },
		CloseDB:          func() error { mark("db"); dbClosed = true; return nil },
		SkipDBClose:      func() { dbSkipped = true },
	})
	if err != nil {
		t.Fatalf("shutdown with active scheduler = %v", err)
	}
	if !dbClosed || dbSkipped {
		t.Fatalf("dbClosed=%v dbSkipped=%v", dbClosed, dbSkipped)
	}

	position := map[string]int{}
	for i, step := range order {
		if _, exists := position[step]; !exists {
			position[step] = i
		}
	}
	for _, pair := range [][2]string{{"begin", "scheduler"}, {"scheduler", "workers"}, {"workers", "terminal"}, {"terminal", "db"}} {
		if position[pair[0]] >= position[pair[1]] {
			t.Fatalf("shutdown order %v: %s must precede %s", order, pair[0], pair[1])
		}
	}

	// The producer was genuinely joined: a second wait completes immediately.
	ok, waitErr := svc.WaitProducer(context.Background())
	if !ok || waitErr != nil {
		t.Fatalf("post-shutdown WaitProducer = %v, %v", ok, waitErr)
	}
	if svc.ProducerStarts() != 1 {
		t.Fatalf("producer starts = %d, want 1", svc.ProducerStarts())
	}
}

func TestRunShutdownSkipsDBCloseWhenSchedulerWaitTimesOut(t *testing.T) {
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	startLifecycleServer(t, life)

	var dbClosed, dbSkipped bool
	err := runShutdown(shutdownDeps{
		HTTP:          life,
		Timeout:       30 * time.Millisecond,
		BeginShutdown: func() {},
		CancelCleanup: func() {},
		StopScheduler: func(ctx context.Context) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		},
		WaitReservations: func(context.Context) error { return nil },
		CloseQueue:       func() {},
		StopMonitoring:   func(context.Context) (bool, error) { return true, nil },
		KillTerminal:     func() {},
		CloseDB:          func() error { dbClosed = true; return nil },
		SkipDBClose:      func() { dbSkipped = true },
	})
	if err == nil {
		t.Fatal("scheduler wait timeout must return an error")
	}
	if dbClosed || !dbSkipped {
		t.Fatalf("premature DB close: dbClosed=%v dbSkipped=%v", dbClosed, dbSkipped)
	}
}

func TestRunShutdownWithActiveScheduledJob(t *testing.T) {
	collected := make(chan int64, 4)
	var once sync.Once
	overrides := noopOverrides()
	overrides.enumerator = enumeratorFunc(func(_ context.Context, afterID int64, _ int) ([]server.Server, error) {
		if afterID != 0 {
			return nil, nil
		}
		var servers []server.Server
		once.Do(func() { servers = []server.Server{{ID: 42}} })
		return servers, nil
	})
	overrides.collector = collectorFunc(func(ctx context.Context, id int64, _ []monitoring.CollectorName) (monitoring.EvaluationResult, error) {
		select {
		case collected <- id:
		default:
		}
		<-ctx.Done()
		return monitoring.EvaluationResult{}, ctx.Err()
	})

	runtime := newMonitoringRuntimeWith(gate2TestConfig(true), nil, nil, nil, overrides)
	runtime.StartMonitoring()
	select {
	case <-collected:
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled job did not reach a worker")
	}

	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	startLifecycleServer(t, life)

	var dbClosed bool
	err := runShutdown(shutdownDeps{
		HTTP:             life,
		Timeout:          3 * time.Second,
		BeginShutdown:    runtime.BeginShutdown,
		CancelCleanup:    func() {},
		StopScheduler:    runtime.StopScheduler,
		WaitReservations: runtime.WaitReservations,
		CloseQueue:       runtime.CloseQueue,
		StopMonitoring:   runtime.Stop,
		KillTerminal:     func() {},
		CloseDB:          func() error { dbClosed = true; return nil },
		SkipDBClose:      func() { t.Error("database close skipped with active scheduled job") },
	})
	if err != nil {
		t.Fatalf("shutdown with active scheduled job = %v", err)
	}
	if !dbClosed {
		t.Fatal("database must be closed after successful shutdown")
	}
	if runtime.svc.ProducerStarts() != 1 {
		t.Fatalf("producer starts = %d, want 1", runtime.svc.ProducerStarts())
	}
}
