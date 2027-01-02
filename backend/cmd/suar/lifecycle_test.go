package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/approvals"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/logs"
	"suar/internal/monitoring"
	"suar/internal/monitorsvc"
	"suar/internal/server"
	"suar/internal/terminal"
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

func TestRunShutdownStopsIndependentWorkersInParallel(t *testing.T) {
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), time.Second, time.Second)
	startLifecycleServer(t, life)

	const workerDelay = 80 * time.Millisecond
	var stoppedCount atomic.Int32
	slowStop := func(ctx context.Context) error {
		select {
		case <-time.After(workerDelay):
			stoppedCount.Add(1)
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	start := time.Now()
	var dbClosed, filesClosed bool
	err := runShutdown(shutdownDeps{
		HTTP:             life,
		Timeout:          600 * time.Millisecond,
		BeginShutdown:    func() {},
		CancelCleanup:    func() {},
		StopProbes:       slowStop,
		StopStorage:      slowStop,
		StopNetwork:      slowStop,
		StopHardening:    slowStop,
		StopAuthWatch:    slowStop,
		StopApprovals:    slowStop,
		StopCertificates: slowStop,
		StopTriage:       slowStop,
		StopAlerts:       slowStop,
		StopForensics:    slowStop,
		StopRunbooks:     slowStop,
		KillTerminal:     func() {},
		CloseFiles:       func() { filesClosed = true },
		CloseDB:          func() error { dbClosed = true; return nil },
		SkipDBClose:      func() { t.Error("unexpected SkipDBClose") },
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("parallel runShutdown failed: %v", err)
	}
	if stoppedCount.Load() != 11 || !dbClosed || !filesClosed {
		t.Fatalf("stopped=%d dbClosed=%v filesClosed=%v", stoppedCount.Load(), dbClosed, filesClosed)
	}
	// 11 workers x 80ms sequentially would take >=880ms; parallel must stay well under 500ms.
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("parallel shutdown took %v, expected <500ms (sequential would be >=880ms)", elapsed)
	}
}

type fakeJITChecker struct {
	allow bool
}

func (f fakeJITChecker) HasActiveJITGrant(context.Context, int64, int64, string) (bool, *approvals.ApprovalRequest, error) {
	return f.allow, nil, nil
}

func TestTerminalAndLogsRevalidatorScopeAndJIT(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srvStore := server.NewStore(db)
	srvSvc := server.NewService(srvStore, nil, nil, nil)

	// Create 2 groups and assign srv1->g1, srv2->g2; create restricted operator in g1 only.
	var g1, g2, srv1ID, srv2ID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('rv-g1','rv-g1') RETURNING id`).Scan(&g1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('rv-g2','rv-g2') RETURNING id`).Scan(&g2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, host_key, jit_approval_required)
		VALUES ('rv-s1','10.95.0.1',22,'ops','ssh_key','ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey1',TRUE) RETURNING id`).Scan(&srv1ID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, host_key)
		VALUES ('rv-s2','10.95.0.2',22,'ops','ssh_key','ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey2') RETURNING id`).Scan(&srv2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1,$2),($3,$4)`, srv1ID, g1, srv2ID, g2); err != nil {
		t.Fatal(err)
	}

	hash, err := auth.HashPassword("op-password-123")
	if err != nil {
		t.Fatal(err)
	}
	opUser, err := authStore.CreateUser(ctx, auth.User{
		Username: "rv-op", PasswordHash: hash, Role: auth.RoleOperator,
		AccessScope: auth.AccessScopeRestricted, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_server_groups (user_id, group_id) VALUES ($1,$2)`, opUser.ID, g1); err != nil {
		t.Fatal(err)
	}
	_, rawTok, err := authSvc.IssueSessionForUser(ctx, opUser.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokHash := auth.HashToken(rawTok)

	// Out-of-scope server (srv2) MUST be revoked as RevocationServerGone by both terminalRevalidator and logsRevalidator!
	trDenyJIT := &terminalRevalidator{auth: authSvc, servers: srvSvc, approvals: fakeJITChecker{allow: false}}
	if reason, err := trDenyJIT.Revalidate(ctx, tokHash, srv2ID, "SHA256:fp2"); err != nil || reason != terminal.RevocationServerGone {
		t.Fatalf("terminalRevalidator out-of-scope = (%q, %v), want (%q, nil)", reason, err, terminal.RevocationServerGone)
	}
	lr := &logsRevalidator{auth: authSvc, servers: srvSvc}
	if reason, err := lr.Revalidate(ctx, tokHash, srv2ID, "SHA256:fp2"); err != nil || reason != logs.RevocationServerGone {
		t.Fatalf("logsRevalidator out-of-scope = (%q, %v), want (%q, nil)", reason, err, logs.RevocationServerGone)
	}

	// In-scope JIT server (srv1) without active JIT grant MUST be revoked as RevocationPermission!
	if reason, err := trDenyJIT.Revalidate(ctx, tokHash, srv1ID, "SHA256:fp1"); err != nil || reason != terminal.RevocationPermission {
		t.Fatalf("terminalRevalidator revoked JIT = (%q, %v), want (%q, nil)", reason, err, terminal.RevocationPermission)
	}
}

func TestHTTPLifecycleEnforcesReadWriteTimeoutsAndHeaderLimit(t *testing.T) {
	life := newHTTPLifecycle("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), 10*time.Second, 120*time.Second)
	defer life.Cancel()
	if life.Server.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v, want 10s", life.Server.ReadHeaderTimeout)
	}
	if life.Server.ReadTimeout != 30*time.Second {
		t.Fatalf("ReadTimeout = %v, want 30s", life.Server.ReadTimeout)
	}
	if life.Server.WriteTimeout != 60*time.Second {
		t.Fatalf("WriteTimeout = %v, want 60s", life.Server.WriteTimeout)
	}
	if life.Server.IdleTimeout != 120*time.Second {
		t.Fatalf("IdleTimeout = %v, want 120s", life.Server.IdleTimeout)
	}
	if life.Server.MaxHeaderBytes != 1<<20 {
		t.Fatalf("MaxHeaderBytes = %d, want %d", life.Server.MaxHeaderBytes, 1<<20)
	}
}
