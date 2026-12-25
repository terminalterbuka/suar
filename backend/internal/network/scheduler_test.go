package network

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

func TestSchedulerConcurrencySingleFlightAndObserver(t *testing.T) {
	var (
		mu      sync.Mutex
		calls   = make(map[int64]int)
		active  atomic.Int32
		maxPeak atomic.Int32
	)
	started := make(chan int64, 10)
	release := make(chan struct{})

	store := &fakeNetworkStore{
		initResult: true,
		dueIDs:     []int64{1, 2, 3, 4},
	}
	col := NewCollector(CollectorOptions{
		Store: store,
		Open: func(ctx context.Context, serverID int64) (Session, error) {
			cur := active.Add(1)
			defer active.Add(-1)
			for {
				prev := maxPeak.Load()
				if cur <= prev || maxPeak.CompareAndSwap(prev, cur) {
					break
				}
			}
			mu.Lock()
			calls[serverID]++
			mu.Unlock()
			started <- serverID
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return newMapSession(map[string]CommandResult{
				cmdCheckSS:    {Stdout: "/usr/bin/ss\n", ExitCode: 0},
				cmdSSNoHeader: {Stdout: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", ExitCode: 0},
				cmdSSSudo:     {ExitCode: 1},
			}), nil
		},
	})

	var observed atomic.Int32
	obsDone := make(chan struct{}, 4)
	sched := NewScheduler(SchedulerOptions{
		Store:        store,
		Collector:    col,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		PollInterval: 15 * time.Minute,
		TickInterval: time.Hour,
		Concurrency:  2,
	})
	sched.OnResult(func(_ context.Context, res CollectedResult) {
		if res.ServerID > 0 {
			observed.Add(1)
			obsDone <- struct{}{}
		}
	})

	// 1. Bounded concurrency across 4 due servers with Concurrency=2.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sched.Start(ctx)
	sched.Start(ctx) // idempotent

	<-started
	<-started
	if peak := maxPeak.Load(); peak > 2 {
		t.Fatalf("concurrency peak = %d, want <= 2", peak)
	}
	close(release)
	for i := 0; i < 4; i++ {
		<-obsDone
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := sched.Stop(stopCtx); err != nil { // idempotent
		t.Fatalf("second Stop: %v", err)
	}
	if observed.Load() != 4 {
		t.Fatalf("expected 4 observer calls, got %d", observed.Load())
	}

	// 2. Per-server single-flight with per-caller context cancellation isolation.
	sfStarted := make(chan struct{}, 2)
	sfRelease := make(chan struct{})
	var sfCalls atomic.Int32
	sfCol := NewCollector(CollectorOptions{
		Store: &fakeNetworkStore{initResult: true},
		Open: func(_ context.Context, _ int64) (Session, error) {
			sfCalls.Add(1)
			sfStarted <- struct{}{}
			<-sfRelease
			return newMapSession(map[string]CommandResult{
				cmdCheckSS:    {Stdout: "/usr/bin/ss\n", ExitCode: 0},
				cmdSSNoHeader: {Stdout: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", ExitCode: 0},
				cmdSSSudo:     {ExitCode: 1},
			}), nil
		},
	})
	sfSched := NewScheduler(SchedulerOptions{
		Store:     &fakeNetworkStore{initResult: true},
		Collector: sfCol,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	sfJoined := make(chan struct{}, 1)
	sfSched.onSingleFlightJoin = func(id int64) {
		if id == 42 {
			select {
			case sfJoined <- struct{}{}:
			default:
			}
		}
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	res2Ch := make(chan *CollectedResult, 1)
	err2Ch := make(chan error, 1)

	go func() {
		_, err := sfSched.RefreshServer(ctx1, 42)
		err1Ch <- err
	}()
	<-sfStarted

	go func() {
		res, err := sfSched.RefreshServer(context.Background(), 42)
		res2Ch <- res
		err2Ch <- err
	}()

	// Wait deterministically until caller 2 has joined the in-flight entry before releasing the leader.
	select {
	case <-sfJoined:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for caller 2 to join single-flight")
	}

	// Cancel caller 1 -> caller 1 returns context.Canceled, leader keeps running for caller 2.
	cancel1()
	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller 1 expected context.Canceled, got %v", err)
	}
	close(sfRelease)
	if err := <-err2Ch; err != nil {
		t.Fatalf("caller 2 expected success, got %v", err)
	}
	if res := <-res2Ch; res == nil || res.ServerID != 42 {
		t.Fatalf("unexpected caller 2 result: %+v", res)
	}
	if got := sfCalls.Load(); got != 1 {
		t.Fatalf("expected 1 single-flight SSH call, got %d", got)
	}
}

func TestSchedulerPersistsErrorSnapshotOnScheduledPollFailure(t *testing.T) {
	store := &fakeNetworkStore{
		initResult: true,
		dueIDs:     []int64{77},
	}
	failed := make(chan struct{}, 1)
	col := NewCollector(CollectorOptions{
		Store: store,
		Open: func(context.Context, int64) (Session, error) {
			select {
			case failed <- struct{}{}:
			default:
			}
			return nil, errors.New("connection refused")
		},
	})
	sched := NewScheduler(SchedulerOptions{
		Store:        store,
		Collector:    col,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		TickInterval: time.Hour,
		Concurrency:  1,
	})
	sched.Start(context.Background())
	<-failed
	// Wait until the persisted error snapshot is written before stopping.
	deadline := time.Now().Add(2 * time.Second)
	for {
		store.mu.Lock()
		n := len(store.saved)
		store.mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		runtime.Gosched()
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	store.mu.Lock()
	saved := append([]database.ServerNetworkSnapshotRecord(nil), store.saved...)
	store.mu.Unlock()
	if len(saved) != 1 || saved[0].OverallStatus != string(StatusError) || saved[0].ErrorSummary != "connection refused" {
		t.Fatalf("expected persisted error snapshot, got %+v", saved)
	}
	// RefreshServer returns the error directly without masking it.
	if _, err := sched.RefreshServer(context.Background(), 77); err == nil {
		t.Fatal("expected RefreshServer to return SSH error")
	}
}
