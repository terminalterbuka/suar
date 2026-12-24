package storage

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

type fakeStorageStore struct {
	mu       sync.Mutex
	dueIDs   []int64
	listErr  error
	upserts  []database.ServerStorageSnapshot
	upErr    error
	onUpsert func(database.ServerStorageSnapshot)
}

func (f *fakeStorageStore) ListServerIDsDueForStoragePoll(_ context.Context, _ time.Time, _ int) ([]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]int64, len(f.dueIDs))
	copy(out, f.dueIDs)
	return out, nil
}

func (f *fakeStorageStore) UpsertServerStorageSnapshot(_ context.Context, snap database.ServerStorageSnapshot) (database.ServerStorageSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upErr != nil {
		return database.ServerStorageSnapshot{}, f.upErr
	}
	f.upserts = append(f.upserts, snap)
	if f.onUpsert != nil {
		f.onUpsert(snap)
	}
	return snap, nil
}

func healthyFakeSession() Session {
	return &fakeSession{
		handler: func(cmd string) (CommandResult, error) {
			if cmd == cmdReadMdstat {
				return CommandResult{Stdout: "md0 : active raid1 sda1[0] sdb1[1]\n      100 blocks [2/2] [UU]\n"}, nil
			}
			return CommandResult{ExitCode: 1}, nil
		},
	}
}

func TestSchedulerBoundedConcurrencySingleFlightAndObserver(t *testing.T) {
	ctx := context.Background()
	var active atomic.Int32
	var maxActive atomic.Int32
	var observed atomic.Int32

	release := make(chan struct{})
	bothStarted := make(chan struct{})
	var startCount atomic.Int32

	collector := NewCollector(CollectorOptions{
		Open: func(_ context.Context, _ int64) (Session, error) {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			if startCount.Add(1) == 2 {
				close(bothStarted)
			}
			<-release
			active.Add(-1)
			return healthyFakeSession(), nil
		},
	})

	store := &fakeStorageStore{dueIDs: []int64{1, 2, 3}}
	sched := NewScheduler(SchedulerOptions{
		Store:        store,
		Collector:    collector,
		PollInterval: 30 * time.Minute,
		TickInterval: time.Hour,
		Concurrency:  2,
		OnResult: func(_ context.Context, _ database.ServerStorageSnapshot) {
			observed.Add(1)
		},
	})

	// Trigger tick; servers 1 and 2 enter worker pool and hit barrier while 3 waits on sem.
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		sched.RunTickOnce(ctx)
	}()
	<-bothStarted

	// Concurrent single-flight call for busy server 1 should be rejected cleanly.
	if _, err := sched.CollectAndStoreServer(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected busy server single-flight rejection, got %v", err)
	}

	close(release)
	<-tickDone

	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	if maxActive.Load() > 2 {
		t.Fatalf("maxActive = %d, want <= 2", maxActive.Load())
	}
	if observed.Load() != 3 {
		t.Fatalf("observed = %d, want 3", observed.Load())
	}
}

func TestSchedulerStartStopAndErrorIsolation(t *testing.T) {
	ctx := context.Background()
	done := make(chan struct{}, 1)
	store := &fakeStorageStore{
		dueIDs: []int64{10},
		upErr:  errors.New("db write failed"),
	}
	var observerCalled atomic.Bool

	collector := NewCollector(CollectorOptions{
		Open: func(_ context.Context, _ int64) (Session, error) {
			select {
			case done <- struct{}{}:
			default:
			}
			return healthyFakeSession(), nil
		},
	})

	sched := NewScheduler(SchedulerOptions{
		Store:        store,
		Collector:    collector,
		PollInterval: 30 * time.Minute,
		TickInterval: time.Hour,
		Concurrency:  1,
		OnResult: func(_ context.Context, _ database.ServerStorageSnapshot) {
			observerCalled.Store(true)
		},
	})

	sched.Start(ctx)
	sched.Start(ctx) // idempotent
	<-done

	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if observerCalled.Load() {
		t.Fatal("observer must not run when UpsertServerStorageSnapshot fails")
	}

	// List error is swallowed gracefully.
	storeErr := &fakeStorageStore{listErr: errors.New("db read failed")}
	sched2 := NewScheduler(SchedulerOptions{Store: storeErr, Collector: collector})
	sched2.RunTickOnce(ctx)

	// Open error does not invoke observer.
	failCollector := NewCollector(CollectorOptions{
		Open: func(_ context.Context, _ int64) (Session, error) { return nil, errors.New("unreachable") },
	})
	sched3 := NewScheduler(SchedulerOptions{
		Store:     &fakeStorageStore{},
		Collector: failCollector,
		OnResult:  func(_ context.Context, _ database.ServerStorageSnapshot) { observerCalled.Store(true) },
	})
	if _, err := sched3.CollectAndStoreServer(ctx, 55); err == nil {
		t.Fatal("expected CollectAndStoreServer error on unreachable host")
	}
	if observerCalled.Load() {
		t.Fatal("observer must not run when collector fails")
	}
}
