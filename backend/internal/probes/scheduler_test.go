package probes

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

type fakeProbeStore struct {
	mu               sync.Mutex
	due              []database.EndpointProbe
	listErr          error
	recordErr        error
	pruneErr         error
	pruneRollupsErr  error
	recorded         []database.EndpointProbeResult
	pruneCalls       []int
	pruneRollupCalls []int
	onRecordDone     func()
}

func (f *fakeProbeStore) ListDueEndpointProbes(_ context.Context, _ time.Time, _ int) ([]database.EndpointProbe, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]database.EndpointProbe, len(f.due))
	copy(out, f.due)
	return out, nil
}

func (f *fakeProbeStore) RecordEndpointProbeResult(_ context.Context, r database.EndpointProbeResult) (int64, error) {
	f.mu.Lock()
	if f.recordErr != nil {
		err := f.recordErr
		f.mu.Unlock()
		return 0, err
	}
	f.recorded = append(f.recorded, r)
	id := int64(len(f.recorded))
	cb := f.onRecordDone
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return id, nil
}

func (f *fakeProbeStore) PruneEndpointProbeResults(_ context.Context, retentionDays int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneCalls = append(f.pruneCalls, retentionDays)
	if f.pruneErr != nil {
		return 0, f.pruneErr
	}
	return 3, nil
}

func (f *fakeProbeStore) PruneEndpointProbeRollups(_ context.Context, retentionDays int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneRollupCalls = append(f.pruneRollupCalls, retentionDays)
	if f.pruneRollupsErr != nil {
		return 0, f.pruneRollupsErr
	}
	return 2, nil
}

func TestSchedulerConcurrencySingleFlightObserverAndPrune(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var currentInFlight atomic.Int32
	var maxInFlight atomic.Int32
	var dialCalls atomic.Int32
	firstEntered := make(chan struct{}, 4)
	releaseDial := make(chan struct{})
	observed := make(chan int64, 4)

	policy, _ := NewIPPolicy(nil)
	dialer := &SafeDialer{
		Policy:   policy,
		Resolver: stubResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		DialFunc: func(_ context.Context, _ string, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			cur := currentInFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			firstEntered <- struct{}{}
			<-releaseDial
			currentInFlight.Add(-1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	store := &fakeProbeStore{
		due: []database.EndpointProbe{
			{ID: 1, ProbeType: "tcp", Target: "a.example.com:80", TimeoutMS: 2000},
			{ID: 2, ProbeType: "tcp", Target: "b.example.com:80", TimeoutMS: 2000},
			{ID: 3, ProbeType: "tcp", Target: "c.example.com:80", TimeoutMS: 2000},
		},
	}

	sched := NewScheduler(SchedulerOptions{
		Store:               store,
		Executor:            NewExecutor(dialer),
		Concurrency:         2,
		RetentionDays:       14,
		RollupRetentionDays: 90,
		TickInterval:        time.Hour,
		PruneInterval:       time.Hour,
		OnResult: func(_ context.Context, p database.EndpointProbe, res database.EndpointProbeResult) {
			if res.ID > 0 {
				observed <- p.ID
			}
		},
	})

	sched.Start(ctx)
	// First tick fills concurrency=2; 3rd probe skipped due to full semaphore.
	sched.RunTickOnce(ctx)
	<-firstEntered
	<-firstEntered

	// Second tick while probes 1 & 2 are still blocked MUST NOT re-dispatch them.
	sched.RunTickOnce(ctx)
	if got := dialCalls.Load(); got != 2 {
		t.Fatalf("expected single-flight + concurrency=2 to cap dials at 2, got %d", got)
	}

	close(releaseDial)
	for i := 0; i < 2; i++ {
		select {
		case <-observed:
		case <-ctx.Done():
			t.Fatal("timed out waiting for OnResult observer")
		}
	}

	if maxInFlight.Load() > 2 {
		t.Fatalf("concurrency exceeded limit 2: max=%d", maxInFlight.Load())
	}

	// Retention prune (raw + hourly rollups)
	sched.RunPruneOnce(ctx)
	store.mu.Lock()
	if len(store.pruneCalls) != 1 || store.pruneCalls[0] != 14 {
		t.Fatalf("unexpected prune calls: %+v", store.pruneCalls)
	}
	if len(store.pruneRollupCalls) != 1 || store.pruneRollupCalls[0] != 90 {
		t.Fatalf("unexpected rollup prune calls: %+v", store.pruneRollupCalls)
	}
	store.mu.Unlock()

	if err := sched.Stop(ctx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	// Idempotent second Stop
	if err := sched.Stop(ctx); err != nil {
		t.Fatalf("second Stop failed: %v", err)
	}
}

func TestSchedulerHandlesStoreErrorsWithoutPanic(t *testing.T) {
	ctx := context.Background()
	store := &fakeProbeStore{
		listErr:         errors.New("db down"),
		recordErr:       errors.New("write failed"),
		pruneErr:        errors.New("prune failed"),
		pruneRollupsErr: errors.New("rollup prune failed"),
	}
	sched := NewScheduler(SchedulerOptions{
		Store:    store,
		Executor: NewExecutor(NewSafeDialer(nil)),
	})
	sched.RunTickOnce(ctx)
	sched.RunPruneOnce(ctx)

	store.listErr = nil
	store.due = []database.EndpointProbe{{ID: 99, ProbeType: "tcp", Target: "bad", TimeoutMS: 100}}
	sched.RunTickOnce(ctx)
	if err := sched.Stop(ctx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
}
