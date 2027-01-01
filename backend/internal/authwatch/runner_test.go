package authwatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

type stubAuthCommandRunner struct {
	mu      sync.Mutex
	handler func(ctx context.Context, serverID int64, command string, maxBytes int) (string, error)
}

func (s *stubAuthCommandRunner) Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error) {
	s.mu.Lock()
	h := s.handler
	s.mu.Unlock()
	if h == nil {
		return "", errors.New("no handler")
	}
	return h(ctx, serverID, command, maxBytes)
}

const sampleAuthRunnerOutput = `SUAR_AUTH_BEGIN
SUAR_AUTH_NOW_EPOCH=1767225600
SUAR_AUTH_LOG_SOURCE=journalctl
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	1h	failed	198.51.100.10
SUAR_AUTH_ACC	1767225000	ops	publickey	100.64.0.10
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
ops	1000	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=fail2ban
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=no
SUAR_AUTH_GUARD_BANNED=2
SUAR_AUTH_GUARD_JAILS=sshd
SUAR_AUTH_END`

func TestAuthWatchRunnerPreservesSnapshotCooldownSemaphoreAndScheduler(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)

	srv1 := insertTestServer(t, db, "aw-runner-1", "10.95.0.1")
	srv2 := insertTestServer(t, db, "aw-runner-2", "10.95.0.2")
	// Set trusted host keys on srv1 & srv2 so SQLDueServerLister selects them.
	if _, err := db.ExecContext(ctx, `UPDATE servers SET host_key = 'ssh-ed25519 AAAAtest', status = 'reachable' WHERE id IN ($1, $2)`, srv1, srv2); err != nil {
		t.Fatal(err)
	}
	srvOffline := insertTestServer(t, db, "aw-runner-offline", "10.95.0.3")
	if _, err := db.ExecContext(ctx, `UPDATE servers SET host_key = 'ssh-ed25519 AAAAtest', status = 'unreachable' WHERE id = $1`, srvOffline); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	var muClock sync.Mutex
	clock := func() time.Time {
		muClock.Lock()
		defer muClock.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		muClock.Lock()
		now = now.Add(d)
		muClock.Unlock()
	}

	var obsCount atomic.Int32
	execStub := &stubAuthCommandRunner{
		handler: func(_ context.Context, _ int64, cmd string, maxBytes int) (string, error) {
			if cmd != AuthWatchCollectorScript {
				return "", fmt.Errorf("unexpected command")
			}
			if maxBytes != MaxAuthWatchOutputBytes {
				return "", fmt.Errorf("maxBytes = %d, want %d", maxBytes, MaxAuthWatchOutputBytes)
			}
			return sampleAuthRunnerOutput, nil
		},
	}

	runner := NewRunner(RunnerOptions{
		Store:          store,
		Exec:           execStub,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ScanTimeout:    2 * time.Second,
		ManualCooldown: 60 * time.Second,
		MaxConcurrent:  4,
		Now:            clock,
	})
	runner.SetObserver(func(_ context.Context, snap ServerAuthSnapshot) {
		if snap.ServerID > 0 {
			obsCount.Add(1)
		}
	})

	// 1. Successful manual scan persists snapshot and calls observer.
	snap, err := runner.ScanServerManual(ctx, srv1)
	if err != nil {
		t.Fatalf("ScanServerManual: %v", err)
	}
	if !snap.BaselineInitialized || snap.FailedLogins1h != 1 || obsCount.Load() != 1 {
		t.Fatalf("unexpected manual scan result: snap=%+v obs=%d", snap, obsCount.Load())
	}

	// 2. Second manual scan within 60s returns ErrScanCooldown with RetryAfter > 0.
	advanceClock(15 * time.Second)
	_, err = runner.ScanServerManual(ctx, srv1)
	var cdErr *ScanCooldownError
	if !errors.Is(err, ErrScanCooldown) || !errors.As(err, &cdErr) || cdErr.RetryAfter <= 0 {
		t.Fatalf("expected ScanCooldownError, got %v", err)
	}

	// 3. After 60s, manual scan is allowed again; SSH failure & malformed output preserve existing snapshot!
	advanceClock(50 * time.Second)
	execStub.mu.Lock()
	execStub.handler = func(_ context.Context, _ int64, _ string, _ int) (string, error) {
		return "", errors.New("dial tcp timeout")
	}
	execStub.mu.Unlock()
	if _, err := runner.ScanServerManual(ctx, srv1); !errors.Is(err, ErrSSHExecution) {
		t.Fatalf("expected ErrSSHExecution, got %v", err)
	}

	// PruneServerState clears cooldown so we can test malformed output immediately.
	runner.PruneServerState(srv1)
	execStub.mu.Lock()
	execStub.handler = func(_ context.Context, _ int64, _ string, _ int) (string, error) {
		return "broken banner without markers", nil
	}
	execStub.mu.Unlock()
	if _, err := runner.ScanServerManual(ctx, srv1); !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("expected ErrInvalidOutput, got %v", err)
	}

	// Verify existing valid snapshot on srv1 was NOT overwritten!
	persisted, err := store.GetServerAuthSnapshot(ctx, srv1)
	if err != nil {
		t.Fatalf("GetServerAuthSnapshot: %v", err)
	}
	if persisted.FailedLogins1h != 1 || persisted.GuardStatus.Engine != GuardEngineFail2ban {
		t.Fatalf("existing valid snapshot was corrupted after SSH/parse error: %+v", persisted)
	}

	// 4. SQLDueServerLister selects srv2 (never audited) and excludes srv1 (recently audited) & srvOffline (unreachable).
	lister := SQLDueServerLister{DB: db}
	dueIDs, err := lister.ListDueServerIDs(ctx, clock().Add(-DefaultScanInterval), 32)
	if err != nil {
		t.Fatalf("ListDueServerIDs: %v", err)
	}
	if len(dueIDs) != 1 || dueIDs[0] != srv2 {
		t.Fatalf("dueIDs = %v, want [%d]", dueIDs, srv2)
	}

	// 5. Semaphore enforces max 4 concurrent scans across 10 parallel invocations.
	var active, peak atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 10)
	execStub.mu.Lock()
	execStub.handler = func(_ context.Context, _ int64, _ string, _ int) (string, error) {
		cur := active.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		started <- struct{}{}
		<-gate
		active.Add(-1)
		return sampleAuthRunnerOutput, nil
	}
	execStub.mu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = runner.ScanServer(ctx, srv2)
		}()
	}
	for i := 0; i < 4; i++ {
		<-started
	}
	close(gate)
	wg.Wait()
	if p := peak.Load(); p > 4 || p == 0 {
		t.Fatalf("peak concurrent scans = %d, want 1..4", p)
	}

	// 6. Scheduler RunOnce + Start/Stop lifecycle shuts down cleanly without race/leak.
	execStub.mu.Lock()
	execStub.handler = func(_ context.Context, _ int64, _ string, _ int) (string, error) {
		return sampleAuthRunnerOutput, nil
	}
	execStub.mu.Unlock()

	sched := NewScheduler(SchedulerOptions{
		DueLister:    lister,
		Runner:       runner,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		ScanInterval: DefaultScanInterval,
		TickInterval: 50 * time.Millisecond,
		MaxJitter:    0,
		Concurrency:  4,
		Now:          clock,
	})
	sched.Start(ctx)
	sched.RunOnce(ctx)
	stopCtx, cancelStop := context.WithTimeout(ctx, 2*time.Second)
	defer cancelStop()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Scheduler.Stop: %v", err)
	}
}
