package hardening

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
	"suar/internal/secposture"
)

type mockCommandRunner struct {
	mu      sync.Mutex
	outputs map[int64]string
	errs    map[int64]error
	calls   int32
	onRun   func(ctx context.Context, serverID int64, cmd string, maxBytes int) (string, error)
}

func (m *mockCommandRunner) Run(ctx context.Context, serverID int64, cmd string, maxBytes int) (string, error) {
	atomic.AddInt32(&m.calls, 1)
	if m.onRun != nil {
		return m.onRun(ctx, serverID, cmd, maxBytes)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err, ok := m.errs[serverID]; ok && err != nil {
		return "", err
	}
	return m.outputs[serverID], nil
}

func TestRunnerAuditFallbackPreservationAndCooldown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	srvID := seedTestServer(t, db, "runner-01", "10.10.0.1", "Alpine Linux 3.20")

	// Seed server_monitoring_snapshots (migration 0014 columns) to test fallback enrichment.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (
			server_id, operational_status, checked_at, updated_at,
			pending_updates, security_updates, reboot_required, package_manager
		) VALUES ($1, 'online', NOW(), NOW(), 9, 4, TRUE, 'apk')`, srvID); err != nil {
		t.Fatalf("seed monitoring snapshot: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	store := NewStore(db)
	store.now = clock

	exec := &mockCommandRunner{
		outputs: map[int64]string{
			srvID: fixtureAlpineWithMOTD, // security_updates=unknown, reboot_required=no
		},
	}

	var observed []ServerSecuritySnapshot
	var obsMu sync.Mutex
	runner := NewRunner(RunnerOptions{
		Store:          store,
		Exec:           exec,
		Fallback:       SQLMonitoringFallbackReader{DB: db},
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ManualCooldown: 60 * time.Second,
		Now:            clock,
		OnResult: func(_ context.Context, snap ServerSecuritySnapshot) {
			obsMu.Lock()
			observed = append(observed, snap)
			obsMu.Unlock()
		},
	})

	// 1. Manual audit succeeds, enriches from server_monitoring_snapshots, persists, and notifies observer.
	snap, err := runner.AuditServerManual(ctx, srvID)
	if err != nil {
		t.Fatalf("AuditServerManual initial: %v", err)
	}
	if snap.PatchExposure.SecurityUpdates != 4 || !snap.PatchExposure.RebootRequired || snap.PatchExposure.PackageManager != "apk" {
		t.Fatalf("fallback enrichment not applied: %+v", snap.PatchExposure)
	}
	obsMu.Lock()
	obsCount := len(observed)
	obsMu.Unlock()
	if obsCount != 1 {
		t.Fatalf("observer calls = %d, want 1", obsCount)
	}

	// 2. Immediate second manual audit within 60s MUST fail with ErrAuditCooldown and RetryAfter > 0.
	_, err = runner.AuditServerManual(ctx, srvID)
	var cooldownErr *AuditCooldownError
	if !errors.Is(err, ErrAuditCooldown) || !errors.As(err, &cooldownErr) || cooldownErr.RetryAfter <= 0 {
		t.Fatalf("expected AuditCooldownError with RetryAfter > 0, got %v", err)
	}

	// 3. Advance clock 61s -> manual audit allowed again. Now simulate SSH error and verify
	//    the prior valid snapshot is preserved untouched!
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()

	exec.mu.Lock()
	exec.errs = map[int64]error{srvID: errors.New("ssh dial timeout")}
	exec.mu.Unlock()

	if _, err := runner.AuditServerManual(ctx, srvID); !errors.Is(err, ErrSSHExecution) {
		t.Fatalf("expected ErrSSHExecution, got %v", err)
	}

	preserved, err := store.GetServerSecuritySnapshot(ctx, srvID)
	if err != nil {
		t.Fatalf("GetServerSecuritySnapshot after ssh error: %v", err)
	}
	if preserved.Score != snap.Score || preserved.Grade != snap.Grade {
		t.Fatalf("snapshot overwritten on SSH error: got %d/%s, want %d/%s",
			preserved.Score, preserved.Grade, snap.Score, snap.Grade)
	}

	// 4. PruneServerState clears cooldown; malformed output also preserves snapshot untouched.
	runner.PruneServerState(srvID)
	exec.mu.Lock()
	exec.errs = nil
	exec.outputs[srvID] = "banner without markers"
	exec.mu.Unlock()

	if _, err := runner.AuditServerManual(ctx, srvID); !errors.Is(err, ErrMalformedCollectorOutput) {
		t.Fatalf("expected ErrMalformedCollectorOutput, got %v", err)
	}
	preserved2, err := store.GetServerSecuritySnapshot(ctx, srvID)
	if err != nil || preserved2.Score != snap.Score {
		t.Fatalf("snapshot corrupted after malformed output: err=%v score=%d", err, preserved2.Score)
	}
}

func TestRunnerConcurrencySemaphoreLimitAndScheduler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewStore(db)
	store.now = func() time.Time { return now }

	// Seed 6 active trusted servers + 1 unreachable + 1 untrusted.
	activeIDs := make([]int64, 0, 6)
	for i := 0; i < 6; i++ {
		id := seedTestServer(t, db, "conc-srv-"+string(rune('a'+i)), "10.20.0."+string(rune('1'+i)), "Debian 12")
		if _, err := db.ExecContext(ctx, `UPDATE servers SET status = 'reachable', host_key = 'ssh-ed25519 AAAA' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		activeIDs = append(activeIDs, id)
	}
	unreachableID := seedTestServer(t, db, "down-srv", "10.20.0.90", "Debian 12")
	if _, err := db.ExecContext(ctx, `UPDATE servers SET status = 'unreachable', host_key = 'ssh-ed25519 AAAA' WHERE id = $1`, unreachableID); err != nil {
		t.Fatal(err)
	}
	untrustedID := seedTestServer(t, db, "untrusted-srv", "10.20.0.91", "Debian 12")
	if _, err := db.ExecContext(ctx, `UPDATE servers SET status = 'reachable', host_key = NULL WHERE id = $1`, untrustedID); err != nil {
		t.Fatal(err)
	}

	// Verify SQLDueServerLister selects only the 6 active trusted servers.
	lister := SQLDueServerLister{DB: db}
	due, err := lister.ListDueServerIDs(ctx, now.Add(-DefaultAuditInterval), 32)
	if err != nil {
		t.Fatalf("ListDueServerIDs: %v", err)
	}
	if len(due) != 6 {
		t.Fatalf("due count = %d, want 6 (got %v)", len(due), due)
	}
	for _, id := range due {
		if id == unreachableID || id == untrustedID {
			t.Fatalf("ineligible server %d returned in due list", id)
		}
	}

	// Track peak concurrent SSH executions using deterministic barriers (zero time.Sleep).
	var inFlight int32
	var maxSeen int32
	entered := make(chan struct{}, 6)
	release := make(chan struct{})

	exec := &mockCommandRunner{
		onRun: func(_ context.Context, _ int64, cmd string, maxBytes int) (string, error) {
			if cmd != HardeningCollectorScript || maxBytes != MaxCollectorOutputBytes {
				t.Errorf("unexpected cmd/maxBytes")
			}
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				prev := atomic.LoadInt32(&maxSeen)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxSeen, prev, cur) {
					break
				}
			}
			entered <- struct{}{}
			<-release
			atomic.AddInt32(&inFlight, -1)
			return fixtureDebian12Hardened, nil
		},
	}

	runner := NewRunner(RunnerOptions{
		Store:         store,
		Exec:          exec,
		MaxConcurrent: MaxConcurrentAudits, // 4
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:           func() time.Time { return now },
	})

	sched := NewScheduler(SchedulerOptions{
		DueLister:     lister,
		Runner:        runner,
		AuditInterval: DefaultAuditInterval,
		TickInterval:  time.Hour,
		MaxJitter:     0,
		Concurrency:   MaxConcurrentAudits,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:           func() time.Time { return now },
	})

	done := make(chan struct{})
	go func() {
		sched.RunOnce(ctx)
		close(done)
	}()

	// Wait until semaphore is saturated (4 goroutines entered).
	for i := 0; i < MaxConcurrentAudits; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for worker %d to enter", i+1)
		}
	}
	if cur := atomic.LoadInt32(&inFlight); cur != MaxConcurrentAudits {
		t.Fatalf("inFlight = %d, want %d", cur, MaxConcurrentAudits)
	}

	// Release all workers.
	close(release)
	<-done

	if peak := atomic.LoadInt32(&maxSeen); peak > MaxConcurrentAudits {
		t.Fatalf("peak concurrent audits = %d, exceeded MaxConcurrentAudits=%d", peak, MaxConcurrentAudits)
	}
	if calls := atomic.LoadInt32(&exec.calls); calls != 6 {
		t.Fatalf("total audited = %d, want 6", calls)
	}

	// Verify all 6 servers now have grade A snapshots and are no longer due.
	for _, id := range activeIDs {
		snap, err := store.GetServerSecuritySnapshot(ctx, id)
		if err != nil || snap.Grade != secposture.GradeA {
			t.Fatalf("server %d snapshot err=%v grade=%s", id, err, snap.Grade)
		}
	}
	dueAfter, err := lister.ListDueServerIDs(ctx, now.Add(-DefaultAuditInterval), 32)
	if err != nil || len(dueAfter) != 0 {
		t.Fatalf("expected 0 due servers after sweep, got %v (err=%v)", dueAfter, err)
	}

	// Verify Start/Stop lifecycle exits cleanly and cryptoJitter bounds hold.
	if j := cryptoJitter(10 * time.Millisecond); j < 0 || j >= 10*time.Millisecond {
		t.Fatalf("cryptoJitter out of bounds: %v", j)
	}
	sched.Start(ctx)
	stopCtx, stopCancel := context.WithTimeout(ctx, 5*time.Second)
	defer stopCancel()
	if err := sched.Stop(stopCtx); err != nil {
		t.Fatalf("Scheduler.Stop: %v", err)
	}
}

func TestRunnerListeningPortsReaderAndDriftIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	srvID := seedTestServer(t, db, "netdrift-01", "10.70.0.1", "Debian 12")

	// Seed server_network_snapshots with both loopback and non-loopback sockets.
	initialPayload := `{
		"schemaVersion": 1,
		"socketsCapability": "available",
		"sockets": [
			{"protocol": "tcp", "address": "127.0.0.1", "port": 5432, "scope": "loopback"},
			{"protocol": "tcp", "address": "::1", "port": 6379, "scope": "loopback"},
			{"protocol": "tcp", "address": "localhost", "port": 8080, "scope": "private"},
			{"protocol": "tcp", "address": "0.0.0.0", "port": 22, "scope": "wildcard"},
			{"protocol": "tcp", "address": "::", "port": 443, "scope": "wildcard"}
		]
	}`
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_network_snapshots (
			server_id, overall_status, sockets_capability, firewall_capability,
			firewall_backend, firewall_status, payload_json, collected_at, updated_at
		) VALUES ($1, 'healthy', 'available', 'available', 'ufw', 'active', $2::jsonb, NOW(), NOW())`,
		srvID, initialPayload,
	); err != nil {
		t.Fatalf("seed network snapshot: %v", err)
	}

	portsReader := SQLListeningPortsReader{DB: db}
	ports, err := portsReader.LatestPublicListeningPorts(ctx, srvID)
	if err != nil {
		t.Fatalf("LatestPublicListeningPorts: %v", err)
	}
	if len(ports) != 2 || ports[0] != "tcp:0.0.0.0:22" || ports[1] != "tcp::::443" {
		t.Fatalf("ports = %v, want [tcp:0.0.0.0:22 tcp::::443] (loopback filtered)", ports)
	}

	now := time.Now().UTC().Truncate(time.Second)
	store := NewStore(db)
	store.now = func() time.Time { return now }
	exec := &mockCommandRunner{outputs: map[int64]string{srvID: fixtureDebian12Hardened}}
	runner := NewRunner(RunnerOptions{
		Store:          store,
		Exec:           exec,
		ListeningPorts: portsReader,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:            func() time.Time { return now },
	})

	// Audit 1 auto-baselines with [tcp:0.0.0.0:22, tcp::::443] -> drift=false.
	snap1, err := runner.AuditServer(ctx, srvID)
	if err != nil {
		t.Fatalf("AuditServer 1: %v", err)
	}
	if snap1.DriftDetected || len(snap1.PostureFacts.ListeningPorts) != 2 {
		t.Fatalf("audit 1 unexpected drift=%v ports=%v", snap1.DriftDetected, snap1.PostureFacts.ListeningPorts)
	}

	// Update network snapshot to expose public port 3306 -> Audit 2 MUST flag network.listening_ports_added!
	updatedPayload := `{
		"schemaVersion": 1,
		"socketsCapability": "available",
		"sockets": [
			{"protocol": "tcp", "address": "127.0.0.1", "port": 5432, "scope": "loopback"},
			{"protocol": "tcp", "address": "0.0.0.0", "port": 22, "scope": "wildcard"},
			{"protocol": "tcp", "address": "::", "port": 443, "scope": "wildcard"},
			{"protocol": "tcp", "address": "0.0.0.0", "port": 3306, "scope": "wildcard"}
		]
	}`
	if _, err := db.ExecContext(ctx, `UPDATE server_network_snapshots SET payload_json = $1::jsonb WHERE server_id = $2`, updatedPayload, srvID); err != nil {
		t.Fatalf("update network snapshot: %v", err)
	}

	snap2, err := runner.AuditServer(ctx, srvID)
	if err != nil {
		t.Fatalf("AuditServer 2: %v", err)
	}
	if !snap2.DriftDetected {
		t.Fatalf("expected posture drift on newly exposed public port 3306")
	}
	foundPortDrift := false
	for _, d := range snap2.DriftSummary {
		if d.Field == "network.listening_ports_added" && strings.Contains(d.Current, "tcp:0.0.0.0:3306") {
			foundPortDrift = true
		}
	}
	if !foundPortDrift {
		t.Fatalf("expected network.listening_ports_added drift entry, got %+v", snap2.DriftSummary)
	}
}
