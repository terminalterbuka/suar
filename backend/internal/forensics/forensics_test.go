package forensics

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"suar/internal/audit"
	"suar/internal/database"
)

type funcRunner struct {
	fn func(ctx context.Context, serverID int64, command string, maxBytes int) (string, error)
}

func (f funcRunner) Run(ctx context.Context, serverID int64, command string, maxBytes int) (string, error) {
	return f.fn(ctx, serverID, command, maxBytes)
}

type failingAudit struct{ err error }

func (f failingAudit) InsertTx(_ context.Context, _ *sql.Tx, _ audit.Event) error { return f.err }

func TestParseSectionsAndUTF8Truncation(t *testing.T) {
	raw := strings.Join([]string{
		"===SUAR_SECTION:uptime_load===",
		"12:00:00 up 5 days, load average: 1.25, 0.90, 0.70",
		"===SUAR_SECTION:top_cpu===",
		"PID USER %CPU COMM",
		"101 app 99.2 worker",
		"===SUAR_SECTION:sockets_logs===",
		"Total: 42",
	}, "\n")

	secs, byteSize, truncated := ParseSections(raw, MaxSnapshotBytes)
	if truncated || len(secs) != 3 || byteSize <= 0 || byteSize > MaxSnapshotBytes {
		t.Fatalf("unexpected parse: secs=%d byteSize=%d truncated=%v", len(secs), byteSize, truncated)
	}
	if secs[0].Key != "uptime_load" || secs[0].Title != "Load & Uptime" {
		t.Fatalf("unexpected section 0: %+v", secs[0])
	}

	// Empty output
	emptySecs, emptySize, emptyTrunc := ParseSections("   ", MaxSnapshotBytes)
	if len(emptySecs) != 0 || emptySize != 2 || emptyTrunc {
		t.Fatalf("empty parse: %+v %d %v", emptySecs, emptySize, emptyTrunc)
	}

	// Raw fallback without delimiters
	rawSecs, _, _ := ParseSections("plain diagnostic output", MaxSnapshotBytes)
	if len(rawSecs) != 1 || rawSecs[0].Key != "raw" {
		t.Fatalf("fallback parse: %+v", rawSecs)
	}

	// Multi-byte UTF-8 truncation at 32 KiB cap
	big := "===SUAR_SECTION:top_cpu===\n" + strings.Repeat("🔥cpu-load-", 5000)
	truncSecs, truncSize, isTrunc := ParseSections(big, MaxSnapshotBytes)
	if !isTrunc || truncSize > MaxSnapshotBytes {
		t.Fatalf("expected truncated <= %d, got size=%d truncated=%v", MaxSnapshotBytes, truncSize, isTrunc)
	}
	for _, s := range truncSecs {
		if !utf8.ValidString(s.Output) {
			t.Fatalf("section %s output is not valid UTF-8 after truncation", s.Key)
		}
	}

	// Tiny maxBytes safety truncation
	s2, tr2 := TruncateUTF8("hello🚀world", 7)
	if !tr2 || !utf8.ValidString(s2) || len(s2) > 7 {
		t.Fatalf("TruncateUTF8 invalid: %q len=%d trunc=%v", s2, len(s2), tr2)
	}
}

func TestValidatePostmortemInputAndSanitizeError(t *testing.T) {
	got, err := ValidatePostmortemInput(UpsertPostmortemInput{
		Status:      "",
		Summary:     "  CPU spike  ",
		RootCause:   "Runaway cron",
		Impact:      "5m latency",
		Remediation: "Added lock",
		Notes:       "Timeline ok",
	})
	if err != nil || got.Status != PostmortemStatusDraft || got.Summary != "CPU spike" {
		t.Fatalf("valid draft failed: %+v err=%v", got, err)
	}

	if _, err := ValidatePostmortemInput(UpsertPostmortemInput{Status: "published"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bad status, got %v", err)
	}
	if _, err := ValidatePostmortemInput(UpsertPostmortemInput{Summary: strings.Repeat("x", MaxSummaryRunes+1)}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for long summary, got %v", err)
	}
	if _, err := ValidatePostmortemInput(UpsertPostmortemInput{Notes: strings.Repeat("n", MaxSectionRunes+1)}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for long notes, got %v", err)
	}

	if SanitizeError(nil) != "" {
		t.Fatal("nil error should return empty string")
	}
	if !strings.Contains(SanitizeError(context.DeadlineExceeded), "timed out") {
		t.Fatalf("unexpected deadline msg: %s", SanitizeError(context.DeadlineExceeded))
	}
	if !strings.Contains(SanitizeError(context.Canceled), "canceled") {
		t.Fatalf("unexpected cancel msg: %s", SanitizeError(context.Canceled))
	}
	if !strings.Contains(SanitizeError(errors.New("dial tcp: connection refused")), "unreachable") {
		t.Fatalf("unexpected conn refused msg: %s", SanitizeError(errors.New("dial tcp: connection refused")))
	}
	if !strings.Contains(SanitizeError(errors.New("ssh: host key mismatch")), "host key") {
		t.Fatalf("unexpected host key msg: %s", SanitizeError(errors.New("ssh: host key mismatch")))
	}
	if !strings.Contains(SanitizeError(errors.New("ssh: unable to authenticate")), "authentication") {
		t.Fatalf("unexpected auth msg: %s", SanitizeError(errors.New("ssh: unable to authenticate")))
	}
	if SanitizeError(errors.New("secret-password-leak")) != "SSH diagnostic command failed" {
		t.Fatalf("generic error leaked details: %s", SanitizeError(errors.New("secret-password-leak")))
	}
}

func TestCollectorSemaphoreConcurrencyCapAndTimeoutAndShutdown(t *testing.T) {
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("semaphore caps concurrent captures at MaxConcurrent=3", func(t *testing.T) {
		var active atomic.Int32
		var maxSeen atomic.Int32
		var completed atomic.Int32
		startedCh := make(chan struct{}, 8)
		releaseCh := make(chan struct{})

		col := NewCollector(CollectorOptions{
			Log:            discardLog,
			MaxConcurrent:  3,
			QueueSize:      16,
			CaptureTimeout: 5 * time.Second,
			ServerCooldown: 0,
			Runner: funcRunner{fn: func(ctx context.Context, serverID int64, _ string, _ int) (string, error) {
				cur := active.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}
				startedCh <- struct{}{}
				select {
				case <-releaseCh:
				case <-ctx.Done():
				}
				active.Add(-1)
				completed.Add(1)
				return "===SUAR_SECTION:uptime_load===\nup 1 day", nil
			}},
		})
		col.Start()

		for i := int64(1); i <= 8; i++ {
			if !col.Enqueue(CaptureRequest{EventID: i, ServerID: i, RuleName: "cpu_high", Condition: "cpu_high", Severity: "critical"}) {
				t.Fatalf("enqueue %d failed", i)
			}
		}

		// Wait for the first 3 semaphore slots to fill deterministically.
		for i := 0; i < 3; i++ {
			select {
			case <-startedCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for 3 workers to start")
			}
		}
		if got := active.Load(); got > 3 {
			t.Fatalf("active workers = %d, want <= 3", got)
		}

		// Release all workers and wait for clean Stop.
		close(releaseCh)
		for i := 0; i < 5; i++ {
			select {
			case <-startedCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for remaining workers")
			}
		}

		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := col.Stop(stopCtx); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if got := maxSeen.Load(); got > 3 {
			t.Fatalf("max observed concurrency = %d, want <= 3", got)
		}
		if col.Enqueue(CaptureRequest{EventID: 99, ServerID: 99}) {
			t.Fatal("enqueue after Stop should return false")
		}
	})

	t.Run("per-capture timeout marks snapshot failed", func(t *testing.T) {
		col := NewCollector(CollectorOptions{
			Log:            discardLog,
			MaxConcurrent:  2,
			CaptureTimeout: 30 * time.Millisecond,
			ServerCooldown: 0,
			Runner: funcRunner{fn: func(ctx context.Context, _ int64, _ string, _ int) (string, error) {
				<-ctx.Done()
				return "", ctx.Err()
			}},
		})
		snap := col.CaptureNow(context.Background(), CaptureRequest{
			EventID:   10,
			ServerID:  1,
			RuleName:  "cpu_high",
			Condition: "cpu_high",
			Severity:  "warning",
		})
		if snap.Status != StatusFailed || !strings.Contains(snap.Summary, "timed out") {
			t.Fatalf("expected failed timeout snapshot, got %+v", snap)
		}
	})

	t.Run("offline condition skipped and cooldown dedup works", func(t *testing.T) {
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		var calls atomic.Int32
		col := NewCollector(CollectorOptions{
			Log:            discardLog,
			Clock:          func() time.Time { return now },
			ServerCooldown: 60 * time.Second,
			Runner: funcRunner{fn: func(_ context.Context, _ int64, _ string, _ int) (string, error) {
				calls.Add(1)
				return "===SUAR_SECTION:uptime_load===\nup 2 days", nil
			}},
		})

		// Offline condition skips SSH capture immediately.
		skipped := col.CaptureNow(context.Background(), CaptureRequest{
			EventID: 1, ServerID: 5, Condition: "server_offline",
		})
		if skipped.Status != StatusSkipped || calls.Load() != 0 {
			t.Fatalf("offline should skip: %+v calls=%d", skipped, calls.Load())
		}

		// First real capture succeeds.
		cap1 := col.CaptureNow(context.Background(), CaptureRequest{
			EventID: 2, ServerID: 5, Condition: "cpu_high",
		})
		if cap1.Status != StatusCaptured || calls.Load() != 1 {
			t.Fatalf("first capture failed: %+v", cap1)
		}

		// Second capture within 60s cooldown is skipped.
		cap2 := col.CaptureNow(context.Background(), CaptureRequest{
			EventID: 3, ServerID: 5, Condition: "memory_high",
		})
		if cap2.Status != StatusSkipped || calls.Load() != 1 {
			t.Fatalf("cooldown capture should skip: %+v calls=%d", cap2, calls.Load())
		}
	})

	t.Run("partial output on error persists status=partial", func(t *testing.T) {
		col := NewCollector(CollectorOptions{
			Log:            discardLog,
			ServerCooldown: 0,
			Runner: funcRunner{fn: func(_ context.Context, _ int64, _ string, _ int) (string, error) {
				return "===SUAR_SECTION:uptime_load===\nup 3 days", errors.New("exit status 1")
			}},
		})
		snap := col.CaptureNow(context.Background(), CaptureRequest{
			EventID: 4, ServerID: 6, Condition: "disk_high",
		})
		if snap.Status != StatusPartial || len(snap.Sections) != 1 {
			t.Fatalf("expected partial snapshot, got %+v", snap)
		}
	})
}

func TestRenderPostmortemMarkdown(t *testing.T) {
	fired := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	resolved := fired.Add(15*time.Minute + 30*time.Second)
	ev := AlertEvent{
		ID:             77,
		RuleName:       "High CPU",
		Condition:      "cpu_high",
		Severity:       "critical",
		ServerID:       3,
		ServerName:     "api-01",
		ServerHostname: "10.0.0.3",
		Summary:        "CPU 98%",
		FiredAt:        fired,
		ResolvedAt:     &resolved,
	}
	pm := &Postmortem{
		Status:      PostmortemStatusFinal,
		Summary:     "Worker loop saturated CPU.",
		RootCause:   "Missing backoff on queue retry.",
		Impact:      "Elevated API latency for 15m.",
		Remediation: "Deployed hotfix v1.2.3.",
		Notes:       "08:00 Alert fired\n08:15 Fix deployed",
		UpdatedAt:   resolved,
	}
	snap := &Snapshot{
		Status:     StatusCaptured,
		CapturedAt: fired.Add(2 * time.Second),
		DurationMS: 420,
		Truncated:  true,
		ByteSize:   1024,
		Summary:    "Captured diagnostic snapshot (truncated to 32 KiB)",
		Sections: []Section{
			{
				Key:       "sockets_logs",
				Title:     "Sockets & Recent Errors",
				Output:    "error log with ```triple backticks``` inside",
				Truncated: true,
			},
		},
	}

	md := RenderPostmortemMarkdown(ev, pm, snap)
	for _, want := range []string{
		"# Incident Postmortem — Event #77",
		"api-01 (10.0.0.3)",
		"15m 30s",
		"Worker loop saturated CPU.",
		"Missing backoff on queue retry.",
		"truncated to the 32 KiB safety cap",
		"````text", // Escaped with 4 backticks because output contains ```
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}

	// Empty postmortem + nil snapshot
	mdEmpty := RenderPostmortemMarkdown(AlertEvent{ID: 78, ServerName: "db-01", RuleName: "Disk", Severity: "warning", FiredAt: fired}, nil, nil)
	if !strings.Contains(mdEmpty, "No operator postmortem") || !strings.Contains(mdEmpty, "No forensic snapshot") {
		t.Fatalf("empty markdown unexpected:\n%s", mdEmpty)
	}
}

func TestStoreMigration0033AndCRUDDB(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	var userID, srv1, srv2 int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('forensics-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('fn-srv-1', '10.9.0.1', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&srv1); err != nil {
		t.Fatalf("seed srv1: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('fn-srv-2', '10.9.0.2', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&srv2); err != nil {
		t.Fatalf("seed srv2: %v", err)
	}

	auditStore := audit.NewStore(db)
	store := NewStore(db, auditStore, func() time.Time { return now })

	ev1, err := store.CreateEvent(ctx, nil, "CPU High", "cpu_high", "critical", srv1, "fn-srv-1", "CPU 95%", now)
	if err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	ev2, err := store.CreateEvent(ctx, nil, "Mem High", "memory_high", "warning", srv2, "fn-srv-2", "Mem 91%", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("CreateEvent 2: %v", err)
	}

	// Migration 0033 CHECK constraints
	if _, err := db.ExecContext(ctx, `
		INSERT INTO forensic_snapshots (event_id, server_id, status, byte_size)
		VALUES ($1, $2, 'captured', 40000)`, ev1, srv1); err == nil {
		t.Fatal("expected CHECK constraint failure for byte_size > 32768")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO forensic_snapshots (event_id, server_id, status)
		VALUES ($1, $2, 'bogus')`, ev1, srv1); err == nil {
		t.Fatal("expected CHECK constraint failure for invalid snapshot status")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO incident_postmortems (event_id, server_id, status)
		VALUES ($1, $2, 'archived')`, ev1, srv1); err == nil {
		t.Fatal("expected CHECK constraint failure for invalid postmortem status")
	}

	// Save & Get Snapshot
	savedSnap, err := store.SaveSnapshot(ctx, Snapshot{
		EventID:    ev1,
		ServerID:   srv1,
		RuleName:   "CPU High",
		Severity:   "critical",
		Status:     StatusCaptured,
		CapturedAt: now,
		DurationMS: 210,
		Summary:    "Captured",
		Sections:   []Section{{Key: "uptime_load", Title: "Load & Uptime", Output: "load 4.0"}},
	})
	if err != nil || savedSnap.ID == 0 {
		t.Fatalf("SaveSnapshot: %+v err=%v", savedSnap, err)
	}
	gotSnap, err := store.GetSnapshotByEventID(ctx, ev1)
	if err != nil || len(gotSnap.Sections) != 1 {
		t.Fatalf("GetSnapshotByEventID: %+v err=%v", gotSnap, err)
	}
	if _, err := store.GetSnapshotByEventID(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing snapshot, got %v", err)
	}
	snapsBySrv, err := store.ListSnapshotsByServer(ctx, srv1, 10)
	if err != nil || len(snapsBySrv) != 1 {
		t.Fatalf("ListSnapshotsByServer: len=%d err=%v", len(snapsBySrv), err)
	}

	// UpsertPostmortem (insert + update) + audit check
	pm1, err := store.UpsertPostmortem(ctx, ev1, srv1, &userID, UpsertPostmortemInput{
		Status:  PostmortemStatusDraft,
		Summary: "Initial draft",
	})
	if err != nil || pm1.Status != PostmortemStatusDraft {
		t.Fatalf("UpsertPostmortem insert: %+v err=%v", pm1, err)
	}
	pm2, err := store.UpsertPostmortem(ctx, ev1, srv1, &userID, UpsertPostmortemInput{
		Status:      PostmortemStatusFinal,
		Summary:     "Finalized",
		RootCause:   "Bug",
		Remediation: "Patched",
	})
	if err != nil || pm2.ID != pm1.ID || pm2.Status != PostmortemStatusFinal {
		t.Fatalf("UpsertPostmortem update: %+v err=%v", pm2, err)
	}

	// Event flags (has_forensics, has_postmortem) & scoped ListEvents
	gotEv1, err := store.GetEvent(ctx, ev1)
	if err != nil || !gotEv1.HasForensics || !gotEv1.HasPostmortem || gotEv1.PostmortemStatus != PostmortemStatusFinal {
		t.Fatalf("GetEvent flags mismatch: %+v err=%v", gotEv1, err)
	}
	allEvents, err := store.ListEvents(ctx, nil, 50)
	if err != nil || len(allEvents) != 2 {
		t.Fatalf("ListEvents all: len=%d err=%v", len(allEvents), err)
	}
	scopedEvents, err := store.ListEvents(ctx, []int64{srv2}, 50)
	if err != nil || len(scopedEvents) != 1 || scopedEvents[0].ID != ev2 {
		t.Fatalf("ListEvents scoped: %+v err=%v", scopedEvents, err)
	}

	// Fail-closed audit on UpsertPostmortem
	nilAuditStore := NewStore(db, nil, func() time.Time { return now })
	if _, err := nilAuditStore.UpsertPostmortem(ctx, ev2, srv2, &userID, UpsertPostmortemInput{Summary: "x"}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable for nil audit, got %v", err)
	}
	failAuditStore := NewStore(db, failingAudit{err: errors.New("audit down")}, func() time.Time { return now })
	if _, err := failAuditStore.UpsertPostmortem(ctx, ev2, srv2, &userID, UpsertPostmortemInput{Summary: "x"}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable for failing audit, got %v", err)
	}

	// Exercise Collector facade pass-throughs, RecordEventAndTrigger, ResolveOpenEvents, and Close.
	col := NewCollector(CollectorOptions{
		DB:             db,
		Audit:          auditStore,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:          func() time.Time { return now },
		MaxConcurrent:  2,
		QueueSize:      4,
		ServerCooldown: 0,
		Runner: funcRunner{fn: func(_ context.Context, _ int64, _ string, _ int) (string, error) {
			return "===SUAR_SECTION:uptime_load===\nup 10 days", nil
		}},
	})
	col.Start()
	ev3, err := col.RecordEventAndTrigger(ctx, nil, "Disk High", "disk_high", "warning", srv1, "fn-srv-1", "Disk 92%", now)
	if err != nil || ev3 == 0 {
		t.Fatalf("RecordEventAndTrigger: %d %v", ev3, err)
	}
	if err := col.ResolveOpenEvents(ctx, 0, srv1, now.Add(time.Minute)); err != nil {
		t.Fatalf("ResolveOpenEvents: %v", err)
	}
	if _, err := col.GetEvent(ctx, ev3); err != nil {
		t.Fatalf("Collector.GetEvent: %v", err)
	}
	if evs, err := col.ListEvents(ctx, []int64{srv1}, 10); err != nil || len(evs) == 0 {
		t.Fatalf("Collector.ListEvents: %d %v", len(evs), err)
	}
	if _, err := col.UpsertPostmortem(ctx, ev3, srv1, &userID, UpsertPostmortemInput{Status: PostmortemStatusDraft, Summary: "via collector"}); err != nil {
		t.Fatalf("Collector.UpsertPostmortem: %v", err)
	}
	if _, err := col.GetPostmortemByEventID(ctx, ev3); err != nil {
		t.Fatalf("Collector.GetPostmortemByEventID: %v", err)
	}
	if _, err := col.GetSnapshotByEventID(ctx, ev1); err != nil {
		t.Fatalf("Collector.GetSnapshotByEventID: %v", err)
	}
	if err := col.Close(); err != nil {
		t.Fatalf("Collector.Close: %v", err)
	}

	// Edge cases: nil runner, canceled context, invalid Enqueue, tiny maxBytes truncation.
	colNilRunner := NewCollector(CollectorOptions{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if snap := colNilRunner.CaptureNow(ctx, CaptureRequest{EventID: 1, ServerID: 1, Condition: "cpu_high"}); snap.Status != StatusSkipped {
		t.Fatalf("nil runner should skip: %+v", snap)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if snap := colNilRunner.CaptureNow(canceledCtx, CaptureRequest{EventID: 1, ServerID: 1, Condition: "cpu_high"}); snap.Status != StatusFailed {
		t.Fatalf("canceled ctx should fail: %+v", snap)
	}
	if colNilRunner.Enqueue(CaptureRequest{EventID: 0, ServerID: 1}) {
		t.Fatal("invalid EventID should not enqueue")
	}
	if secs, sz, tr := ParseSections("===SUAR_SECTION:a===\n1234567890\n===SUAR_SECTION:b===\n1234567890", 60); !tr || sz > 60 {
		t.Fatalf("tiny maxBytes truncation failed: secs=%d sz=%d tr=%v", len(secs), sz, tr)
	}
}

var _ sync.Locker = (*sync.Mutex)(nil)
