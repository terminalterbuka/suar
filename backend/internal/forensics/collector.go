package forensics

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// CollectorOptions configures the bounded auto-forensics worker pool.
type CollectorOptions struct {
	DB             *sql.DB
	Audit          auditWriter
	Runner         CommandRunner
	Log            *slog.Logger
	Clock          func() time.Time
	MaxConcurrent  int
	QueueSize      int
	CaptureTimeout time.Duration
	ServerCooldown time.Duration
}

// Collector manages non-blocking, semaphore-bounded SSH forensic snapshot capture
// and postmortem CRUD with zero global mutable state.
type Collector struct {
	store          *Store
	runner         CommandRunner
	log            *slog.Logger
	now            func() time.Time
	maxConcurrent  int
	captureTimeout time.Duration
	serverCooldown time.Duration

	sem   chan struct{}
	queue chan CaptureRequest

	mu          sync.Mutex
	started     bool
	stopped     bool
	lastCapture map[int64]time.Time
	bgCtx       context.Context
	bgCancel    context.CancelFunc
	wg          sync.WaitGroup
}

// NewCollector constructs a forensics Collector. Call Start() to activate
// background workers and Stop(ctx) / Close() during shutdown.
func NewCollector(opts CollectorOptions) *Collector {
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	maxConc := opts.MaxConcurrent
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrent
	}
	qSize := opts.QueueSize
	if qSize <= 0 {
		qSize = DefaultQueueSize
	}
	timeout := opts.CaptureTimeout
	if timeout <= 0 {
		timeout = DefaultCaptureTimeout
	}
	cooldown := opts.ServerCooldown
	if cooldown < 0 {
		cooldown = 0
	}
	var store *Store
	if opts.DB != nil {
		store = NewStore(opts.DB, opts.Audit, clock)
	}
	return &Collector{
		store:          store,
		runner:         opts.Runner,
		log:            log,
		now:            clock,
		maxConcurrent:  maxConc,
		captureTimeout: timeout,
		serverCooldown: cooldown,
		sem:            make(chan struct{}, maxConc),
		queue:          make(chan CaptureRequest, qSize),
		lastCapture:    make(map[int64]time.Time),
	}
}

// Store returns the underlying persistence Store.
func (c *Collector) Store() *Store { return c.store }

// Start launches the background dispatch loop once.
func (c *Collector) Start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started || c.stopped {
		return
	}
	c.bgCtx, c.bgCancel = context.WithCancel(context.Background())
	c.started = true
	c.wg.Add(1)
	go c.dispatchLoop()
}

// Stop cancels in-flight captures and waits for all worker goroutines to exit
// or ctx to expire.
func (c *Collector) Stop(ctx context.Context) error {
	c.mu.Lock()
	c.stopped = true
	cancel := c.bgCancel
	started := c.started
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if !started {
		return nil
	}

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops the collector using a bounded 5-second drain deadline.
func (c *Collector) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.Stop(ctx)
}

// Enqueue submits a forensic capture job without blocking the caller.
// Returns false if the collector is not running, stopping, or the queue is full.
func (c *Collector) Enqueue(req CaptureRequest) bool {
	if req.EventID <= 0 || req.ServerID <= 0 {
		return false
	}
	c.mu.Lock()
	running := c.started && !c.stopped
	c.mu.Unlock()
	if !running {
		return false
	}

	select {
	case c.queue <- req:
		return true
	default:
		if c.log != nil {
			c.log.Warn("forensics capture queue full; skipping event", "event_id", req.EventID, "server_id", req.ServerID)
		}
		return false
	}
}

func (c *Collector) dispatchLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.bgCtx.Done():
			return
		case req := <-c.queue:
			// Acquire bounded concurrency semaphore before spawning worker.
			select {
			case <-c.bgCtx.Done():
				return
			case c.sem <- struct{}{}:
			}
			c.wg.Add(1)
			go func(r CaptureRequest) {
				defer c.wg.Done()
				defer func() { <-c.sem }()
				c.executeCapture(c.bgCtx, r)
			}(req)
		}
	}
}

// CaptureNow executes a single capture synchronously (respecting semaphore and timeout).
func (c *Collector) CaptureNow(ctx context.Context, req CaptureRequest) Snapshot {
	if err := ctx.Err(); err != nil {
		return Snapshot{
			EventID:    req.EventID,
			ServerID:   req.ServerID,
			RuleName:   req.RuleName,
			Severity:   req.Severity,
			Status:     StatusFailed,
			CapturedAt: c.now().UTC(),
			Summary:    SanitizeError(err),
			Sections:   []Section{},
		}
	}
	select {
	case <-ctx.Done():
		return Snapshot{
			EventID:    req.EventID,
			ServerID:   req.ServerID,
			RuleName:   req.RuleName,
			Severity:   req.Severity,
			Status:     StatusFailed,
			CapturedAt: c.now().UTC(),
			Summary:    SanitizeError(ctx.Err()),
			Sections:   []Section{},
		}
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	}
	return c.executeCapture(ctx, req)
}

func isUnreachableCondition(condition string) bool {
	cond := strings.ToLower(strings.TrimSpace(condition))
	return cond == "server_offline" || cond == "server_unreachable"
}

func (c *Collector) claimCooldownSlot(serverID int64, now time.Time) bool {
	if c.serverCooldown <= 0 {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.lastCapture[serverID]; ok && now.Sub(last) < c.serverCooldown {
		return false
	}
	c.lastCapture[serverID] = now
	return true
}

func (c *Collector) executeCapture(ctx context.Context, req CaptureRequest) Snapshot {
	startedAt := c.now().UTC()
	snap := Snapshot{
		EventID:    req.EventID,
		ServerID:   req.ServerID,
		RuleName:   req.RuleName,
		Severity:   req.Severity,
		CapturedAt: startedAt,
		Sections:   []Section{},
	}

	if isUnreachableCondition(req.Condition) {
		snap.Status = StatusSkipped
		snap.Summary = "Skipped SSH capture: host reported offline"
		return c.persistSnapshot(ctx, snap)
	}

	if c.runner == nil {
		snap.Status = StatusSkipped
		snap.Summary = "Skipped SSH capture: command runner unavailable"
		return c.persistSnapshot(ctx, snap)
	}

	if !c.claimCooldownSlot(req.ServerID, startedAt) {
		snap.Status = StatusSkipped
		snap.Summary = "Skipped SSH capture: recent snapshot within cooldown window"
		return c.persistSnapshot(ctx, snap)
	}

	capCtx, cancel := context.WithTimeout(ctx, c.captureTimeout)
	defer cancel()

	t0 := time.Now()
	raw, err := c.runner.Run(capCtx, req.ServerID, ForensicCommand, MaxSnapshotBytes)
	snap.DurationMS = int(time.Since(t0).Milliseconds())
	snap.CapturedAt = c.now().UTC()

	if err != nil {
		if strings.TrimSpace(raw) != "" {
			sections, byteSize, truncated := ParseSections(raw, MaxSnapshotBytes)
			snap.Sections = sections
			snap.ByteSize = byteSize
			snap.Truncated = truncated
			snap.Status = StatusPartial
			snap.Summary = SanitizeError(err)
		} else {
			snap.Status = StatusFailed
			snap.Summary = SanitizeError(err)
		}
		return c.persistSnapshot(ctx, snap)
	}

	sections, byteSize, truncated := ParseSections(raw, MaxSnapshotBytes)
	snap.Sections = sections
	snap.ByteSize = byteSize
	snap.Truncated = truncated
	snap.Status = StatusCaptured
	if truncated {
		snap.Summary = "Captured diagnostic snapshot (truncated to 32 KiB)"
	} else {
		snap.Summary = "Captured diagnostic snapshot"
	}
	return c.persistSnapshot(ctx, snap)
}

func (c *Collector) persistSnapshot(ctx context.Context, snap Snapshot) Snapshot {
	if c.store == nil {
		return snap
	}
	saveCtx := ctx
	if saveCtx.Err() != nil {
		// Allow persisting final failed/canceled status briefly if parent context just timed out.
		var cancel context.CancelFunc
		saveCtx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
	}
	saved, err := c.store.SaveSnapshot(saveCtx, snap)
	if err != nil {
		if c.log != nil {
			c.log.Warn("persist forensic snapshot failed", "event_id", snap.EventID, "server_id", snap.ServerID, "error", err)
		}
		return snap
	}
	return saved
}

// RecordEventAndTrigger records an alert_events row on OK->Firing and enqueues
// an async forensic snapshot capture.
func (c *Collector) RecordEventAndTrigger(ctx context.Context, ruleID *int64, ruleName, condition, severity string, serverID int64, serverName, summary string, firedAt time.Time) (int64, error) {
	if c.store == nil {
		return 0, nil
	}
	eventID, err := c.store.CreateEvent(ctx, ruleID, ruleName, condition, severity, serverID, serverName, summary, firedAt)
	if err != nil {
		return 0, err
	}
	c.Enqueue(CaptureRequest{
		EventID:   eventID,
		ServerID:  serverID,
		RuleName:  ruleName,
		Condition: condition,
		Severity:  severity,
	})
	return eventID, nil
}

// ResolveOpenEvents marks open alert_events for (ruleID, serverID) resolved.
func (c *Collector) ResolveOpenEvents(ctx context.Context, ruleID, serverID int64, resolvedAt time.Time) error {
	if c.store == nil {
		return nil
	}
	return c.store.ResolveOpenEvents(ctx, ruleID, serverID, resolvedAt)
}

// GetEvent returns an alert event by ID.
func (c *Collector) GetEvent(ctx context.Context, eventID int64) (AlertEvent, error) {
	return c.store.GetEvent(ctx, eventID)
}

// ListEvents returns recent alert events, optionally filtered to serverIDs.
func (c *Collector) ListEvents(ctx context.Context, serverIDs []int64, limit int) ([]AlertEvent, error) {
	return c.store.ListEvents(ctx, serverIDs, limit)
}

// GetSnapshotByEventID returns the forensic snapshot for eventID.
func (c *Collector) GetSnapshotByEventID(ctx context.Context, eventID int64) (Snapshot, error) {
	return c.store.GetSnapshotByEventID(ctx, eventID)
}

// GetPostmortemByEventID returns the postmortem for eventID.
func (c *Collector) GetPostmortemByEventID(ctx context.Context, eventID int64) (Postmortem, error) {
	return c.store.GetPostmortemByEventID(ctx, eventID)
}

// UpsertPostmortem validates, upserts, and audits an incident postmortem.
func (c *Collector) UpsertPostmortem(ctx context.Context, eventID, serverID int64, actorID *int64, in UpsertPostmortemInput) (Postmortem, error) {
	return c.store.UpsertPostmortem(ctx, eventID, serverID, actorID, in)
}
