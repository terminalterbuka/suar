package monitorsvc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"suar/internal/audit"
	"suar/internal/monitoring"
	"suar/internal/server"
)

// auditTimeout bounds best-effort completion/failure audit independently of
// the job context so a post-commit cancellation cannot extend worker drain.
const auditTimeout = 2 * time.Second

const telemetryPruneBatchSize = 5000

// Service owns all Gate 2 concurrency state. Constructors start no goroutine.
type Service struct {
	opts Options
	now  Clock

	monitorCtx    context.Context
	cancelMonitor context.CancelFunc
	schedCtx      context.Context
	cancelSched   context.CancelFunc

	mu sync.Mutex

	inflight         map[int64]*job
	cooldowns        map[int64]time.Time
	lastJob          map[int64]JobView
	lastCapabilities map[int64]time.Time

	slotsScheduled chan struct{}
	slotsOnDemand  chan struct{}
	jobs           chan *job
	wake           chan struct{}

	serverGetter     ServerGetter
	existenceChecker ServerExistenceChecker
	snapshotStore    SnapshotStore
	auditWriter      AuditWriter
	queueClosed      bool
	shuttingDown     bool

	scanActive   bool
	refilling    bool
	retryPending bool
	cursorID     int64

	reservationWG sync.WaitGroup
	schedulerWG   sync.WaitGroup
	workerWG      sync.WaitGroup

	// producerStarts counts scheduler producer registrations. It is a small
	// observability seam that lets tests prove Start is not duplicated.
	producerStarts atomic.Int32

	closeQueueOnce sync.Once
}

func NewService(opts Options, monitorCtx context.Context, cancelMonitor context.CancelFunc) *Service {
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.Retry == nil {
		opts.Retry = timerRetrySource{}
	}
	if opts.Jitter == nil {
		opts.Jitter = randJitterSource{}
	}
	if opts.CapabilitiesInterval <= 0 {
		opts.CapabilitiesInterval = 15 * time.Minute
	}
	if monitorCtx == nil {
		monitorCtx = context.Background()
	}
	schedCtx, cancelSched := context.WithCancel(context.WithoutCancel(monitorCtx))

	onDemand := opts.QueueSize / 4
	if onDemand < 1 {
		onDemand = 1
	}
	if onDemand > opts.QueueSize-1 {
		onDemand = opts.QueueSize - 1
	}
	scheduledCap := opts.QueueSize - onDemand

	checker := opts.ExistenceChecker
	if checker == nil && opts.Getter != nil {
		if c, ok := opts.Getter.(ServerExistenceChecker); ok {
			checker = c
		}
	}

	s := &Service{
		opts:             opts,
		serverGetter:     opts.Getter,
		existenceChecker: checker,
		snapshotStore:    opts.SnapshotStore,
		auditWriter:      opts.AuditWriter,
		now:              opts.Clock,
		monitorCtx:       monitorCtx,
		cancelMonitor:    cancelMonitor,
		schedCtx:         schedCtx,
		cancelSched:      cancelSched,
		inflight:         make(map[int64]*job),
		cooldowns:        make(map[int64]time.Time),
		lastJob:          make(map[int64]JobView),
		lastCapabilities: make(map[int64]time.Time),
		slotsScheduled:   make(chan struct{}, scheduledCap),
		slotsOnDemand:    make(chan struct{}, onDemand),
		jobs:             make(chan *job, opts.QueueSize),
		wake:             make(chan struct{}, 1),
	}
	for i := 0; i < scheduledCap; i++ {
		s.slotsScheduled <- struct{}{}
	}
	for i := 0; i < onDemand; i++ {
		s.slotsOnDemand <- struct{}{}
	}
	return s
}

func (s *Service) Context() context.Context          { return s.monitorCtx }
func (s *Service) SchedulerContext() context.Context { return s.schedCtx }

// newJobIDs generates a unique job ID and a stable correlation ID from one
// 32-byte random source. A failure is returned, never substituted with an
// empty or predictable value.
func newJobIDs() (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrJobIDGeneration, err)
	}
	return hex.EncodeToString(buf[:16]), hex.EncodeToString(buf[16:]), nil
}

func (s *Service) beginProducer() {
	s.producerStarts.Add(1)
	s.schedulerWG.Add(1)
}
func (s *Service) endProducer() { s.schedulerWG.Done() }

// ProducerStarts reports how many scheduler producers were registered. A
// correctly started service reports exactly one, even if Start is repeated.
func (s *Service) ProducerStarts() int { return int(s.producerStarts.Load()) }

// InflightCount reports the number of jobs currently reserved, queued or
// running. It is bounded by the configured queue size.
func (s *Service) InflightCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.inflight)
}

// PollerStatus describes the collector's runtime state and configured cadence.
type PollerStatus struct {
	Enabled           bool
	Status            string
	IntervalSeconds   int
	StaleAfterSeconds int
	Inflight          int
}

// PollerStatus returns the current collector state and polling cadence.
func (s *Service) PollerStatus() PollerStatus {
	s.mu.Lock()
	shuttingDown := s.shuttingDown
	inflight := len(s.inflight)
	s.mu.Unlock()

	status := "running"
	if shuttingDown || s.producerStarts.Load() == 0 {
		status = "stopped"
	}
	return PollerStatus{
		Enabled:           true,
		Status:            status,
		IntervalSeconds:   int(s.opts.Interval / time.Second),
		StaleAfterSeconds: int(s.opts.StaleAfter / time.Second),
		Inflight:          inflight,
	}
}
func (s *Service) beginWorker() { s.workerWG.Add(1) }
func (s *Service) endWorker()   { s.workerWG.Done() }

func (s *Service) hasScheduledTokenLocked() bool { return len(s.slotsScheduled) > 0 }
func (s *Service) availableScheduledLocked() int { return len(s.slotsScheduled) }

func (s *Service) acquireTokenLocked(bucket tokenBucket) bool {
	switch bucket {
	case bucketScheduled:
		select {
		case <-s.slotsScheduled:
			return true
		default:
			return false
		}
	case bucketOnDemand:
		select {
		case <-s.slotsOnDemand:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func (s *Service) releaseTokenLocked(bucket tokenBucket) {
	switch bucket {
	case bucketScheduled:
		s.slotsScheduled <- struct{}{}
	case bucketOnDemand:
		s.slotsOnDemand <- struct{}{}
	}
}

func (s *Service) signalWakeLocked() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// ReserveManual either creates a new reserved manual job or joins an existing
// one. Every admitted handler receives exactly one Add/Done pair.
func (s *Service) ReserveManual(ctx context.Context, serverID int64) (*Reservation, error) {
	jobID, correlationID, err := newJobIDs()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.shuttingDown {
		s.mu.Unlock()
		return nil, ErrShuttingDown
	}
	if existing, ok := s.inflight[serverID]; ok {
		s.reservationWG.Add(1)
		var once sync.Once
		done := func() { once.Do(func() { s.reservationWG.Done() }) }
		s.mu.Unlock()
		return &Reservation{job: existing, service: s, owner: false, done: done}, nil
	}

	if finishedAt, ok := s.cooldowns[serverID]; ok && s.now().Sub(finishedAt) < s.opts.RefreshCooldown {
		s.mu.Unlock()
		return nil, ErrCooldown
	}
	if !s.acquireTokenLocked(bucketOnDemand) {
		s.mu.Unlock()
		return nil, ErrQueueFull
	}

	j := &job{
		id:            jobID,
		correlationID: correlationID,
		serverID:      serverID,
		source:        sourceOnDemand,
		state:         stateReserved,
		bucket:        bucketOnDemand,
		acceptedAt:    s.now(),
		decision:      make(chan struct{}),
	}
	s.inflight[serverID] = j
	s.reservationWG.Add(1)
	var once sync.Once
	done := func() { once.Do(func() { s.reservationWG.Done() }) }
	s.mu.Unlock()
	return &Reservation{job: j, service: s, owner: true, done: done}, nil
}

func (s *Service) acceptReservation(j *job) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shuttingDown || s.queueClosed {
		s.finalizeLocked(j, stateAborted, codeShuttingDown)
		return ErrShuttingDown
	}
	if j.state != stateReserved || j.finalized {
		return ErrInternalInvariant
	}
	return s.enqueueLocked(j)
}

// abortReservation is intentionally a no-op unless the job is still a
// reservation. Once accepted, the job is owned by the worker and its terminal
// state, cooldown and lastJob retention must not be touched by Abort.
func (s *Service) abortReservation(j *job, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j.finalized || j.state != stateReserved {
		return
	}
	s.finalizeLocked(j, stateAborted, reason)
}

func (s *Service) enqueueLocked(j *job) error {
	if s.queueClosed {
		s.finalizeLocked(j, stateAborted, codeInternal)
		return ErrInternalInvariant
	}
	select {
	case s.jobs <- j:
		j.state = statePending
		if !j.decisionSet {
			j.decisionValue = decision{Accepted: true, Job: j.view()}
			j.decisionSet = true
			close(j.decision)
		}
		return nil
	default:
		s.finalizeLocked(j, stateAborted, codeInternal)
		return ErrInternalInvariant
	}
}

func (s *Service) finalizeLocked(j *job, terminal jobState, code string) {
	if j.finalized {
		return
	}
	switch j.state {
	case stateNew, stateReserved:
		j.state = stateAborted
		if code != "" {
			c := code
			j.errorCode = &c
		}
		s.releaseTokenLocked(j.bucket)
		delete(s.inflight, j.serverID)
		if !j.decisionSet {
			j.decisionValue = decision{Accepted: false, Code: code}
			j.decisionSet = true
			close(j.decision)
		}
	case statePending, stateRunning:
		j.state = terminal
		now := s.now()
		j.finishedAt = &now
		if code != "" {
			c := code
			j.errorCode = &c
		}
		s.releaseTokenLocked(j.bucket)
		delete(s.inflight, j.serverID)
		s.cooldowns[j.serverID] = now
		s.lastJob[j.serverID] = j.view()
		if !j.decisionSet {
			j.decisionValue = decision{Accepted: true, Job: j.view()}
			j.decisionSet = true
			close(j.decision)
		}
	default:
		return
	}
	j.finalized = true
	if j.source == sourceScheduled && s.scanActive && !s.shuttingDown {
		s.signalWakeLocked()
	}
}

func (s *Service) newScheduledJobLocked(serverID int64) *job {
	if !s.acquireTokenLocked(bucketScheduled) {
		return nil
	}
	jobID, correlationID, err := newJobIDs()
	if err != nil {
		s.releaseTokenLocked(bucketScheduled)
		return nil
	}
	j := &job{
		id:            jobID,
		correlationID: correlationID,
		serverID:      serverID,
		source:        sourceScheduled,
		state:         stateNew,
		bucket:        bucketScheduled,
		acceptedAt:    s.now(),
		decision:      make(chan struct{}),
	}
	s.inflight[serverID] = j
	return j
}

func (s *Service) collectorsForJob(j *job) []monitoring.CollectorName {
	if j == nil || j.source == sourceOnDemand {
		return monitoring.AllCollectors
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.lastCapabilities[j.serverID]
	if !ok || s.now().Sub(last) >= s.opts.CapabilitiesInterval {
		return monitoring.AllCollectors
	}
	return monitoring.RoutineCollectors
}

func (s *Service) recordCapabilitiesCollected(serverID int64, res monitoring.EvaluationResult) {
	if res.CapabilityData == nil {
		return
	}
	s.mu.Lock()
	s.lastCapabilities[serverID] = s.now()
	s.mu.Unlock()
}

func (s *Service) LastJob(serverID int64) (JobView, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.lastJob[serverID]
	return v, ok
}

func (s *Service) CooldownActive(serverID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	finishedAt, ok := s.cooldowns[serverID]
	return ok && s.now().Sub(finishedAt) < s.opts.RefreshCooldown
}

// CooldownRemaining returns the remaining cooldown rounded up to whole
// seconds. It returns zero when no cooldown is active.
func (s *Service) CooldownRemaining(serverID int64) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	finishedAt, ok := s.cooldowns[serverID]
	if !ok {
		return 0
	}
	elapsed := s.now().Sub(finishedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	remaining := s.opts.RefreshCooldown - elapsed
	if remaining <= 0 {
		return 0
	}
	seconds := (remaining + time.Second - 1) / time.Second
	return seconds * time.Second
}

func (s *Service) CleanupExpired(ctx context.Context) {
	// Existence is checked for every retained server, including entries whose
	// TTL has not expired, because deleted-server state must be cleared before
	// its cooldown elapses. Restricting Get to expired candidates would break
	// that contract, so the injected clock is used for TTL decisions while Get
	// remains outside the mutex.
	s.mu.Lock()
	candidates := make(map[int64]struct{})
	now := s.now()
	for id := range s.cooldowns {
		candidates[id] = struct{}{}
	}
	for id := range s.lastJob {
		candidates[id] = struct{}{}
	}
	for id := range s.lastCapabilities {
		candidates[id] = struct{}{}
	}
	s.mu.Unlock()

	deleted := make(map[int64]struct{})
	if len(candidates) > 0 {
		if s.existenceChecker != nil {
			ids := make([]int64, 0, len(candidates))
			for id := range candidates {
				ids = append(ids, id)
			}
			// Batch existence check stays outside the mutex (1 query instead of N).
			if existing, err := s.existenceChecker.ExistingServerIDs(ctx, ids); err == nil {
				for _, id := range ids {
					if !existing[id] {
						deleted[id] = struct{}{}
					}
				}
			}
		} else {
			for id := range candidates {
				// Get is IO and must stay outside the mutex.
				if _, err := s.getServer(ctx, id); errors.Is(err, server.ErrNoServer) {
					deleted[id] = struct{}{}
				}
			}
		}
	}

	s.mu.Lock()
	for id, finished := range s.cooldowns {
		if _, ok := deleted[id]; ok {
			delete(s.cooldowns, id)
			continue
		}
		if now.Sub(finished) >= s.opts.RefreshCooldown {
			delete(s.cooldowns, id)
		}
	}
	for id, view := range s.lastJob {
		_, serverGone := deleted[id]
		expired := view.FinishedAt == nil || now.Sub(*view.FinishedAt) >= 5*time.Minute
		if serverGone || expired {
			delete(s.lastJob, id)
		}
	}
	for id := range s.lastCapabilities {
		if _, serverGone := deleted[id]; serverGone {
			delete(s.lastCapabilities, id)
		}
	}
	// Keep lastJob bounded even when nothing has expired.
	for len(s.lastJob) > 1024 {
		var oldestID int64
		var oldest time.Time
		first := true
		for id, view := range s.lastJob {
			finished := time.Time{}
			if view.FinishedAt != nil {
				finished = *view.FinishedAt
			}
			if first || finished.Before(oldest) {
				oldestID, oldest, first = id, finished, false
			}
		}
		delete(s.lastJob, oldestID)
	}
	s.mu.Unlock()
}

// PruneTelemetry deletes expired telemetry samples beyond the configured
// retention window in bounded batches.
func (s *Service) PruneTelemetry(ctx context.Context) (int64, error) {
	if s.opts.SamplePruner == nil || s.opts.TelemetryRetention <= 0 {
		return 0, nil
	}
	cutoff := s.now().UTC().Add(-s.opts.TelemetryRetention)
	deleted, err := s.opts.SamplePruner.PruneMetricSamples(ctx, cutoff, telemetryPruneBatchSize)
	if err != nil {
		if ctx.Err() == nil {
			slog.Default().Warn("telemetry retention prune failed", "error", err)
		}
		return deleted, err
	}
	if deleted > 0 {
		slog.Default().Info("telemetry retention pruned", "deleted", deleted, "cutoff", cutoff)
	}
	return deleted, nil
}

func (s *Service) getServer(ctx context.Context, id int64) (server.Server, error) {
	// getServer is assigned by NewRuntime through an optional hook so this
	// package stays independent of concrete service implementations.
	if s.serverGetter != nil {
		return s.serverGetter.Get(ctx, id)
	}
	return server.Server{}, nil
}

func (s *Service) BeginShutdown() {
	s.mu.Lock()
	s.shuttingDown = true
	s.mu.Unlock()
	s.cancelSched()
}

func (s *Service) WaitProducer(ctx context.Context) (bool, error) {
	return waitGroup(ctx, &s.schedulerWG)
}

func (s *Service) WaitReservations(ctx context.Context) error {
	_, err := waitGroup(ctx, &s.reservationWG)
	return err
}

func (s *Service) CloseQueue() {
	s.closeQueueOnce.Do(func() {
		s.mu.Lock()
		s.queueClosed = true
		close(s.jobs)
		s.mu.Unlock()
	})
}

func (s *Service) DrainWorkers(ctx context.Context) (bool, error) {
	if s.cancelMonitor != nil {
		s.cancelMonitor()
	}
	return waitGroup(ctx, &s.workerWG)
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) (bool, error) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// writeJobAudit writes a best-effort completion/failure event for on-demand
// jobs only. It is called after terminal finalization, so an audit failure can
// never change the job outcome. Only small sanitized metadata is persisted.
func (s *Service) writeJobAudit(j *job, state jobState, code, operationalStatus string) {
	if s.auditWriter == nil || j.source != sourceOnDemand {
		return
	}
	action := audit.ActionMonitoringRefreshCompleted
	outcome := audit.OutcomeSuccess
	if state != stateCompleted {
		action = audit.ActionMonitoringRefreshFailed
		outcome = audit.OutcomeFailed
	}
	metadata := map[string]any{
		"job_id":    j.id,
		"server_id": j.serverID,
		"status":    state.public(),
	}
	if code != "" {
		metadata["error_code"] = code
	}
	if operationalStatus != "" {
		metadata["operational_status"] = operationalStatus
	}
	resourceID := j.serverID
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	if err := s.auditWriter.Insert(ctx, audit.Event{
		UserID:        nil,
		Action:        action,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &resourceID,
		Outcome:       outcome,
		CorrelationID: j.correlationID,
		Metadata:      metadata,
		CreatedAt:     s.now().UTC(),
	}); err != nil {
		slog.Default().Warn("monitoring audit write failed", "job_id", j.id, "server_id", j.serverID)
	}
}
