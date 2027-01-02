// Package monitorsvc provides the scheduling and concurrency infrastructure.
// It deliberately does not write audit events or expose HTTP endpoints.
// Snapshot persistence is delegated to an injected SnapshotStore. The
// scheduler is started by the application runtime, not by this package.
package monitorsvc

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"suar/internal/audit"
	"suar/internal/monitoring"
	"suar/internal/server"
)

// RefreshError is a stable admission error code. It lets the HTTP layer map
// failures without importing this package or matching raw error text.
type RefreshError struct{ code string }

func (e *RefreshError) Error() string       { return e.code }
func (e *RefreshError) RefreshCode() string { return e.code }

var (
	ErrShuttingDown      = &RefreshError{code: "shutting_down"}
	ErrCooldown          = &RefreshError{code: "cooldown_active"}
	ErrQueueFull         = &RefreshError{code: "queue_full"}
	ErrRequestedAudit    = &RefreshError{code: "audit_unavailable"}
	ErrInternalInvariant = errors.New("monitoring internal invariant failure")
	ErrNotOwner          = errors.New("reservation is not owned by this handler")
	ErrJobIDGeneration   = errors.New("job id generation failed")
)

const (
	codeShuttingDown = "shutting_down"
	codeCooldown     = "cooldown_active"
	codeQueueFull    = "queue_full"
	codeInternal     = "internal_invariant"
	codeCanceled     = "canceled"
	codeFailed       = "collector_failed"
	codePanic        = "collector_panic"
)

type jobSource uint8

const (
	sourceScheduled jobSource = iota
	sourceOnDemand
)

func (s jobSource) String() string {
	if s == sourceOnDemand {
		return "on_demand"
	}
	return "scheduled"
}

type jobState uint8

const (
	stateNew jobState = iota // internal only, never public
	stateReserved
	statePending
	stateRunning
	stateCompleted
	stateFailed
	stateCanceled
	stateAborted
)

func (s jobState) public() string {
	switch s {
	case statePending:
		return "pending"
	case stateRunning:
		return "running"
	case stateCompleted:
		return "completed"
	case stateFailed:
		return "failed"
	case stateCanceled:
		return "canceled"
	default:
		return ""
	}
}

type tokenBucket uint8

const (
	bucketScheduled tokenBucket = iota
	bucketOnDemand
)

type decision struct {
	Accepted bool
	Code     string
	Job      JobView
}

type JobView struct {
	ID         string     `json:"id"`
	ServerID   int64      `json:"serverId"`
	Status     string     `json:"status"`
	Source     string     `json:"source"`
	AcceptedAt time.Time  `json:"acceptedAt"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	ErrorCode  *string    `json:"errorCode,omitempty"`
}

type job struct {
	id            string
	correlationID string
	serverID      int64
	source        jobSource
	state         jobState
	bucket        tokenBucket
	acceptedAt    time.Time
	finishedAt    *time.Time
	errorCode     *string

	decision      chan struct{}
	decisionSet   bool
	decisionValue decision
	finalized     bool
}

func (j *job) view() JobView {
	return JobView{
		ID:         j.id,
		ServerID:   j.serverID,
		Status:     j.state.public(),
		Source:     j.source.String(),
		AcceptedAt: j.acceptedAt,
		FinishedAt: j.finishedAt,
		ErrorCode:  j.errorCode,
	}
}

type Collector interface {
	Collect(ctx context.Context, serverID int64, selected []monitoring.CollectorName) (monitoring.EvaluationResult, error)
}

// SnapshotStore matches the Phase 2 store method. Callers pass a nil tx; the
// store owns its transaction and must not be called with a service mutex held.
type SnapshotStore interface {
	UpsertMonitoringSnapshot(ctx context.Context, tx *sql.Tx, patch server.MonitoringSnapshotPatch) error
}

// SamplePruner deletes expired telemetry samples in bounded batches.
type SamplePruner interface {
	PruneMetricSamples(ctx context.Context, olderThan time.Time, batchSize int) (int64, error)
}

type AuditWriter interface {
	Insert(ctx context.Context, e audit.Event) error
}

type ServerEnumerator interface {
	ListAfter(ctx context.Context, afterID int64, limit int) ([]server.Server, error)
}

type ServerGetter interface {
	Get(ctx context.Context, id int64) (server.Server, error)
}

// ServerExistenceChecker batch-checks which server IDs still exist in storage.
type ServerExistenceChecker interface {
	ExistingServerIDs(ctx context.Context, ids []int64) (map[int64]bool, error)
}

type Clock func() time.Time

type RetrySource interface {
	After(d time.Duration) <-chan time.Time
}

type JitterSource interface {
	IntN(n int) int
}

type Options struct {
	Interval               time.Duration
	JitterPercent          int
	MinInterval            time.Duration
	RefreshCooldown        time.Duration
	StaleAfter             time.Duration
	CapabilitiesInterval   time.Duration
	TelemetryRetention     time.Duration
	TelemetryPruneInterval time.Duration
	Workers                int
	QueueSize              int
	Getter                 ServerGetter
	ExistenceChecker       ServerExistenceChecker
	SnapshotStore          SnapshotStore
	SamplePruner           SamplePruner
	AuditWriter            AuditWriter
	Clock                  Clock
	Retry                  RetrySource
	Jitter                 JitterSource
	OnSnapshotPersisted    func(context.Context, int64)
	WatchlistStore         WatchlistStore
	WatchlistRunnerFactory func(context.Context, int64) WatchlistRunner
}

type Reservation struct {
	job     *job
	service *Service
	owner   bool
	done    func()
}

func (r *Reservation) Decision() <-chan struct{} { return r.job.decision }

func (r *Reservation) Wait(ctx context.Context) error {
	select {
	case <-r.job.decision:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CorrelationID returns the stable ID shared by all audit events for this
// job. Gate 4 must reuse it for monitoring.refresh.requested.
func (r *Reservation) CorrelationID() string { return r.job.correlationID }

// Joined reports whether this handler attached to an existing job instead of
// creating a new reservation.
func (r *Reservation) Joined() bool { return !r.owner }

// Outcome returns the immutable admission decision after Decision is closed.
func (r *Reservation) Outcome() (accepted bool, code, jobID string) {
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	return r.job.decisionValue.Accepted, r.job.decisionValue.Code, r.job.decisionValue.Job.ID
}

// WriteRequestedAudit records one fail-closed requested event. It uses an
// independent bounded context so client cancellation cannot leave a partial
// reservation. The correlation ID is always the job's ID.
func (r *Reservation) WriteRequestedAudit(actor int64) error {
	store := r.service.auditWriter
	if store == nil {
		return ErrRequestedAudit
	}
	j := r.job
	joined := !r.owner
	resourceID := j.serverID
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	err := store.Insert(ctx, audit.Event{
		UserID:        &actor,
		Action:        audit.ActionMonitoringRefreshRequested,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &resourceID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: j.correlationID,
		Metadata: map[string]any{
			"job_id":            j.id,
			"server_id":         j.serverID,
			"joined_existing":   joined,
			"joined_job_source": j.source.String(),
		},
		CreatedAt: r.service.now().UTC(),
	})
	if err != nil {
		slog.Default().Warn("monitoring requested audit write failed", "job_id", j.id, "server_id", j.serverID)
		return ErrRequestedAudit
	}
	return nil
}

func (r *Reservation) Result() decision {
	r.service.mu.Lock()
	defer r.service.mu.Unlock()
	return r.job.decisionValue
}

func (r *Reservation) Accept() error {
	if !r.owner {
		return ErrNotOwner
	}
	return r.service.acceptReservation(r.job)
}

// Abort cancels a reservation that has not been accepted yet. After Accept,
// Abort is a no-op: accepted jobs are finalized only by the worker.
func (r *Reservation) Abort(reason string) {
	if !r.owner {
		return
	}
	r.service.abortReservation(r.job, reason)
}

func (r *Reservation) Done() {
	if r.done != nil {
		r.done()
	}
}
