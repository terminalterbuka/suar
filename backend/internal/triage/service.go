package triage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"suar/internal/audit"
)

const auditWriteTimeout = 5 * time.Second

// AuditRecorder persists metadata-only audit events for triage executions.
type AuditRecorder interface {
	Insert(ctx context.Context, e audit.Event) error
}

// ServiceOptions configures a triage Service.
type ServiceOptions struct {
	Registry         *Registry
	Store            *Store
	Dialer           SessionDialer
	Audit            AuditRecorder
	Alerts           DigestSender
	PublicBaseURL    string
	PollInterval     time.Duration
	MaxParallelHosts int
	HostTimeout      time.Duration
	Log              *slog.Logger
	Now              func() time.Time
}

// Service coordinates pluggable diagnostic triage execution, scheduling,
// persistence, digest delivery, and auditing.
type Service struct {
	registry         *Registry
	store            *Store
	dialer           SessionDialer
	audit            AuditRecorder
	alerts           DigestSender
	publicBaseURL    string
	pollInterval     time.Duration
	maxParallelHosts int
	hostTimeout      time.Duration
	log              *slog.Logger
	now              func() time.Time

	bgMu     sync.Mutex
	started  bool
	stopped  bool
	bgCtx    context.Context
	bgCancel context.CancelFunc
	wg       sync.WaitGroup
}

// NewService constructs a triage Service with defaults applied.
func NewService(opts ServiceOptions) *Service {
	reg := opts.Registry
	if reg == nil {
		reg = NewDefaultRegistry()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	maxParallel := opts.MaxParallelHosts
	if maxParallel <= 0 || maxParallel > defaultMaxParallelHosts {
		maxParallel = defaultMaxParallelHosts
	}
	hostTimeout := opts.HostTimeout
	if hostTimeout <= 0 {
		hostTimeout = defaultHostTimeout
	}
	if opts.Store != nil {
		opts.Store.SetDeps(reg, opts.Audit, now)
	}
	return &Service{
		registry:         reg,
		store:            opts.Store,
		dialer:           opts.Dialer,
		audit:            opts.Audit,
		alerts:           opts.Alerts,
		publicBaseURL:    strings.TrimRight(strings.TrimSpace(opts.PublicBaseURL), "/"),
		pollInterval:     pollInterval,
		maxParallelHosts: maxParallel,
		hostTimeout:      hostTimeout,
		log:              opts.Log,
		now:              now,
	}
}

// ListChecks returns descriptors for all registered triage check modules.
func (s *Service) ListChecks() []CheckDescriptor {
	return s.registry.List()
}

// RunServerTriage executes the requested (or all) triage checks on serverID over
// a single SSH session, persists the run, and records started/completed audit events.
func (s *Service) RunServerTriage(
	ctx context.Context,
	actorID *int64,
	serverID int64,
	triggerSource string,
	scheduleID *int64,
	req RunServerRequest,
) (TriageRun, error) {
	if serverID <= 0 {
		return TriageRun{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	if triggerSource == "" {
		triggerSource = TriggerManual
	}
	if triggerSource != TriggerManual && triggerSource != TriggerScheduled {
		return TriageRun{}, fmt.Errorf("%w: invalid trigger_source %q", ErrInvalidInput, triggerSource)
	}
	windowHours, err := NormalizeWindowHours(req.WindowHours)
	if err != nil {
		return TriageRun{}, err
	}
	checks, err := s.registry.Resolve(req.Checks)
	if err != nil {
		return TriageRun{}, err
	}
	if s.dialer == nil {
		return TriageRun{}, fmt.Errorf("triage session dialer not configured")
	}
	if s.audit == nil {
		return TriageRun{}, fmt.Errorf("%w: audit recorder not configured", ErrAuditUnavailable)
	}

	requestedIDs := make([]string, 0, len(checks))
	for _, chk := range checks {
		requestedIDs = append(requestedIDs, string(chk.Descriptor().ID))
	}

	sess, serverName, err := s.dialer.DialTriageSession(ctx, serverID)
	if err != nil {
		return TriageRun{}, err
	}
	defer func() { _ = sess.Close() }()

	startedAt := s.now().UTC()
	corrID := newCorrelationID()
	if err := s.recordAuditStrict(ctx, audit.Event{
		UserID:        actorID,
		Action:        audit.ActionTriageRunStarted,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &serverID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: corrID,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"server_id":      serverID,
			"trigger_source": triggerSource,
			"window_hours":   windowHours,
			"checks":         requestedIDs,
		},
		CreatedAt: startedAt,
	}); err != nil {
		return TriageRun{}, err
	}

	input := CheckInput{
		ServerID:    serverID,
		WindowHours: windowHours,
		Now:         startedAt,
	}
	results := make([]CheckResult, 0, len(checks))
	for _, chk := range checks {
		res, runErr := chk.Run(ctx, sess, input)
		if runErr != nil {
			s.recordAudit(ctx, audit.Event{
				UserID:        actorID,
				Action:        audit.ActionTriageRunCompleted,
				ResourceType:  audit.ResourceTypeServer,
				ResourceID:    &serverID,
				Outcome:       audit.OutcomeFailed,
				CorrelationID: corrID,
				Source:        audit.SourceWeb,
				Metadata: map[string]any{
					"server_id":      serverID,
					"trigger_source": triggerSource,
					"window_hours":   windowHours,
					"failed_check":   string(chk.Descriptor().ID),
				},
				CreatedAt: s.now().UTC(),
			})
			return TriageRun{}, runErr
		}
		if res.WindowHours == 0 {
			res.WindowHours = windowHours
		}
		if res.Label == "" {
			res.Label = chk.Descriptor().Label
		}
		results = append(results, res)
	}

	completedAt := s.now().UTC()
	durationMS := completedAt.Sub(startedAt).Milliseconds()
	if durationMS < 0 {
		durationMS = 0
	}

	overall := ComputeOverallStatus(results)
	run := TriageRun{
		ServerID:          serverID,
		ServerName:        serverName,
		ScheduleID:        scheduleID,
		TriggerSource:     triggerSource,
		TriggeredByUserID: actorID,
		OverallStatus:     overall,
		WindowHours:       windowHours,
		ChecksRequested:   requestedIDs,
		Results:           results,
		SummaryText:       buildRunSummaryText(serverName, overall, results),
		StartedAt:         startedAt,
		CompletedAt:       completedAt,
		DurationMS:        durationMS,
	}

	completedEvent := audit.Event{
		UserID:        actorID,
		Action:        audit.ActionTriageRunCompleted,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &serverID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: corrID,
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"server_id":      serverID,
			"overall_status": string(run.OverallStatus),
			"window_hours":   run.WindowHours,
			"duration_ms":    run.DurationMS,
			"checks":         requestedIDs,
		},
		CreatedAt: completedAt,
	}

	if s.store != nil {
		saved, err := s.store.InsertRunWithAudit(ctx, run, completedEvent)
		if err != nil {
			return TriageRun{}, err
		}
		saved.ServerName = serverName
		run = saved
		return run, nil
	}

	if err := s.recordAuditStrict(ctx, completedEvent); err != nil {
		return TriageRun{}, err
	}

	return run, nil
}

// ListServerRuns returns paginated triage run history for serverID.
func (s *Service) ListServerRuns(ctx context.Context, serverID int64, limit, offset int) (RunListPage, error) {
	if s.store == nil {
		return RunListPage{Items: []TriageRun{}, Limit: limit, Offset: offset}, nil
	}
	return s.store.ListServerRuns(ctx, serverID, limit, offset)
}

// GetServerRun returns one persisted triage run for serverID.
func (s *Service) GetServerRun(ctx context.Context, serverID, runID int64) (TriageRun, error) {
	if s.store == nil {
		return TriageRun{}, ErrNotFound
	}
	return s.store.GetRun(ctx, serverID, runID)
}

// ListSchedules returns all visible triage schedules.
func (s *Service) ListSchedules(ctx context.Context) ([]TriageSchedule, error) {
	if s.store == nil {
		return []TriageSchedule{}, nil
	}
	return s.store.ListSchedules(ctx)
}

// GetSchedule returns one visible triage schedule by ID.
func (s *Service) GetSchedule(ctx context.Context, id int64) (TriageSchedule, error) {
	if s.store == nil {
		return TriageSchedule{}, ErrNotFound
	}
	return s.store.GetSchedule(ctx, id)
}

// CreateSchedule validates, creates, and audits a scheduled triage policy.
func (s *Service) CreateSchedule(ctx context.Context, actorID *int64, in CreateScheduleInput) (TriageSchedule, error) {
	if s.store == nil {
		return TriageSchedule{}, fmt.Errorf("triage store not configured")
	}
	return s.store.CreateSchedule(ctx, actorID, in)
}

// UpdateSchedule validates, updates, and audits a scheduled triage policy.
func (s *Service) UpdateSchedule(ctx context.Context, actorID *int64, id int64, in UpdateScheduleInput) (TriageSchedule, error) {
	if s.store == nil {
		return TriageSchedule{}, ErrNotFound
	}
	return s.store.UpdateSchedule(ctx, actorID, id, in)
}

// DeleteSchedule removes a scheduled triage policy and records an audit event.
func (s *Service) DeleteSchedule(ctx context.Context, actorID *int64, id int64) error {
	if s.store == nil {
		return ErrNotFound
	}
	return s.store.DeleteSchedule(ctx, actorID, id)
}

func (s *Service) recordAuditStrict(ctx context.Context, event audit.Event) error {
	if s.audit == nil {
		return fmt.Errorf("%w: audit recorder not configured", ErrAuditUnavailable)
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := s.audit.Insert(auditCtx, event); err != nil {
		if s.log != nil {
			s.log.Warn("triage audit insert failed", "action", event.Action, "error", err)
		}
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

func (s *Service) recordAudit(ctx context.Context, event audit.Event) {
	if s.audit == nil {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := s.audit.Insert(auditCtx, event); err != nil && s.log != nil {
		s.log.Warn("triage audit insert failed", "action", event.Action, "error", err)
	}
}

func buildRunSummaryText(serverName string, overall CheckStatus, results []CheckResult) string {
	parts := make([]string, 0, len(results))
	for _, r := range results {
		parts = append(parts, fmt.Sprintf("%s=%s", r.CheckID, r.Status))
	}
	prefix := "Server"
	if strings.TrimSpace(serverName) != "" {
		prefix = serverName
	}
	return fmt.Sprintf("%s triage %s (%s)", prefix, overall, strings.Join(parts, ", "))
}

func newCorrelationID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("triage-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}
