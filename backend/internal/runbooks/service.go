package runbooks

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"suar/internal/server"
	"suar/internal/ssh"
)

const dbOpTimeout = 10 * time.Second

// ServerResolver resolves a server ID to its strict SSH dial request.
type ServerResolver interface {
	ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, error)
}

// ScriptRunner executes a bounded runbook script over SSH.
type ScriptRunner interface {
	RunRunbookScript(ctx context.Context, req server.TestRequest, opts ssh.RunbookCommandOptions) (ssh.RunbookCommandResult, error)
}

// ServiceOptions configures the runbooks Service.
type ServiceOptions struct {
	DB                         *sql.DB
	Audit                      auditWriter
	Resolver                   ServerResolver
	Runner                     ScriptRunner
	Log                        *slog.Logger
	Clock                      func() time.Time
	SchedulePollInterval       time.Duration
	ScheduleLeaseDuration      time.Duration
	MaxConcurrentScheduledRuns int
	MisfireGraceWindow         time.Duration
	InstanceID                 string
}

// Service coordinates runbook CRUD, parameterized fleet execution, live
// concurrent SSH tracking, cancellation, scheduling, and graceful shutdown.
type Service struct {
	store    *Store
	resolver ServerResolver
	runner   ScriptRunner
	log      *slog.Logger

	pollInterval  time.Duration
	leaseDuration time.Duration
	misfireGrace  time.Duration
	instanceID    string
	schedSem      chan struct{}
	schedCancel   context.CancelFunc
	schedDone     chan struct{}

	mu         sync.Mutex
	stopped    bool
	activeRuns map[int64]context.CancelFunc
	wg         sync.WaitGroup
}

// NewService constructs a runbooks Service.
func NewService(opts ServiceOptions) *Service {
	store := NewStore(opts.DB, opts.Audit)
	if opts.Clock != nil {
		store.now = opts.Clock
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	pollInterval := opts.SchedulePollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultSchedulePollInterval
	}
	leaseDuration := opts.ScheduleLeaseDuration
	if leaseDuration <= 0 {
		leaseDuration = DefaultScheduleLeaseDuration
	}
	maxConc := opts.MaxConcurrentScheduledRuns
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrentScheduledRuns
	}
	misfireGrace := opts.MisfireGraceWindow
	if misfireGrace <= 0 {
		misfireGrace = DefaultMisfireGraceWindow
	}
	instanceID := opts.InstanceID
	if instanceID == "" {
		instanceID = defaultInstanceID()
	}
	return &Service{
		store:         store,
		resolver:      opts.Resolver,
		runner:        opts.Runner,
		log:           log,
		pollInterval:  pollInterval,
		leaseDuration: leaseDuration,
		misfireGrace:  misfireGrace,
		instanceID:    instanceID,
		schedSem:      make(chan struct{}, maxConc),
		activeRuns:    make(map[int64]context.CancelFunc),
	}
}

// List returns all runbooks, their latest run summaries, and 24h summary counts.
func (s *Service) List(ctx context.Context) (ListResponse, error) {
	return s.store.List(ctx)
}

// Get returns a single runbook by ID.
func (s *Service) Get(ctx context.Context, id int64) (Runbook, error) {
	return s.store.Get(ctx, id)
}

// Create creates and audits a new runbook.
func (s *Service) Create(ctx context.Context, actor Actor, req CreateRequest) (Runbook, error) {
	return s.store.Create(ctx, actor, req)
}

// Update updates and audits an existing runbook.
func (s *Service) Update(ctx context.Context, actor Actor, id int64, req UpdateRequest) (Runbook, error) {
	return s.store.Update(ctx, actor, id, req)
}

// Delete deletes and audits a runbook.
func (s *Service) Delete(ctx context.Context, actor Actor, id int64) error {
	return s.store.Delete(ctx, actor, id)
}

// ListRuns returns paginated runbook execution history.
func (s *Service) ListRuns(ctx context.Context, filter RunListFilter) (RunListPage, error) {
	return s.store.ListRuns(ctx, filter)
}

// GetRun returns one runbook execution and all per-target results.
func (s *Service) GetRun(ctx context.Context, runID int64) (RunDetail, error) {
	return s.store.GetRun(ctx, runID)
}

// ListSchedules returns persisted runbook schedules matching filter.
func (s *Service) ListSchedules(ctx context.Context, filter ScheduleListFilter) ([]RunbookSchedule, error) {
	return s.store.ListSchedules(ctx, filter)
}

// GetSchedule returns one schedule and its recent executions.
func (s *Service) GetSchedule(ctx context.Context, id int64) (ScheduleDetail, error) {
	return s.store.GetSchedule(ctx, id)
}

// CreateSchedule creates and audits a new runbook schedule.
func (s *Service) CreateSchedule(ctx context.Context, actor Actor, req ScheduleCreateRequest) (RunbookSchedule, error) {
	return s.store.CreateSchedule(ctx, actor, req)
}

// UpdateSchedule updates and audits an existing runbook schedule.
func (s *Service) UpdateSchedule(ctx context.Context, actor Actor, id int64, req ScheduleUpdateRequest) (RunbookSchedule, error) {
	return s.store.UpdateSchedule(ctx, actor, id, req)
}

// DeleteSchedule deletes and audits a runbook schedule while preserving run history.
func (s *Service) DeleteSchedule(ctx context.Context, actor Actor, id int64) error {
	return s.store.DeleteSchedule(ctx, actor, id)
}

// PreviewSchedule validates a schedule spec and computes upcoming execution times.
// When RunbookID is provided, it also resolves effective target servers under caller RBAC.
func (s *Service) PreviewSchedule(ctx context.Context, req SchedulePreviewRequest) (SchedulePreviewResponse, error) {
	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		tz = DefaultScheduleTimezone
	}
	runs, err := PreviewNextRuns(ScheduleSpec{
		ScheduleType: req.ScheduleType,
		CronExpr:     req.CronExpr,
		RunAt:        req.RunAt,
		Timezone:     tz,
	}, s.store.clock(), req.Count)
	if err != nil {
		return SchedulePreviewResponse{}, err
	}
	resp := SchedulePreviewResponse{
		Timezone: tz,
		NextRuns: runs,
	}
	if req.RunbookID != nil && *req.RunbookID > 0 {
		rb, rbErr := s.store.Get(ctx, *req.RunbookID)
		if rbErr == nil {
			sm := strings.TrimSpace(req.ScopeMode)
			if sm == "" {
				sm = ScopeModeInherit
			}
			effType := req.ScopeType
			effID := req.ScopeID
			effServerIDs := req.ServerIDs
			if sm == ScopeModeInherit {
				effType = rb.DefaultScopeType
				effID = rb.DefaultScopeID
				effServerIDs = nil
			}
			resp.EffectiveScopeType = effType
			resp.EffectiveScopeID = effID
			vExec, vErr := validateExecuteRequest(rb, ExecuteRequest{
				ScopeType: effType,
				ScopeID:   effID,
				ServerIDs: effServerIDs,
			})
			if vErr != nil {
				zero := 0
				resp.EffectiveTargetCount = &zero
				resp.TargetError = vErr.Error()
			} else if targets, tErr := resolveTargetsTx(ctx, s.store.db, vExec); tErr != nil {
				zero := 0
				resp.EffectiveTargetCount = &zero
				resp.TargetError = tErr.Error()
			} else {
				cnt := len(targets)
				resp.EffectiveTargetCount = &cnt
				limit := cnt
				if limit > 10 {
					limit = 10
				}
				names := make([]string, 0, limit)
				for i := 0; i < limit; i++ {
					names = append(names, targets[i].ServerName)
				}
				resp.EffectiveTargets = names
			}
		}
	}
	return resp, nil
}

// Execute validates parameters and target scope, persists the running runbook
// execution + pending targets + fail-closed audit event in one transaction, and
// starts bounded concurrent SSH execution in the background.
func (s *Service) PreflightExecute(ctx context.Context, runbookID int64, req ExecuteRequest) (ExecutePreflight, error) {
	return s.store.preflightExecute(ctx, runbookID, req)
}

func (s *Service) Execute(ctx context.Context, actor Actor, runbookID int64, req ExecuteRequest) (RunDetail, error) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return RunDetail{}, ErrShuttingDown
	}
	s.wg.Add(1)
	s.mu.Unlock()

	launched := false
	defer func() {
		if !launched {
			s.wg.Done()
		}
	}()

	run, targets, execEnv, err := s.store.createRunForExecution(ctx, actor, runbookID, req)
	if err != nil {
		return RunDetail{}, err
	}

	initialTargets := make([]RunbookRunTarget, 0, len(targets))
	for _, t := range targets {
		srvID := t.ServerID
		initialTargets = append(initialTargets, RunbookRunTarget{
			ID:         t.TargetID,
			RunID:      run.ID,
			ServerID:   &srvID,
			ServerName: t.ServerName,
			Status:     TargetStatusPending,
		})
	}

	runCtx, runCancel := context.WithCancel(context.WithoutCancel(ctx))

	s.mu.Lock()
	if s.stopped {
		runCancel()
	}
	s.activeRuns[run.ID] = runCancel
	s.mu.Unlock()

	launched = true
	go s.executeRun(runCtx, runCancel, run, targets, execEnv)

	return RunDetail{
		Run:     run,
		Targets: initialTargets,
	}, nil
}

// CancelRun marks a running execution canceled, records a fail-closed audit
// event, and signals the active execution context to cancel.
func (s *Service) CancelRun(ctx context.Context, actor Actor, runID int64) (RunDetail, error) {
	updated, err := s.store.markRunCanceledTx(ctx, actor, runID)
	if err != nil {
		return RunDetail{}, err
	}

	s.mu.Lock()
	cancel := s.activeRuns[runID]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	det, err := s.store.GetRun(ctx, runID)
	if err != nil {
		return RunDetail{Run: updated, Targets: []RunbookRunTarget{}}, nil
	}
	return det, nil
}

// Shutdown stops the schedule worker, rejects new executions, cancels all active
// runs, and waits for all background runbook goroutines to finalize up to ctx.Done().
func (s *Service) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.stopped = true
	schedCancel := s.schedCancel
	schedDone := s.schedDone
	cancels := make([]context.CancelFunc, 0, len(s.activeRuns))
	for _, cancel := range s.activeRuns {
		cancels = append(cancels, cancel)
	}
	s.mu.Unlock()

	if schedCancel != nil {
		schedCancel()
	}
	for _, cancel := range cancels {
		cancel()
	}

	if schedDone != nil {
		select {
		case <-schedDone:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) unregisterActiveRun(runID int64) {
	s.mu.Lock()
	delete(s.activeRuns, runID)
	s.mu.Unlock()
}

func (s *Service) executeRun(
	runCtx context.Context,
	runCancel context.CancelFunc,
	run RunbookRun,
	targets []runTargetInsert,
	execEnv map[string]string,
) {
	s.executeRunWithHook(runCtx, runCancel, run, targets, execEnv, nil)
}

func (s *Service) executeRunWithHook(
	runCtx context.Context,
	runCancel context.CancelFunc,
	run RunbookRun,
	targets []runTargetInsert,
	execEnv map[string]string,
	afterFinalize func(),
) {
	defer s.wg.Done()
	defer runCancel()
	defer s.unregisterActiveRun(run.ID)
	defer func() {
		if afterFinalize != nil {
			afterFinalize()
		}
	}()

	concurrency := run.MaxConcurrency
	if concurrency < MinMaxConcurrency {
		concurrency = MinMaxConcurrency
	}
	sem := make(chan struct{}, concurrency)

	var targetsWG sync.WaitGroup
	for _, tgt := range targets {
		if runCtx.Err() != nil {
			targetsWG.Add(1)
			go func(t runTargetInsert) {
				defer targetsWG.Done()
				s.recordCanceledTarget(run.ID, t.TargetID)
			}(tgt)
			continue
		}

		select {
		case sem <- struct{}{}:
		case <-runCtx.Done():
			targetsWG.Add(1)
			go func(t runTargetInsert) {
				defer targetsWG.Done()
				s.recordCanceledTarget(run.ID, t.TargetID)
			}(tgt)
			continue
		}

		targetsWG.Add(1)
		go func(t runTargetInsert) {
			defer targetsWG.Done()
			defer func() { <-sem }()

			if runCtx.Err() != nil {
				s.recordCanceledTarget(run.ID, t.TargetID)
				return
			}
			s.runTarget(runCtx, run, t, execEnv)
		}(tgt)
	}

	targetsWG.Wait()

	dbCtx, cancelDB := context.WithTimeout(context.WithoutCancel(runCtx), dbOpTimeout)
	defer cancelDB()
	if err := s.store.finalizeRun(dbCtx, run.ID, runCtx.Err() != nil); err != nil {
		s.log.Error("finalize runbook run failed", "run_id", run.ID, "error", err)
	}
}

func (s *Service) recordCanceledTarget(runID, targetID int64) {
	dbCtx, cancelDB := context.WithTimeout(context.Background(), dbOpTimeout)
	defer cancelDB()
	if err := s.store.finishTarget(dbCtx, runID, targetID, TargetStatusCanceled, nil, "", false, "execution canceled"); err != nil {
		s.log.Error("record canceled runbook target failed", "run_id", runID, "target_id", targetID, "error", err)
	}
}

func (s *Service) runTarget(
	runCtx context.Context,
	run RunbookRun,
	tgt runTargetInsert,
	execEnv map[string]string,
) {
	dbCtx, cancelStart := context.WithTimeout(context.WithoutCancel(runCtx), dbOpTimeout)
	if err := s.store.markTargetRunning(dbCtx, tgt.TargetID); err != nil {
		s.log.Error("mark runbook target running failed", "run_id", run.ID, "target_id", tgt.TargetID, "error", err)
	}
	cancelStart()

	dialReq, err := s.resolver.ResolveDialRequest(runCtx, tgt.ServerID)
	if err != nil {
		status := TargetStatusFailed
		errMsg := classifyTargetError(err)
		if errors.Is(err, context.Canceled) || errors.Is(runCtx.Err(), context.Canceled) {
			status = TargetStatusCanceled
			errMsg = "execution canceled"
		}
		finCtx, cancelFin := context.WithTimeout(context.WithoutCancel(runCtx), dbOpTimeout)
		defer cancelFin()
		if fErr := s.store.finishTarget(finCtx, run.ID, tgt.TargetID, status, nil, "", false, errMsg); fErr != nil {
			s.log.Error("finish runbook target failed", "run_id", run.ID, "target_id", tgt.TargetID, "error", fErr)
		}
		return
	}

	res, err := s.runner.RunRunbookScript(runCtx, dialReq, ssh.RunbookCommandOptions{
		Script:         run.ScriptSnapshot,
		Interpreter:    run.Interpreter,
		Env:            execEnv,
		MaxOutputBytes: ssh.MaxRunbookOutputBytes,
		Timeout:        time.Duration(run.TimeoutSeconds) * time.Second,
	})

	output := sanitizeTextOutput(res.Output)
	var (
		status   string
		exitCode *int
		errMsg   string
	)
	switch {
	case res.Canceled || errors.Is(err, context.Canceled) || errors.Is(runCtx.Err(), context.Canceled):
		status = TargetStatusCanceled
		errMsg = "execution canceled"
	case res.TimedOut:
		status = TargetStatusTimedOut
		errMsg = fmt.Sprintf("execution timed out after %ds", run.TimeoutSeconds)
	case err != nil:
		status = TargetStatusFailed
		errMsg = classifyTargetError(err)
	case res.ExitStatusMissing:
		status = TargetStatusFailed
		errMsg = "remote process exited without exit status"
	case res.ExitCode != 0:
		status = TargetStatusFailed
		code := res.ExitCode
		exitCode = &code
		errMsg = fmt.Sprintf("process exited with status %d", code)
	default:
		status = TargetStatusSucceeded
		code := res.ExitCode
		exitCode = &code
	}

	finCtx, cancelFin := context.WithTimeout(context.WithoutCancel(runCtx), dbOpTimeout)
	defer cancelFin()
	if fErr := s.store.finishTarget(finCtx, run.ID, tgt.TargetID, status, exitCode, output, res.Truncated, errMsg); fErr != nil {
		s.log.Error("finish runbook target failed", "run_id", run.ID, "target_id", tgt.TargetID, "error", fErr)
	}
}

func sanitizeTextOutput(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	cleaned := strings.ReplaceAll(string(raw), "\x00", "")
	return strings.ToValidUTF8(cleaned, "\uFFFD")
}

func classifyTargetError(err error) string {
	var sshErr *server.SSHFailure
	switch {
	case errors.Is(err, server.ErrHostKeyUntrusted):
		return "server host key is not trusted"
	case errors.Is(err, server.ErrCredentialMissing):
		return "server credential is not configured"
	case errors.Is(err, server.ErrVaultUnavailable):
		return "credential encryption key not available"
	case errors.Is(err, server.ErrNoServer):
		return "server not found"
	case errors.As(err, &sshErr):
		return sshErr.Error()
	default:
		return err.Error()
	}
}
