package triage

import (
	"context"
	"errors"
	"sync"
	"time"

	"suar/internal/audit"
)

const (
	defaultPollInterval     = 30 * time.Second
	defaultMaxParallelHosts = 4
	defaultHostTimeout      = 45 * time.Second
	defaultRunRetention     = 90 * 24 * time.Hour
	pruneInterval           = time.Hour
)

// Start launches the background triage schedule poller once.
func (s *Service) Start() {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.started || s.stopped {
		return
	}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.runSchedulerLoop()
}

// Stop stops the background triage scheduler and waits for active schedule runs
// to finish or ctx to expire.
func (s *Service) Stop(ctx context.Context) error {
	s.bgMu.Lock()
	s.stopped = true
	cancel := s.bgCancel
	started := s.started
	s.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if !started {
		return nil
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

func (s *Service) runSchedulerLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.pollInterval)
	defer ticker.Stop()

	var lastPruned time.Time
	for {
		select {
		case <-s.bgCtx.Done():
			return
		case <-ticker.C:
			if err := s.runDueSchedules(s.bgCtx); err != nil && !errors.Is(err, context.Canceled) && s.log != nil {
				s.log.Warn("triage schedule poll failed", "error", err)
			}
			now := s.now().UTC()
			if lastPruned.IsZero() || now.Sub(lastPruned) >= pruneInterval {
				s.pruneExpiredRuns(s.bgCtx, now)
				lastPruned = now
			}
		}
	}
}

func (s *Service) pruneExpiredRuns(ctx context.Context, now time.Time) {
	if s.store == nil {
		return
	}
	cutoff := now.UTC().Add(-defaultRunRetention)
	pruned, err := s.store.PruneOldRuns(ctx, cutoff)
	if err != nil {
		if !errors.Is(err, context.Canceled) && s.log != nil {
			s.log.Warn("triage run retention prune failed", "error", err)
		}
		return
	}
	if pruned > 0 && s.log != nil {
		s.log.Info("pruned expired triage runs", "count", pruned, "cutoff", cutoff.Format(time.RFC3339))
	}
}

func (s *Service) runDueSchedules(ctx context.Context) error {
	if s.store == nil {
		return nil
	}
	claimed, err := s.store.ClaimDueSchedules(ctx, s.now().UTC())
	if err != nil {
		return err
	}
	for _, sched := range claimed {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := s.executeSchedule(ctx, nil, sched, TriggerScheduled); err != nil && !errors.Is(err, context.Canceled) && s.log != nil {
			s.log.Warn("scheduled triage execution failed", "schedule_id", sched.ID, "schedule_name", sched.Name, "error", err)
		}
	}
	return nil
}

// RunScheduleNow immediately executes the specified schedule across all matching
// trusted servers and dispatches the combined digest.
func (s *Service) RunScheduleNow(ctx context.Context, actorID *int64, scheduleID int64) (ScheduleExecutionResult, error) {
	if s.store == nil {
		return ScheduleExecutionResult{}, errors.New("triage store not configured")
	}
	sched, err := s.store.GetSchedule(ctx, scheduleID)
	if err != nil {
		return ScheduleExecutionResult{}, err
	}
	trigger := TriggerScheduled
	if actorID != nil {
		trigger = TriggerManual
	}
	return s.executeSchedule(ctx, actorID, sched, trigger)
}

func (s *Service) executeSchedule(
	ctx context.Context,
	actorID *int64,
	sched TriageSchedule,
	triggerSource string,
) (ScheduleExecutionResult, error) {
	startedAt := s.now().UTC()
	sid := sched.ID

	targets, err := s.store.ResolveScheduleTargets(ctx, sched.ScopeType, sched.ScopeID)
	if err != nil {
		_ = s.store.UpdateScheduleExecution(context.WithoutCancel(ctx), sched.ID, startedAt, ScheduleStatusFailed)
		s.recordAudit(ctx, audit.Event{
			UserID:        actorID,
			Action:        audit.ActionTriageScheduleExecuted,
			ResourceType:  audit.ResourceTypeTriageSchedule,
			ResourceID:    &sid,
			Outcome:       audit.OutcomeFailed,
			CorrelationID: newCorrelationID(),
			Source:        audit.SourceWeb,
			Metadata: map[string]any{
				"schedule_name":   sched.Name,
				"trigger_source":  triggerSource,
				"overall_status":  ScheduleStatusFailed,
				"delivery_status": "failed",
				"error":           sanitizeDigestLine(err.Error(), 240),
			},
			CreatedAt: s.now().UTC(),
		})
		return ScheduleExecutionResult{}, err
	}

	outcomes := s.executeTargetPool(ctx, actorID, sched, triggerSource, targets)

	result := ScheduleExecutionResult{
		ScheduleID:    sched.ID,
		ScheduleName:  sched.Name,
		TriggerSource: triggerSource,
		TotalTargets:  len(targets),
		Outcomes:      outcomes,
		StartedAt:     startedAt,
	}

	bestRank := -1
	bestStatus := StatusClean
	for _, o := range outcomes {
		switch o.Status {
		case string(StatusClean):
			result.CleanCount++
		case string(StatusWarning):
			result.WarningCount++
		case string(StatusCritical):
			result.CriticalCount++
		case string(StatusRestricted):
			result.RestrictedCount++
		default:
			result.FailedCount++
		}
		if o.Status != ScheduleStatusFailed {
			r := statusRank(CheckStatus(o.Status))
			if r > bestRank {
				bestRank = r
				bestStatus = CheckStatus(o.Status)
			}
		}
	}

	overallStatus := string(bestStatus)
	if result.TotalTargets > 0 && result.FailedCount == result.TotalTargets {
		overallStatus = ScheduleStatusFailed
	} else if result.FailedCount > 0 && bestStatus == StatusClean {
		overallStatus = ScheduleStatusFailed
	}
	result.OverallStatus = overallStatus

	completedAt := s.now().UTC()
	result.CompletedAt = completedAt

	hasFindings := result.WarningCount > 0 || result.CriticalCount > 0
	if sched.DeliveryMode == DeliveryOnlyOnFindings && !hasFindings {
		result.DeliveryStatus = "skipped_no_findings"
		if err := s.store.UpdateScheduleExecution(context.WithoutCancel(ctx), sched.ID, completedAt, ScheduleStatusSkipped); err != nil && s.log != nil {
			s.log.Warn("update skipped triage schedule execution failed", "schedule_id", sched.ID, "error", err)
		}
		s.recordScheduleExecutedAudit(ctx, actorID, sched, result, audit.OutcomeSuccess)
		return result, nil
	}

	msg := BuildDigestMessage(sched, targets, result, completedAt, s.publicBaseURL)
	if s.alerts == nil {
		result.DeliveryStatus = "failed"
		result.DeliveryErrors = []string{"alert digest sender not configured"}
	} else {
		report, sendErr := s.alerts.SendDigestToChannels(ctx, sched.ChannelIDs, msg)
		if sendErr != nil {
			result.DeliveryStatus = "failed"
			result.DeliveryErrors = []string{sanitizeDigestLine(sendErr.Error(), 240)}
		} else {
			result.SentCount = report.Sent
			result.DeliveryErrors = report.Errors
			switch {
			case report.Sent > 0 && report.Failed == 0:
				result.DeliveryStatus = "sent"
			case report.Sent > 0 && report.Failed > 0:
				result.DeliveryStatus = "partial"
			default:
				result.DeliveryStatus = "failed"
			}
		}
	}

	if err := s.store.UpdateScheduleExecution(context.WithoutCancel(ctx), sched.ID, completedAt, result.OverallStatus); err != nil && s.log != nil {
		s.log.Warn("update triage schedule execution failed", "schedule_id", sched.ID, "error", err)
	}

	outcome := audit.OutcomeSuccess
	if result.DeliveryStatus == "failed" {
		outcome = audit.OutcomeFailed
	}
	s.recordScheduleExecutedAudit(ctx, actorID, sched, result, outcome)
	return result, nil
}

func (s *Service) executeTargetPool(
	ctx context.Context,
	actorID *int64,
	sched TriageSchedule,
	triggerSource string,
	targets []ScheduleTargetServer,
) []ScheduleRunOutcome {
	outcomes := make([]ScheduleRunOutcome, len(targets))
	if len(targets) == 0 {
		return outcomes
	}

	workers := s.maxParallelHosts
	if workers <= 0 {
		workers = defaultMaxParallelHosts
	}
	if len(targets) < workers {
		workers = len(targets)
	}

	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				target := targets[idx]
				if ctx.Err() != nil {
					outcomes[idx] = ScheduleRunOutcome{
						ServerID:   target.ID,
						ServerName: target.Name,
						Status:     ScheduleStatusFailed,
						Error:      sanitizeDigestLine(ctx.Err().Error(), 240),
					}
					continue
				}

				hostCtx, cancel := context.WithTimeout(ctx, s.hostTimeout)
				sid := sched.ID
				win := sched.WindowHours
				run, err := s.RunServerTriage(hostCtx, actorID, target.ID, triggerSource, &sid, RunServerRequest{
					Checks:      sched.Checks,
					WindowHours: &win,
				})
				cancel()

				if err != nil {
					outcomes[idx] = ScheduleRunOutcome{
						ServerID:   target.ID,
						ServerName: target.Name,
						Status:     ScheduleStatusFailed,
						Error:      sanitizeDigestLine(err.Error(), 240),
					}
					continue
				}
				runCopy := run
				runID := run.ID
				outcomes[idx] = ScheduleRunOutcome{
					ServerID:   target.ID,
					ServerName: target.Name,
					RunID:      &runID,
					Status:     string(run.OverallStatus),
					Run:        &runCopy,
				}
			}
		}()
	}
	wg.Wait()
	return outcomes
}

func (s *Service) recordScheduleExecutedAudit(
	ctx context.Context,
	actorID *int64,
	sched TriageSchedule,
	result ScheduleExecutionResult,
	outcome string,
) {
	sid := sched.ID
	s.recordAudit(ctx, audit.Event{
		UserID:        actorID,
		Action:        audit.ActionTriageScheduleExecuted,
		ResourceType:  audit.ResourceTypeTriageSchedule,
		ResourceID:    &sid,
		Outcome:       outcome,
		CorrelationID: newCorrelationID(),
		Source:        audit.SourceWeb,
		Metadata: map[string]any{
			"schedule_name":    sched.Name,
			"trigger_source":   result.TriggerSource,
			"overall_status":   result.OverallStatus,
			"delivery_status":  result.DeliveryStatus,
			"total_targets":    result.TotalTargets,
			"clean_count":      result.CleanCount,
			"warning_count":    result.WarningCount,
			"critical_count":   result.CriticalCount,
			"restricted_count": result.RestrictedCount,
			"failed_count":     result.FailedCount,
			"sent_count":       result.SentCount,
		},
		CreatedAt: result.CompletedAt,
	})
}
