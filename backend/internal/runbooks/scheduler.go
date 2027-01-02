package runbooks

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
)

const (
	DefaultSchedulePollInterval       = 10 * time.Second
	DefaultScheduleLeaseDuration      = 5 * time.Minute
	DefaultMaxConcurrentScheduledRuns = 4
	DefaultMisfireGraceWindow         = 2 * time.Minute
	maxClaimBatchSize                 = 16
	systemScheduledUsername           = "scheduler"
)

type claimedSchedule struct {
	RunbookSchedule
	ScheduledFor time.Time
	CreatedBy    *int64
	UpdatedBy    *int64
}

func defaultInstanceID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "suar"
	}
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("%s-%s", host, hex.EncodeToString(buf[:]))
}

// StartScheduler starts the background runbook schedule polling loop.
// Calling StartScheduler more than once is a no-op.
func (s *Service) StartScheduler() {
	s.mu.Lock()
	if s.stopped || s.schedCancel != nil {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.schedCancel = cancel
	s.schedDone = make(chan struct{})
	done := s.schedDone
	interval := s.pollInterval
	s.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		// Run one immediate check on startup to pick up due schedules / recover stale leases.
		s.runSchedulerTick(ctx)

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runSchedulerTick(ctx)
			}
		}
	}()
}

// runSchedulerTick claims due schedules using FOR UPDATE SKIP LOCKED and
// dispatches each within the bounded concurrency semaphore.
func (s *Service) runSchedulerTick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := s.store.clock()
	claimed, err := s.store.claimDueSchedules(ctx, s.instanceID, now, s.leaseDuration, maxClaimBatchSize)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("claim due runbook schedules failed", "error", err)
		}
		return
	}

	for _, sc := range claimed {
		if ctx.Err() != nil {
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
			_ = s.store.releaseScheduleLock(relCtx, sc.ID, s.instanceID)
			cancel()
			continue
		}

		// Acquire a bounded concurrency slot before spawning the scheduled run.
		select {
		case s.schedSem <- struct{}{}:
		case <-ctx.Done():
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
			_ = s.store.releaseScheduleLock(relCtx, sc.ID, s.instanceID)
			cancel()
			return
		}

		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			<-s.schedSem
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
			_ = s.store.releaseScheduleLock(relCtx, sc.ID, s.instanceID)
			cancel()
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()

		go func(item claimedSchedule) {
			releasedSem := false
			releaseSem := func() {
				if !releasedSem {
					releasedSem = true
					<-s.schedSem
				}
			}
			defer releaseSem()
			s.processClaimedSchedule(ctx, item, releaseSem)
		}(sc)
	}
}

func (s *Service) processClaimedSchedule(ctx context.Context, sc claimedSchedule, releaseSem func()) {
	launched := false
	defer func() {
		if !launched {
			s.wg.Done()
		}
	}()

	now := s.store.clock()
	scheduledFor := sc.ScheduledFor

	// Compute the next future tick for recurring schedules (or nil/disable for once).
	var (
		nextRunAt *time.Time
		disable   bool
	)
	if sc.ScheduleType == ScheduleTypeOnce {
		disable = true
		nextRunAt = nil
	} else {
		spec := ScheduleSpec{
			ScheduleType: sc.ScheduleType,
			Timezone:     sc.Timezone,
		}
		if sc.CronExpr != nil {
			spec.CronExpr = *sc.CronExpr
		}
		nr, err := ComputeNextRun(spec, now)
		if err != nil {
			s.log.Error("compute next run for schedule failed", "schedule_id", sc.ID, "error", err)
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
			_ = s.store.finishScheduleSkipped(relCtx, sc, TriggerScheduled, scheduledFor, RunStatusFailed, "invalid schedule configuration: "+err.Error(), nil, true, s.instanceID)
			cancel()
			return
		}
		nextRunAt = nr
	}

	// Detect misfire: recurring schedule whose scheduled_for is older than grace window
	// AND at least one subsequent tick also elapsed before now.
	isMisfire := false
	if sc.ScheduleType == ScheduleTypeRecurring && sc.CronExpr != nil {
		if now.Sub(scheduledFor) > s.misfireGrace {
			spec := ScheduleSpec{
				ScheduleType: sc.ScheduleType,
				CronExpr:     *sc.CronExpr,
				Timezone:     sc.Timezone,
			}
			afterScheduled, err := ComputeNextRun(spec, scheduledFor)
			if err == nil && afterScheduled != nil && !afterScheduled.After(now) {
				isMisfire = true
			}
		}
	}

	if isMisfire && sc.MisfirePolicy == MisfirePolicySkip {
		skipCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
		defer cancel()
		reason := fmt.Sprintf("missed schedule window (scheduled for %s)", scheduledFor.UTC().Format(time.RFC3339))
		if err := s.store.finishScheduleSkipped(skipCtx, sc, TriggerScheduled, scheduledFor, RunStatusSkippedMisfire, reason, nextRunAt, disable, s.instanceID); err != nil {
			s.log.Error("record misfire skip failed", "schedule_id", sc.ID, "error", err)
		}
		return
	}

	// Launch execution with least-privilege re-check and atomic anti-overlap.
	execCtx, cancelExec := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
	run, targets, execEnv, skipStatus, err := s.store.prepareScheduledRun(execCtx, sc, Actor{
		Username: systemScheduledUsername,
	}, TriggerScheduled, scheduledFor, nextRunAt, disable, s.instanceID)
	cancelExec()
	if err != nil {
		s.log.Error("prepare scheduled run failed", "schedule_id", sc.ID, "error", err)
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbOpTimeout)
		_ = s.store.releaseScheduleLock(relCtx, sc.ID, s.instanceID)
		cancel()
		return
	}
	if skipStatus != "" {
		// Skipped due to overlap or no eligible targets; lock already released.
		return
	}

	runCtx, runCancel := context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	if s.stopped || ctx.Err() != nil {
		runCancel()
	}
	s.activeRuns[run.ID] = runCancel
	s.mu.Unlock()

	launched = true
	// executeRun owns releasing s.wg, runCancel, activeRuns, finalizing run,
	// updating schedule last_run_at/last_status, and releasing the DB lease.
	s.executeRunWithHook(runCtx, runCancel, run, targets, execEnv, func() {
		releaseSem()
		finCtx, cancel := context.WithTimeout(context.Background(), dbOpTimeout)
		defer cancel()
		if fErr := s.store.releaseScheduleAfterRun(finCtx, sc.ID, run.ID, s.instanceID); fErr != nil {
			s.log.Error("release schedule after run failed", "schedule_id", sc.ID, "run_id", run.ID, "error", fErr)
		}
	})
}

// RunNowSchedule manually triggers an immediate execution of schedule id,
// honoring its overlap_policy and recording trigger_type = "schedule_manual_now".
func (s *Service) RunNowSchedule(ctx context.Context, actor Actor, id int64) (RunDetail, error) {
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

	det, err := s.store.GetSchedule(ctx, id)
	if err != nil {
		return RunDetail{}, err
	}
	sc := claimedSchedule{
		RunbookSchedule: det.Schedule,
		ScheduledFor:    s.store.clock(),
		CreatedBy:       det.Schedule.CreatedBy,
		UpdatedBy:       det.Schedule.UpdatedBy,
	}

	// Enforce caller's server scope for Run Now.
	if _, err := s.store.checkScopeForRunNow(ctx, sc.RunbookSchedule); err != nil {
		return RunDetail{}, err
	}

	run, targets, execEnv, skipStatus, err := s.store.prepareScheduledRun(
		ctx, sc, actor, TriggerScheduleManualNow, sc.ScheduledFor, sc.NextRunAt, false, "",
	)
	if err != nil {
		return RunDetail{}, err
	}
	if skipStatus != "" {
		return RunDetail{
			Run:     run,
			Targets: []RunbookRunTarget{},
		}, nil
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
	go s.executeRunWithHook(runCtx, runCancel, run, targets, execEnv, func() {
		finCtx, cancel := context.WithTimeout(context.Background(), dbOpTimeout)
		defer cancel()
		if fErr := s.store.releaseScheduleAfterRun(finCtx, sc.ID, run.ID, ""); fErr != nil {
			s.log.Error("update schedule after run-now failed", "schedule_id", sc.ID, "run_id", run.ID, "error", fErr)
		}
	})

	return RunDetail{
		Run:     run,
		Targets: initialTargets,
	}, nil
}

func (s *Store) claimDueSchedules(ctx context.Context, instanceID string, now time.Time, lease time.Duration, limit int) ([]claimedSchedule, error) {
	if limit <= 0 {
		limit = maxClaimBatchSize
	}
	leaseUntil := now.Add(lease)
	var claimed []claimedSchedule

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT `+scheduleSelectCols+`
			FROM runbook_schedules s
			INNER JOIN runbooks rb ON rb.id = s.runbook_id
			WHERE s.enabled = TRUE
			  AND s.next_run_at IS NOT NULL
			  AND s.next_run_at <= $1
			  AND (s.locked_until IS NULL OR s.locked_until < $1)
			ORDER BY s.next_run_at ASC, s.id ASC
			LIMIT $2
			FOR UPDATE OF s SKIP LOCKED`, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		var list []claimedSchedule
		for rows.Next() {
			sc, err := scanRunbookSchedule(rows)
			if err != nil {
				return err
			}
			schedFor := now
			if sc.NextRunAt != nil {
				schedFor = *sc.NextRunAt
			}
			list = append(list, claimedSchedule{
				RunbookSchedule: sc,
				ScheduledFor:    schedFor,
				CreatedBy:       sc.CreatedBy,
				UpdatedBy:       sc.UpdatedBy,
			})
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, item := range list {
			if _, err := tx.ExecContext(ctx, `
				UPDATE runbook_schedules
				SET locked_by = $2, locked_until = $3
				WHERE id = $1`, item.ID, instanceID, leaseUntil); err != nil {
				return err
			}
		}
		claimed = list
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *Store) releaseScheduleLock(ctx context.Context, scheduleID int64, instanceID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE runbook_schedules
		SET locked_by = NULL, locked_until = NULL
		WHERE id = $1 AND ($2 = '' OR locked_by = $2)`, scheduleID, instanceID)
	return classifyDBError(err)
}

func (s *Store) releaseScheduleAfterRun(ctx context.Context, scheduleID, runID int64, instanceID string) error {
	var (
		status     string
		finishedAt sql.NullTime
	)
	if err := s.db.QueryRowContext(ctx, `
		SELECT status, finished_at FROM runbook_runs WHERE id = $1`, runID).Scan(&status, &finishedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return s.releaseScheduleLock(ctx, scheduleID, instanceID)
		}
		return classifyDBError(err)
	}
	finTime := s.clock()
	if finishedAt.Valid {
		finTime = finishedAt.Time.UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE runbook_schedules
		SET last_run_at = $2,
		    last_status = $3,
		    locked_by = CASE WHEN $4 = '' OR locked_by = $4 THEN NULL ELSE locked_by END,
		    locked_until = CASE WHEN $4 = '' OR locked_by = $4 THEN NULL ELSE locked_until END,
		    updated_at = $2
		WHERE id = $1`, scheduleID, finTime, status, instanceID)
	return classifyDBError(err)
}

func (s *Store) finishScheduleSkipped(
	ctx context.Context,
	sc claimedSchedule,
	triggerType string,
	scheduledFor time.Time,
	skipStatus string,
	skipReason string,
	nextRunAt *time.Time,
	disable bool,
	instanceID string,
) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		now := s.clock()
		rbName := sc.RunbookName
		rbID := sc.RunbookID
		schedID := sc.ID
		emptyParams := []byte("{}")

		var runID int64
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO runbook_runs (
				runbook_id, runbook_name, script_snapshot, interpreter,
				timeout_seconds, max_concurrency, scope_type, scope_id,
				target_count, succeeded_count, failed_count, canceled_count,
				status, parameter_values, triggered_by, triggered_by_username,
				schedule_id, trigger_type, scheduled_for, skip_reason,
				started_at, finished_at
			) VALUES (
				$1, $2, '', 'sh',
				$3, 1, $4, $5,
				0, 0, 0, 0,
				$6, $7, NULL, $8,
				$9, $10, $11, $12,
				$13, $13
			) RETURNING id`,
			&rbID, rbName, sc.TimeoutSeconds, sc.ScopeType, sc.ScopeID,
			skipStatus, emptyParams, systemScheduledUsername,
			&schedID, triggerType, scheduledFor, skipReason,
			now,
		).Scan(&runID); err != nil {
			return err
		}

		enabled := sc.Enabled
		if disable {
			enabled = false
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE runbook_schedules
			SET enabled = $2,
			    next_run_at = $3,
			    last_run_at = $4,
			    last_status = $5,
			    locked_by = CASE WHEN $6 = '' OR locked_by = $6 THEN NULL ELSE locked_by END,
			    locked_until = CASE WHEN $6 = '' OR locked_by = $6 THEN NULL ELSE locked_until END,
			    updated_at = $4
			WHERE id = $1`,
			sc.ID, enabled, nextRunAt, now, skipStatus, instanceID,
		); err != nil {
			return err
		}

		return s.writeAuditTx(ctx, tx, Actor{Username: systemScheduledUsername}, audit.ActionRunbookScheduleSkipped, audit.ResourceTypeRunbookSchedule, &schedID, audit.OutcomeSuccess, map[string]any{
			"run_id":        runID,
			"schedule_name": sc.Name,
			"runbook_id":    sc.RunbookID,
			"status":        skipStatus,
			"reason":        skipReason,
			"scheduled_for": scheduledFor.UTC().Format(time.RFC3339),
		})
	})
}

func (s *Store) checkScopeForRunNow(ctx context.Context, sc RunbookSchedule) ([]resolvedTarget, error) {
	scopeType := sc.ScopeType
	scopeID := sc.ScopeID
	serverIDs := sc.ServerIDs
	if sc.ScopeMode == ScopeModeInherit {
		rb, err := scanRunbook(s.db.QueryRowContext(ctx, `SELECT `+runbookSelectCols+` FROM runbooks WHERE id = $1`, sc.RunbookID))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, classifyDBError(err)
		}
		scopeType = rb.DefaultScopeType
		scopeID = rb.DefaultScopeID
		serverIDs = nil
	}
	return resolveTargetsTx(ctx, s.db, validatedExecute{
		ScopeType: scopeType,
		ScopeID:   scopeID,
		ServerIDs: serverIDs,
	})
}

func (s *Store) resolveScheduleExecutionContext(ctx context.Context, tx *sql.Tx, sc claimedSchedule, triggerType string) (context.Context, error) {
	scopeCtx, _, _, err := s.resolveScheduleOwnerContext(ctx, tx, sc, triggerType)
	return scopeCtx, err
}

func (s *Store) resolveScheduleOwnerContext(ctx context.Context, tx *sql.Tx, sc claimedSchedule, triggerType string) (context.Context, auth.Role, int64, error) {
	// For manual Run Now, always honor the authenticated caller's own ScopeFilter
	// (including an empty restricted filter) — never fall back to the DB owner.
	if triggerType == TriggerScheduleManualNow {
		return ctx, "", 0, nil
	}

	// Least-privilege re-check for background scheduled execution:
	// Look up the owner (updated_by preferred, else created_by). If the owner
	// was deleted (NULL), is missing, is disabled, or no longer holds
	// runbooks.execute permission (e.g., demoted to viewer), fail closed.
	var ownerID *int64
	if sc.UpdatedBy != nil {
		ownerID = sc.UpdatedBy
	} else if sc.CreatedBy != nil {
		ownerID = sc.CreatedBy
	}
	if ownerID == nil {
		return nil, "", 0, ErrForbidden
	}

	var (
		role        string
		accessScope string
		disabledAt  sql.NullTime
	)
	err := tx.QueryRowContext(ctx, `
		SELECT role, access_scope, disabled_at FROM users WHERE id = $1`, *ownerID).Scan(&role, &accessScope, &disabledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", 0, ErrForbidden
	}
	if err != nil {
		return nil, "", 0, err
	}
	if disabledAt.Valid {
		return nil, "", 0, ErrForbidden
	}
	ownerRole := auth.Role(role)
	if !authz.HasPermission(ownerRole, authz.RunbooksExecute) {
		return nil, "", 0, ErrForbidden
	}
	if ownerRole == auth.RoleAdmin || accessScope != auth.AccessScopeRestricted {
		return auth.WithScopeFilter(ctx, auth.AccessScopeFilter{Unrestricted: true}), ownerRole, *ownerID, nil
	}

	// Load restricted user's allowed groups & tags for re-check.
	gRows, err := tx.QueryContext(ctx, `SELECT group_id FROM user_server_groups WHERE user_id = $1`, *ownerID)
	if err != nil {
		return nil, "", 0, err
	}
	defer gRows.Close()
	var gIDs []int64
	for gRows.Next() {
		var gid int64
		if err := gRows.Scan(&gid); err != nil {
			return nil, "", 0, err
		}
		gIDs = append(gIDs, gid)
	}
	if err := gRows.Err(); err != nil {
		return nil, "", 0, err
	}

	tRows, err := tx.QueryContext(ctx, `SELECT tag_id FROM user_server_tags WHERE user_id = $1`, *ownerID)
	if err != nil {
		return nil, "", 0, err
	}
	defer tRows.Close()
	var tIDs []int64
	for tRows.Next() {
		var tid int64
		if err := tRows.Scan(&tid); err != nil {
			return nil, "", 0, err
		}
		tIDs = append(tIDs, tid)
	}
	if err := tRows.Err(); err != nil {
		return nil, "", 0, err
	}
	return auth.WithScopeFilter(ctx, auth.AccessScopeFilter{Unrestricted: false, GroupIDs: gIDs, TagIDs: tIDs}), ownerRole, *ownerID, nil
}

func (s *Store) recordScheduledRunDeniedTx(
	ctx context.Context,
	tx *sql.Tx,
	sc claimedSchedule,
	actor Actor,
	triggerType string,
	scheduledFor time.Time,
	nextRunAt *time.Time,
	disable bool,
	instanceID string,
	now time.Time,
	reason string,
) (RunbookRun, error) {
	schedID := sc.ID
	emptyParams := []byte("{}")
	rbID := sc.RunbookID
	skippedRun, sErr := scanRunbookRun(tx.QueryRowContext(ctx, `
		INSERT INTO runbook_runs (
			runbook_id, runbook_name, script_snapshot, interpreter,
			timeout_seconds, max_concurrency, scope_type, scope_id,
			target_count, succeeded_count, failed_count, canceled_count,
			status, parameter_values, triggered_by, triggered_by_username,
			schedule_id, trigger_type, scheduled_for, skip_reason,
			started_at, finished_at
		) VALUES (
			$1, $2, '', 'sh',
			$3, 1, $4, $5,
			0, 0, 0, 0,
			$6, $7, NULL, $8,
			$9, $10, $11, $12,
			$13, $13
		) RETURNING `+runSelectCols,
		&rbID, sc.RunbookName, sc.TimeoutSeconds, sc.ScopeType, sc.ScopeID,
		RunStatusFailed, emptyParams, actor.Username,
		&schedID, triggerType, scheduledFor, reason,
		now,
	))
	if sErr != nil {
		return RunbookRun{}, sErr
	}
	enabled := sc.Enabled
	if disable {
		enabled = false
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE runbook_schedules
		SET enabled = $2,
		    next_run_at = $3,
		    last_run_at = $4,
		    last_status = $5,
		    locked_by = CASE WHEN $6 = '' OR locked_by = $6 THEN NULL ELSE locked_by END,
		    locked_until = CASE WHEN $6 = '' OR locked_by = $6 THEN NULL ELSE locked_until END,
		    updated_at = $4
		WHERE id = $1`,
		schedID, enabled, nextRunAt, now, RunStatusFailed, instanceID,
	); err != nil {
		return RunbookRun{}, err
	}
	if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookScheduleSkipped, audit.ResourceTypeRunbookSchedule, &schedID, audit.OutcomeDenied, map[string]any{
		"run_id":        skippedRun.ID,
		"schedule_name": sc.Name,
		"reason":        reason,
	}); err != nil {
		return RunbookRun{}, err
	}
	return skippedRun, nil
}

func (s *Store) prepareScheduledRun(
	ctx context.Context,
	sc claimedSchedule,
	actor Actor,
	triggerType string,
	scheduledFor time.Time,
	nextRunAt *time.Time,
	disable bool,
	instanceID string,
) (RunbookRun, []runTargetInsert, map[string]string, string, error) {
	var (
		run        RunbookRun
		targets    []runTargetInsert
		execEnv    map[string]string
		skipStatus string
	)

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		now := s.clock()
		schedID := sc.ID

		// Re-check anti-overlap atomically inside transaction.
		if sc.OverlapPolicy == OverlapPolicySkip {
			var hasActive bool
			if err := tx.QueryRowContext(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM runbook_runs
					WHERE schedule_id = $1 AND status = 'running'
				)`, schedID).Scan(&hasActive); err != nil {
				return err
			}
			if hasActive {
				reason := "previous scheduled run still in progress"
				emptyParams := []byte("{}")
				rbID := sc.RunbookID
				var actorID *int64
				if actor.ID > 0 {
					uid := actor.ID
					actorID = &uid
				}
				skippedRun, err := scanRunbookRun(tx.QueryRowContext(ctx, `
					INSERT INTO runbook_runs (
						runbook_id, runbook_name, script_snapshot, interpreter,
						timeout_seconds, max_concurrency, scope_type, scope_id,
						target_count, succeeded_count, failed_count, canceled_count,
						status, parameter_values, triggered_by, triggered_by_username,
						schedule_id, trigger_type, scheduled_for, skip_reason,
						started_at, finished_at
					) VALUES (
						$1, $2, '', 'sh',
						$3, 1, $4, $5,
						0, 0, 0, 0,
						$6, $7, $8, $9,
						$10, $11, $12, $13,
						$14, $14
					) RETURNING `+runSelectCols,
					&rbID, sc.RunbookName, sc.TimeoutSeconds, sc.ScopeType, sc.ScopeID,
					RunStatusSkippedOverlap, emptyParams, actorID, actor.Username,
					&schedID, triggerType, scheduledFor, reason,
					now,
				))
				if err != nil {
					return err
				}
				if triggerType == TriggerScheduled {
					enabled := sc.Enabled
					if disable {
						enabled = false
					}
					if _, err := tx.ExecContext(ctx, `
						UPDATE runbook_schedules
						SET enabled = $2,
						    next_run_at = $3,
						    last_run_at = $4,
						    last_status = $5,
						    locked_by = CASE WHEN $6 = '' OR locked_by = $6 THEN NULL ELSE locked_by END,
						    locked_until = CASE WHEN $6 = '' OR locked_by = $6 THEN NULL ELSE locked_until END,
						    updated_at = $4
						WHERE id = $1`,
						schedID, enabled, nextRunAt, now, RunStatusSkippedOverlap, instanceID,
					); err != nil {
						return err
					}
				}
				if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookScheduleSkipped, audit.ResourceTypeRunbookSchedule, &schedID, audit.OutcomeSuccess, map[string]any{
					"run_id":        skippedRun.ID,
					"schedule_name": sc.Name,
					"status":        RunStatusSkippedOverlap,
					"reason":        reason,
					"trigger_type":  triggerType,
				}); err != nil {
					return err
				}
				run = skippedRun
				skipStatus = RunStatusSkippedOverlap
				return nil
			}
		}

		// Re-verify runbook still exists.
		rb, err := getRunbookTx(ctx, tx, sc.RunbookID)
		if err != nil {
			return err
		}

		// Re-verify least-privilege scope for scheduled runs.
		scopeCtx, ownerRole, ownerID, err := s.resolveScheduleOwnerContext(ctx, tx, sc, triggerType)
		if err != nil {
			if errors.Is(err, ErrForbidden) && triggerType == TriggerScheduled {
				skippedRun, sErr := s.recordScheduledRunDeniedTx(ctx, tx, sc, actor, triggerType, scheduledFor, nextRunAt, disable, instanceID, now, "schedule owner is missing, disabled, or lacks runbooks.execute permission")
				if sErr != nil {
					return sErr
				}
				run = skippedRun
				skipStatus = RunStatusFailed
				return nil
			}
			return err
		}

		// Re-verify HITL approval & secret parameter constraints fail-closed at runtime.
		if rb.RequireApproval {
			if triggerType == TriggerScheduled {
				skippedRun, sErr := s.recordScheduledRunDeniedTx(ctx, tx, sc, actor, triggerType, scheduledFor, nextRunAt, disable, instanceID, now, "runbook requires human approval")
				if sErr != nil {
					return sErr
				}
				run = skippedRun
				skipStatus = RunStatusFailed
				return nil
			}
			return ErrApprovalRequired
		}
		for _, p := range rb.Parameters {
			if p.Secret {
				if triggerType == TriggerScheduled {
					skippedRun, sErr := s.recordScheduledRunDeniedTx(ctx, tx, sc, actor, triggerType, scheduledFor, nextRunAt, disable, instanceID, now, "runbook contains secret parameters unsupported by scheduled execution")
					if sErr != nil {
						return sErr
					}
					run = skippedRun
					skipStatus = RunStatusFailed
					return nil
				}
				return fmt.Errorf("%w: runbook with secret parameter %q cannot be executed via schedule", ErrInvalidInput, p.Name)
			}
		}

		effScopeType := sc.ScopeType
		effScopeID := sc.ScopeID
		effServerIDs := sc.ServerIDs
		if sc.ScopeMode == ScopeModeInherit {
			effScopeType = rb.DefaultScopeType
			effScopeID = rb.DefaultScopeID
			effServerIDs = nil
		}

		vExec, err := validateExecuteRequest(rb, ExecuteRequest{
			ScopeType:       effScopeType,
			ScopeID:         effScopeID,
			ServerIDs:       effServerIDs,
			ParameterValues: sc.ParameterValues,
		})
		if err != nil {
			return err
		}
		resolved, err := resolveTargetsTx(scopeCtx, tx, vExec)
		if err != nil {
			return err
		}

		// Re-verify server JIT policies against effective targets at runtime.
		effRole := ownerRole
		effUserID := ownerID
		if triggerType == TriggerScheduleManualNow {
			effUserID = actor.ID
			effRole, err = resolveActorRoleTx(ctx, tx, actor)
			if err != nil {
				return err
			}
		}
		if err := checkTargetsJITForScheduleTx(ctx, tx, effRole, effUserID, resolved, now, true); err != nil {
			if triggerType == TriggerScheduled && errors.Is(err, ErrApprovalRequired) {
				skippedRun, sErr := s.recordScheduledRunDeniedTx(ctx, tx, sc, actor, triggerType, scheduledFor, nextRunAt, disable, instanceID, now, "target server requires active JIT approval")
				if sErr != nil {
					return sErr
				}
				run = skippedRun
				skipStatus = RunStatusFailed
				return nil
			}
			return err
		}

		redactedJSON, err := json.Marshal(vExec.RedactedParams)
		if err != nil {
			return err
		}
		var actorID *int64
		if actor.ID > 0 {
			uid := actor.ID
			actorID = &uid
		}
		rbID := rb.ID
		timeoutSec := sc.TimeoutSeconds
		if timeoutSec < MinTimeoutSeconds || timeoutSec > MaxTimeoutSeconds {
			timeoutSec = rb.TimeoutSeconds
		}

		createdRun, err := scanRunbookRun(tx.QueryRowContext(ctx, `
			INSERT INTO runbook_runs (
				runbook_id, runbook_name, script_snapshot, interpreter,
				timeout_seconds, max_concurrency, scope_type, scope_id,
				target_count, succeeded_count, failed_count, canceled_count,
				status, parameter_values, triggered_by, triggered_by_username,
				schedule_id, trigger_type, scheduled_for, skip_reason,
				started_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0, 0, 0, $10, $11, $12, $13, $14, $15, $16, '', $17)
			RETURNING `+runSelectCols,
			&rbID, rb.Name, rb.Script, rb.Interpreter,
			timeoutSec, rb.MaxConcurrency, vExec.ScopeType, vExec.ScopeID,
			len(resolved), RunStatusRunning, redactedJSON, actorID, actor.Username,
			&schedID, triggerType, scheduledFor, now,
		))
		if err != nil {
			return err
		}

		targets = make([]runTargetInsert, 0, len(resolved))
		for _, srv := range resolved {
			var tgtID int64
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO runbook_run_targets (run_id, server_id, server_name, status)
				VALUES ($1, $2, $3, $4)
				RETURNING id`,
				createdRun.ID, srv.ServerID, srv.ServerName, TargetStatusPending,
			).Scan(&tgtID); err != nil {
				return err
			}
			targets = append(targets, runTargetInsert{
				TargetID:   tgtID,
				ServerID:   srv.ServerID,
				ServerName: srv.ServerName,
			})
		}

		// Advance next_run_at (or disable for once) while keeping locked_until set
		// until execution finishes.
		if triggerType == TriggerScheduled {
			enabled := sc.Enabled
			if disable {
				enabled = false
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE runbook_schedules
				SET enabled = $2,
				    next_run_at = $3,
				    last_run_at = $4,
				    last_status = $5,
				    updated_at = $4
				WHERE id = $1`,
				schedID, enabled, nextRunAt, now, RunStatusRunning,
			); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `
				UPDATE runbook_schedules
				SET last_run_at = $2,
				    last_status = $3,
				    updated_at = $2
				WHERE id = $1`,
				schedID, now, RunStatusRunning,
			); err != nil {
				return err
			}
		}

		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookScheduleExecuted, audit.ResourceTypeRunbookSchedule, &schedID, audit.OutcomeSuccess, map[string]any{
			"run_id":        createdRun.ID,
			"schedule_name": sc.Name,
			"runbook_id":    rb.ID,
			"runbook_name":  rb.Name,
			"trigger_type":  triggerType,
			"scheduled_for": scheduledFor.UTC().Format(time.RFC3339),
			"target_count":  len(resolved),
		}); err != nil {
			return err
		}

		run = createdRun
		execEnv = vExec.ExecEnv
		return nil
	})
	if err != nil {
		return RunbookRun{}, nil, nil, "", err
	}
	return run, targets, execEnv, skipStatus, nil
}
