package runbooks

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/approvals"
	"suar/internal/audit"
	"suar/internal/auth"
)

const scheduleSelectCols = `
	s.id, s.name, s.runbook_id, rb.name, s.enabled,
	s.schedule_type, s.cron_expr, s.run_at, s.timezone,
	s.scope_mode, s.scope_type, s.scope_id, s.server_ids, s.parameter_values,
	s.overlap_policy, s.misfire_policy, s.timeout_seconds,
	s.next_run_at, s.last_run_at, s.last_status,
	s.created_by, s.updated_by, s.created_at, s.updated_at`

func scanRunbookSchedule(row rowScanner) (RunbookSchedule, error) {
	var (
		sc         RunbookSchedule
		cronExpr   sql.NullString
		runAt      sql.NullTime
		scopeID    sql.NullInt64
		serverIDs  []int64
		pvRaw      []byte
		nextRunAt  sql.NullTime
		lastRunAt  sql.NullTime
		lastStatus sql.NullString
		createdBy  sql.NullInt64
		updatedBy  sql.NullInt64
		createdAt  time.Time
		updatedAt  time.Time
	)
	if err := row.Scan(
		&sc.ID, &sc.Name, &sc.RunbookID, &sc.RunbookName, &sc.Enabled,
		&sc.ScheduleType, &cronExpr, &runAt, &sc.Timezone,
		&sc.ScopeMode, &sc.ScopeType, &scopeID, &serverIDs, &pvRaw,
		&sc.OverlapPolicy, &sc.MisfirePolicy, &sc.TimeoutSeconds,
		&nextRunAt, &lastRunAt, &lastStatus,
		&createdBy, &updatedBy, &createdAt, &updatedAt,
	); err != nil {
		return RunbookSchedule{}, err
	}
	if cronExpr.Valid {
		v := cronExpr.String
		sc.CronExpr = &v
	}
	if runAt.Valid {
		t := runAt.Time.UTC()
		sc.RunAt = &t
	}
	if scopeID.Valid {
		v := scopeID.Int64
		sc.ScopeID = &v
	}
	if serverIDs == nil {
		serverIDs = []int64{}
	}
	sc.ServerIDs = serverIDs
	if len(pvRaw) > 0 {
		if err := json.Unmarshal(pvRaw, &sc.ParameterValues); err != nil {
			return RunbookSchedule{}, fmt.Errorf("decode schedule parameter values: %w", err)
		}
	}
	if sc.ParameterValues == nil {
		sc.ParameterValues = map[string]string{}
	}
	if nextRunAt.Valid {
		t := nextRunAt.Time.UTC()
		sc.NextRunAt = &t
	}
	if lastRunAt.Valid {
		t := lastRunAt.Time.UTC()
		sc.LastRunAt = &t
	}
	if lastStatus.Valid {
		v := lastStatus.String
		sc.LastStatus = &v
	}
	if createdBy.Valid {
		v := createdBy.Int64
		sc.CreatedBy = &v
	}
	if updatedBy.Valid {
		v := updatedBy.Int64
		sc.UpdatedBy = &v
	}
	sc.CreatedAt = createdAt.UTC()
	sc.UpdatedAt = updatedAt.UTC()
	return sc, nil
}

type validatedSchedule struct {
	Name           string
	RunbookID      int64
	Enabled        bool
	ScheduleType   string
	CronExpr       *string
	RunAt          *time.Time
	Timezone       string
	ScopeMode      string
	ScopeType      string
	ScopeID        *int64
	ServerIDs      []int64
	ExecParams     map[string]string
	RedactedParams map[string]string
	OverlapPolicy  string
	MisfirePolicy  string
	TimeoutSeconds int
	NextRunAt      *time.Time
}

func validateScheduleFields(
	rb Runbook,
	name string,
	enabled bool,
	scheduleType string,
	cronExpr *string,
	runAt *time.Time,
	timezone string,
	scopeMode string,
	scopeType string,
	scopeID *int64,
	serverIDs []int64,
	paramValues map[string]string,
	overlapPolicy string,
	misfirePolicy string,
	timeoutSeconds int,
	requireFutureOnce bool,
	now time.Time,
) (validatedSchedule, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return validatedSchedule{}, fmt.Errorf("%w: schedule name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(name) > MaxScheduleNameRunes {
		return validatedSchedule{}, fmt.Errorf("%w: schedule name must be at most %d characters", ErrInvalidInput, MaxScheduleNameRunes)
	}

	tz := strings.TrimSpace(timezone)
	if tz == "" {
		tz = DefaultScheduleTimezone
	}
	if _, err := ValidateTimezone(tz); err != nil {
		return validatedSchedule{}, err
	}

	st := strings.TrimSpace(scheduleType)
	var (
		normCron  *string
		normRunAt *time.Time
	)
	switch st {
	case ScheduleTypeRecurring:
		if cronExpr == nil || strings.TrimSpace(*cronExpr) == "" {
			return validatedSchedule{}, fmt.Errorf("%w: cronExpr is required for recurring schedules", ErrInvalidInput)
		}
		expr := strings.Join(strings.Fields(*cronExpr), " ")
		if _, err := ParseCron(expr); err != nil {
			return validatedSchedule{}, err
		}
		if runAt != nil {
			return validatedSchedule{}, fmt.Errorf("%w: runAt must be omitted for recurring schedules", ErrInvalidInput)
		}
		normCron = &expr
	case ScheduleTypeOnce:
		if runAt == nil {
			return validatedSchedule{}, fmt.Errorf("%w: runAt is required for one-time schedules", ErrInvalidInput)
		}
		if cronExpr != nil && strings.TrimSpace(*cronExpr) != "" {
			return validatedSchedule{}, fmt.Errorf("%w: cronExpr must be omitted for one-time schedules", ErrInvalidInput)
		}
		t := runAt.UTC()
		if requireFutureOnce && !t.After(now.UTC()) {
			return validatedSchedule{}, fmt.Errorf("%w: runAt must be in the future", ErrInvalidInput)
		}
		normRunAt = &t
	default:
		return validatedSchedule{}, fmt.Errorf("%w: scheduleType must be 'once' or 'recurring'", ErrInvalidInput)
	}

	ov := strings.TrimSpace(overlapPolicy)
	if ov == "" {
		ov = OverlapPolicySkip
	}
	if ov != OverlapPolicySkip && ov != OverlapPolicyAllow {
		return validatedSchedule{}, fmt.Errorf("%w: overlapPolicy must be 'skip' or 'allow'", ErrInvalidInput)
	}

	mf := strings.TrimSpace(misfirePolicy)
	if mf == "" {
		mf = MisfirePolicySkip
	}
	if mf != MisfirePolicySkip && mf != MisfirePolicyRunOnce {
		return validatedSchedule{}, fmt.Errorf("%w: misfirePolicy must be 'skip' or 'run_once'", ErrInvalidInput)
	}

	to := timeoutSeconds
	if to == 0 {
		to = rb.TimeoutSeconds
		if to == 0 {
			to = DefaultTimeoutSeconds
		}
	}
	if to < MinTimeoutSeconds || to > MaxTimeoutSeconds {
		return validatedSchedule{}, fmt.Errorf("%w: timeoutSeconds must be between %d and %d", ErrInvalidInput, MinTimeoutSeconds, MaxTimeoutSeconds)
	}

	sm := strings.TrimSpace(scopeMode)
	if sm == "" {
		sm = ScopeModeInherit
	}
	if sm != ScopeModeInherit && sm != ScopeModeOverride {
		return validatedSchedule{}, fmt.Errorf("%w: scopeMode must be 'inherit' or 'override'", ErrInvalidInput)
	}

	effScopeType := scopeType
	effScopeID := scopeID
	effServerIDs := serverIDs
	if sm == ScopeModeInherit {
		effScopeType = rb.DefaultScopeType
		effScopeID = rb.DefaultScopeID
		effServerIDs = nil
	}

	if rb.RequireApproval {
		return validatedSchedule{}, fmt.Errorf("%w: runbook requiring approval cannot be scheduled", ErrInvalidInput)
	}

	// Schedules do not have an encrypted secret vault: reject scheduling any
	// runbook that defines a secret parameter so literal "[REDACTED]" is never
	// persisted or executed.
	for _, p := range rb.Parameters {
		if p.Secret {
			return validatedSchedule{}, fmt.Errorf("%w: runbook with secret parameter %q cannot be scheduled", ErrInvalidInput, p.Name)
		}
	}

	execReq := ExecuteRequest{
		ScopeType:       effScopeType,
		ScopeID:         effScopeID,
		ServerIDs:       effServerIDs,
		ParameterValues: paramValues,
	}
	vExec, err := validateExecuteRequest(rb, execReq)
	if err != nil {
		return validatedSchedule{}, err
	}

	var storedParams map[string]string
	if vExec.RedactedParams != nil {
		storedParams = vExec.RedactedParams
	} else {
		storedParams = map[string]string{}
	}

	var nextRun *time.Time
	if enabled {
		spec := ScheduleSpec{
			ScheduleType: st,
			Timezone:     tz,
			RunAt:        normRunAt,
		}
		if normCron != nil {
			spec.CronExpr = *normCron
		}
		nextRun, err = ComputeNextRun(spec, now.UTC())
		if err != nil {
			return validatedSchedule{}, err
		}
	}

	normServerIDs := vExec.ServerIDs
	if normServerIDs == nil {
		normServerIDs = []int64{}
	}

	return validatedSchedule{
		Name:           name,
		RunbookID:      rb.ID,
		Enabled:        enabled,
		ScheduleType:   st,
		CronExpr:       normCron,
		RunAt:          normRunAt,
		Timezone:       tz,
		ScopeMode:      sm,
		ScopeType:      vExec.ScopeType,
		ScopeID:        vExec.ScopeID,
		ServerIDs:      normServerIDs,
		ExecParams:     vExec.ExecEnv,
		RedactedParams: storedParams,
		OverlapPolicy:  ov,
		MisfirePolicy:  mf,
		TimeoutSeconds: to,
		NextRunAt:      nextRun,
	}, nil
}

const (
	sqlListRunbookSchedulesAll = `
		SELECT
			s.id, s.name, s.runbook_id, rb.name, s.enabled,
			s.schedule_type, s.cron_expr, s.run_at, s.timezone,
			s.scope_mode, s.scope_type, s.scope_id, s.server_ids, s.parameter_values,
			s.overlap_policy, s.misfire_policy, s.timeout_seconds,
			s.next_run_at, s.last_run_at, s.last_status,
			s.created_by, s.updated_by, s.created_at, s.updated_at
		FROM runbook_schedules s
		INNER JOIN runbooks rb ON rb.id = s.runbook_id
		ORDER BY s.enabled DESC, s.next_run_at ASC NULLS LAST, s.id DESC`

	sqlListRunbookSchedulesByRunbook = `
		SELECT
			s.id, s.name, s.runbook_id, rb.name, s.enabled,
			s.schedule_type, s.cron_expr, s.run_at, s.timezone,
			s.scope_mode, s.scope_type, s.scope_id, s.server_ids, s.parameter_values,
			s.overlap_policy, s.misfire_policy, s.timeout_seconds,
			s.next_run_at, s.last_run_at, s.last_status,
			s.created_by, s.updated_by, s.created_at, s.updated_at
		FROM runbook_schedules s
		INNER JOIN runbooks rb ON rb.id = s.runbook_id
		WHERE s.runbook_id = $1
		ORDER BY s.enabled DESC, s.next_run_at ASC NULLS LAST, s.id DESC`

	sqlListRunbookSchedulesByEnabled = `
		SELECT
			s.id, s.name, s.runbook_id, rb.name, s.enabled,
			s.schedule_type, s.cron_expr, s.run_at, s.timezone,
			s.scope_mode, s.scope_type, s.scope_id, s.server_ids, s.parameter_values,
			s.overlap_policy, s.misfire_policy, s.timeout_seconds,
			s.next_run_at, s.last_run_at, s.last_status,
			s.created_by, s.updated_by, s.created_at, s.updated_at
		FROM runbook_schedules s
		INNER JOIN runbooks rb ON rb.id = s.runbook_id
		WHERE s.enabled = $1
		ORDER BY s.enabled DESC, s.next_run_at ASC NULLS LAST, s.id DESC`

	sqlListRunbookSchedulesByRunbookAndEnabled = `
		SELECT
			s.id, s.name, s.runbook_id, rb.name, s.enabled,
			s.schedule_type, s.cron_expr, s.run_at, s.timezone,
			s.scope_mode, s.scope_type, s.scope_id, s.server_ids, s.parameter_values,
			s.overlap_policy, s.misfire_policy, s.timeout_seconds,
			s.next_run_at, s.last_run_at, s.last_status,
			s.created_by, s.updated_by, s.created_at, s.updated_at
		FROM runbook_schedules s
		INNER JOIN runbooks rb ON rb.id = s.runbook_id
		WHERE s.runbook_id = $1 AND s.enabled = $2
		ORDER BY s.enabled DESC, s.next_run_at ASC NULLS LAST, s.id DESC`

	sqlGetRunbookScheduleByID = `
		SELECT
			s.id, s.name, s.runbook_id, rb.name, s.enabled,
			s.schedule_type, s.cron_expr, s.run_at, s.timezone,
			s.scope_mode, s.scope_type, s.scope_id, s.server_ids, s.parameter_values,
			s.overlap_policy, s.misfire_policy, s.timeout_seconds,
			s.next_run_at, s.last_run_at, s.last_status,
			s.created_by, s.updated_by, s.created_at, s.updated_at
		FROM runbook_schedules s
		INNER JOIN runbooks rb ON rb.id = s.runbook_id
		WHERE s.id = $1`

	sqlGetRunbookDefaultScopeByID = `
		SELECT default_scope_type, default_scope_id
		FROM runbooks
		WHERE id = $1`

	sqlCountScopedServersByIDs = `
		SELECT COUNT(*)
		FROM servers s
		WHERE s.id = ANY($1)
		  AND (
			EXISTS (SELECT 1 FROM server_group_members sgm WHERE sgm.server_id = s.id AND sgm.group_id = ANY($2))
			OR EXISTS (SELECT 1 FROM server_tag_members stm WHERE stm.server_id = s.id AND stm.tag_id = ANY($3))
		  )`

	sqlSelectServersJITPolicy = `
		SELECT id, jit_approval_required, jit_max_duration_minutes, jit_enforce_for_admins
		FROM servers
		WHERE id = ANY($1)`

	sqlSelectUserRoleByID = `
		SELECT role
		FROM users
		WHERE id = $1`

	sqlHasActiveRunbookJITGrant = `
		SELECT EXISTS (
			SELECT 1
			FROM approval_requests
			WHERE requester_user_id = $1
			  AND kind = 'jit_access'
			  AND status = 'approved'
			  AND revoked_at IS NULL
			  AND grant_expires_at > $2
			  AND target_server_ids @> to_jsonb($3::bigint)
			  AND capabilities @> to_jsonb('runbook'::text)
		)`
)

func resolveActorRoleTx(ctx context.Context, tx *sql.Tx, actor Actor) (auth.Role, error) {
	if actor.Role != "" {
		return actor.Role, nil
	}
	if actor.ID <= 0 {
		return "", nil
	}
	var role string
	if err := tx.QueryRowContext(ctx, sqlSelectUserRoleByID, actor.ID).Scan(&role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrForbidden
		}
		return "", err
	}
	return auth.Role(role), nil
}

func checkTargetsJITForScheduleTx(ctx context.Context, tx *sql.Tx, actorRole auth.Role, actorUserID int64, targets []resolvedTarget, now time.Time, allowActiveGrant bool) error {
	if len(targets) == 0 {
		return nil
	}
	ids := make([]int64, len(targets))
	for i, t := range targets {
		ids[i] = t.ServerID
	}
	rows, err := tx.QueryContext(ctx, sqlSelectServersJITPolicy, ids)
	if err != nil {
		return err
	}
	defer rows.Close()

	var jitServerIDs []int64
	for rows.Next() {
		var sid int64
		var pol approvals.ServerJITPolicy
		if err := rows.Scan(&sid, &pol.JITApprovalRequired, &pol.JITMaxDurationMinutes, &pol.JITEnforceForAdmins); err != nil {
			return err
		}
		if approvals.RequiresJITForActor(pol, string(actorRole)) {
			jitServerIDs = append(jitServerIDs, sid)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(jitServerIDs) == 0 {
		return nil
	}
	if !allowActiveGrant || actorUserID <= 0 {
		return fmt.Errorf("%w: target server requires JIT approval", ErrApprovalRequired)
	}
	for _, sid := range jitServerIDs {
		var hasGrant bool
		if err := tx.QueryRowContext(ctx, sqlHasActiveRunbookJITGrant, actorUserID, now.UTC(), sid).Scan(&hasGrant); err != nil {
			return err
		}
		if !hasGrant {
			return fmt.Errorf("%w: target server requires active JIT approval", ErrApprovalRequired)
		}
	}
	return nil
}

func (s *Store) isScheduleVisibleInScope(ctx context.Context, sc RunbookSchedule, scopeFilter auth.AccessScopeFilter) (bool, error) {
	if scopeFilter.Unrestricted {
		return true, nil
	}
	if scopeFilter.IsEmpty() {
		return false, nil
	}

	scopeType := sc.ScopeType
	scopeID := sc.ScopeID
	serverIDs := sc.ServerIDs
	if sc.ScopeMode == ScopeModeInherit {
		var defType string
		var defID sql.NullInt64
		err := s.db.QueryRowContext(ctx, sqlGetRunbookDefaultScopeByID, sc.RunbookID).Scan(&defType, &defID)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, classifyDBError(err)
		}
		scopeType = defType
		if defID.Valid {
			v := defID.Int64
			scopeID = &v
		} else {
			scopeID = nil
		}
		serverIDs = nil
	}

	switch scopeType {
	case ScopeAll:
		return false, nil
	case ScopeGroup:
		return scopeID != nil && scopeFilter.HasGroup(*scopeID), nil
	case ScopeTag:
		return scopeID != nil && scopeFilter.HasTag(*scopeID), nil
	case ScopeServer:
		if scopeID == nil || *scopeID <= 0 {
			return false, nil
		}
		return s.allServerIDsInScope(ctx, []int64{*scopeID}, scopeFilter)
	case ScopeCustom:
		if len(serverIDs) == 0 {
			return false, nil
		}
		return s.allServerIDsInScope(ctx, serverIDs, scopeFilter)
	default:
		return false, nil
	}
}

func (s *Store) allServerIDsInScope(ctx context.Context, serverIDs []int64, scopeFilter auth.AccessScopeFilter) (bool, error) {
	groupIDs := scopeFilter.GroupIDs
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	tagIDs := scopeFilter.TagIDs
	if tagIDs == nil {
		tagIDs = []int64{}
	}
	var allowedCount int
	if err := s.db.QueryRowContext(ctx, sqlCountScopedServersByIDs, serverIDs, groupIDs, tagIDs).Scan(&allowedCount); err != nil {
		return false, classifyDBError(err)
	}
	return allowedCount == len(serverIDs), nil
}

// ListSchedules lists runbook schedules matching filter and visible within the caller's AccessScope.
func (s *Store) ListSchedules(ctx context.Context, filter ScheduleListFilter) ([]RunbookSchedule, error) {
	scopeFilter := auth.ScopeFilterFrom(ctx)
	if scopeFilter.IsEmpty() {
		return []RunbookSchedule{}, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	switch {
	case filter.RunbookID > 0 && filter.Enabled != nil:
		rows, err = s.db.QueryContext(ctx, sqlListRunbookSchedulesByRunbookAndEnabled, filter.RunbookID, *filter.Enabled)
	case filter.RunbookID > 0:
		rows, err = s.db.QueryContext(ctx, sqlListRunbookSchedulesByRunbook, filter.RunbookID)
	case filter.Enabled != nil:
		rows, err = s.db.QueryContext(ctx, sqlListRunbookSchedulesByEnabled, *filter.Enabled)
	default:
		rows, err = s.db.QueryContext(ctx, sqlListRunbookSchedulesAll)
	}
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	items := make([]RunbookSchedule, 0)
	for rows.Next() {
		sc, err := scanRunbookSchedule(rows)
		if err != nil {
			return nil, classifyDBError(err)
		}
		items = append(items, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, classifyDBError(err)
	}
	if scopeFilter.Unrestricted {
		return items, nil
	}
	visible := make([]RunbookSchedule, 0, len(items))
	for _, sc := range items {
		ok, err := s.isScheduleVisibleInScope(ctx, sc, scopeFilter)
		if err != nil {
			return nil, err
		}
		if ok {
			visible = append(visible, sc)
		}
	}
	return visible, nil
}

// GetSchedule returns one schedule and up to 20 recent executions linked to it.
// Returns ErrNotFound when the schedule does not exist or falls outside the caller's AccessScope.
func (s *Store) GetSchedule(ctx context.Context, id int64) (ScheduleDetail, error) {
	if id <= 0 {
		return ScheduleDetail{}, ErrNotFound
	}
	scopeFilter := auth.ScopeFilterFrom(ctx)
	if scopeFilter.IsEmpty() {
		return ScheduleDetail{}, ErrNotFound
	}

	sc, err := scanRunbookSchedule(s.db.QueryRowContext(ctx, sqlGetRunbookScheduleByID, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ScheduleDetail{}, ErrNotFound
		}
		return ScheduleDetail{}, classifyDBError(err)
	}
	if !scopeFilter.Unrestricted {
		visible, err := s.isScheduleVisibleInScope(ctx, sc, scopeFilter)
		if err != nil {
			return ScheduleDetail{}, err
		}
		if !visible {
			return ScheduleDetail{}, ErrNotFound
		}
	}
	runsPage, err := s.ListRuns(ctx, RunListFilter{
		Page:       1,
		PageSize:   20,
		ScheduleID: id,
	})
	if err != nil {
		return ScheduleDetail{}, err
	}
	return ScheduleDetail{
		Schedule:   sc,
		RecentRuns: runsPage.Items,
	}, nil
}

// CreateSchedule creates a schedule, validates RBAC target scope, computes next_run_at,
// and records a fail-closed audit event in one transaction.
func (s *Store) CreateSchedule(ctx context.Context, actor Actor, req ScheduleCreateRequest) (RunbookSchedule, error) {
	var created RunbookSchedule
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rb, err := getRunbookTx(ctx, tx, req.RunbookID)
		if err != nil {
			return err
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		now := s.clock()
		v, err := validateScheduleFields(
			rb, req.Name, enabled, req.ScheduleType, req.CronExpr, req.RunAt, req.Timezone,
			req.ScopeMode, req.ScopeType, req.ScopeID, req.ServerIDs, req.ParameterValues,
			req.OverlapPolicy, req.MisfirePolicy, req.TimeoutSeconds,
			enabled, now,
		)
		if err != nil {
			return err
		}

		// Enforce caller's server scope and JIT policy at schedule creation time.
		resolved, err := resolveTargetsTx(ctx, tx, validatedExecute{
			ScopeType: v.ScopeType,
			ScopeID:   v.ScopeID,
			ServerIDs: v.ServerIDs,
		})
		if err != nil {
			return err
		}
		actorRole, err := resolveActorRoleTx(ctx, tx, actor)
		if err != nil {
			return err
		}
		if err := checkTargetsJITForScheduleTx(ctx, tx, actorRole, actor.ID, resolved, now, false); err != nil {
			return err
		}

		paramsJSON, err := json.Marshal(v.RedactedParams)
		if err != nil {
			return err
		}
		var actorID *int64
		if actor.ID > 0 {
			uid := actor.ID
			actorID = &uid
		}

		var id int64
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO runbook_schedules (
				name, runbook_id, enabled, schedule_type, cron_expr, run_at, timezone,
				scope_mode, scope_type, scope_id, server_ids, parameter_values,
				overlap_policy, misfire_policy, timeout_seconds, next_run_at,
				created_by, updated_by, created_at, updated_at
			) VALUES (
				$1, $2, $3, $4, $5, $6, $7,
				$8, $9, $10, $11, $12,
				$13, $14, $15, $16,
				$17, $17, $18, $18
			) RETURNING id`,
			v.Name, v.RunbookID, v.Enabled, v.ScheduleType, v.CronExpr, v.RunAt, v.Timezone,
			v.ScopeMode, v.ScopeType, v.ScopeID, v.ServerIDs, paramsJSON,
			v.OverlapPolicy, v.MisfirePolicy, v.TimeoutSeconds, v.NextRunAt,
			actorID, now,
		).Scan(&id); err != nil {
			return err
		}

		sc, err := scanRunbookSchedule(tx.QueryRowContext(ctx, `
			SELECT `+scheduleSelectCols+`
			FROM runbook_schedules s
			INNER JOIN runbooks rb ON rb.id = s.runbook_id
			WHERE s.id = $1`, id))
		if err != nil {
			return err
		}

		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookScheduleCreated, audit.ResourceTypeRunbookSchedule, &id, audit.OutcomeSuccess, map[string]any{
			"name":          sc.Name,
			"runbook_id":    sc.RunbookID,
			"runbook_name":  sc.RunbookName,
			"schedule_type": sc.ScheduleType,
			"cron_expr":     sc.CronExpr,
			"timezone":      sc.Timezone,
			"enabled":       sc.Enabled,
			"scope_type":    sc.ScopeType,
			"scope_id":      sc.ScopeID,
			"next_run_at":   sc.NextRunAt,
		}); err != nil {
			return err
		}
		created = sc
		return nil
	})
	if err != nil {
		return RunbookSchedule{}, err
	}
	return created, nil
}

// UpdateSchedule updates a schedule in one transaction, recomputing next_run_at
// from now whenever re-enabled or timing changes so old misfires do not burst.
func (s *Store) UpdateSchedule(ctx context.Context, actor Actor, id int64, req ScheduleUpdateRequest) (RunbookSchedule, error) {
	if id <= 0 {
		return RunbookSchedule{}, ErrNotFound
	}
	var updated RunbookSchedule
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanRunbookSchedule(tx.QueryRowContext(ctx, `
			SELECT `+scheduleSelectCols+`
			FROM runbook_schedules s
			INNER JOIN runbooks rb ON rb.id = s.runbook_id
			WHERE s.id = $1
			FOR UPDATE OF s`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		name := cur.Name
		if req.Name != nil {
			name = *req.Name
		}
		runbookID := cur.RunbookID
		if req.RunbookID != nil {
			runbookID = *req.RunbookID
		}
		enabled := cur.Enabled
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		scheduleType := cur.ScheduleType
		if req.ScheduleType != nil {
			scheduleType = *req.ScheduleType
		}
		cronExpr := cur.CronExpr
		if req.CronExprSet {
			cronExpr = req.CronExpr
		}
		runAt := cur.RunAt
		if req.RunAtSet {
			runAt = req.RunAt
		}
		timezone := cur.Timezone
		if req.Timezone != nil {
			timezone = *req.Timezone
		}
		scopeMode := cur.ScopeMode
		if req.ScopeMode != nil {
			scopeMode = *req.ScopeMode
		}
		scopeType := cur.ScopeType
		if req.ScopeType != nil {
			scopeType = *req.ScopeType
		}
		scopeID := cur.ScopeID
		if req.ScopeIDSet {
			scopeID = req.ScopeID
		}
		serverIDs := cur.ServerIDs
		if req.ServerIDs != nil {
			serverIDs = *req.ServerIDs
		}
		params := cur.ParameterValues
		if req.ParameterValues != nil {
			params = *req.ParameterValues
		}
		overlapPolicy := cur.OverlapPolicy
		if req.OverlapPolicy != nil {
			overlapPolicy = *req.OverlapPolicy
		}
		misfirePolicy := cur.MisfirePolicy
		if req.MisfirePolicy != nil {
			misfirePolicy = *req.MisfirePolicy
		}
		timeoutSeconds := cur.TimeoutSeconds
		if req.TimeoutSeconds != nil {
			timeoutSeconds = *req.TimeoutSeconds
		}

		rb, err := getRunbookTx(ctx, tx, runbookID)
		if err != nil {
			return err
		}
		now := s.clock()
		// Require future runAt when creating/switching to once or enabling a once schedule.
		requireFuture := enabled && scheduleType == ScheduleTypeOnce && (!cur.Enabled || req.RunAtSet || req.ScheduleType != nil)
		v, err := validateScheduleFields(
			rb, name, enabled, scheduleType, cronExpr, runAt, timezone,
			scopeMode, scopeType, scopeID, serverIDs, params,
			overlapPolicy, misfirePolicy, timeoutSeconds,
			requireFuture, now,
		)
		if err != nil {
			return err
		}

		resolved, err := resolveTargetsTx(ctx, tx, validatedExecute{
			ScopeType: v.ScopeType,
			ScopeID:   v.ScopeID,
			ServerIDs: v.ServerIDs,
		})
		if err != nil {
			return err
		}
		actorRole, err := resolveActorRoleTx(ctx, tx, actor)
		if err != nil {
			return err
		}
		if err := checkTargetsJITForScheduleTx(ctx, tx, actorRole, actor.ID, resolved, now, false); err != nil {
			return err
		}

		paramsJSON, err := json.Marshal(v.RedactedParams)
		if err != nil {
			return err
		}
		var actorID *int64
		if actor.ID > 0 {
			uid := actor.ID
			actorID = &uid
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE runbook_schedules SET
				name = $2,
				runbook_id = $3,
				enabled = $4,
				schedule_type = $5,
				cron_expr = $6,
				run_at = $7,
				timezone = $8,
				scope_mode = $9,
				scope_type = $10,
				scope_id = $11,
				server_ids = $12,
				parameter_values = $13,
				overlap_policy = $14,
				misfire_policy = $15,
				timeout_seconds = $16,
				next_run_at = $17,
				updated_by = $18,
				updated_at = $19
			WHERE id = $1`,
			id, v.Name, v.RunbookID, v.Enabled, v.ScheduleType, v.CronExpr, v.RunAt, v.Timezone,
			v.ScopeMode, v.ScopeType, v.ScopeID, v.ServerIDs, paramsJSON,
			v.OverlapPolicy, v.MisfirePolicy, v.TimeoutSeconds, v.NextRunAt,
			actorID, now,
		); err != nil {
			return err
		}

		sc, err := scanRunbookSchedule(tx.QueryRowContext(ctx, `
			SELECT `+scheduleSelectCols+`
			FROM runbook_schedules s
			INNER JOIN runbooks rb ON rb.id = s.runbook_id
			WHERE s.id = $1`, id))
		if err != nil {
			return err
		}

		if err := s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookScheduleUpdated, audit.ResourceTypeRunbookSchedule, &id, audit.OutcomeSuccess, map[string]any{
			"name":          sc.Name,
			"runbook_id":    sc.RunbookID,
			"enabled":       sc.Enabled,
			"schedule_type": sc.ScheduleType,
			"cron_expr":     sc.CronExpr,
			"timezone":      sc.Timezone,
			"next_run_at":   sc.NextRunAt,
			"was_enabled":   cur.Enabled,
		}); err != nil {
			return err
		}
		updated = sc
		return nil
	})
	if err != nil {
		return RunbookSchedule{}, err
	}
	return updated, nil
}

// DeleteSchedule deletes a schedule while preserving historical runbook_runs rows
// (schedule_id becomes NULL via ON DELETE SET NULL).
func (s *Store) DeleteSchedule(ctx context.Context, actor Actor, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var (
			name      string
			runbookID int64
		)
		if err := tx.QueryRowContext(ctx, `
			DELETE FROM runbook_schedules
			WHERE id = $1
			RETURNING name, runbook_id`, id).Scan(&name, &runbookID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return s.writeAuditTx(ctx, tx, actor, audit.ActionRunbookScheduleDeleted, audit.ResourceTypeRunbookSchedule, &id, audit.OutcomeSuccess, map[string]any{
			"name":       name,
			"runbook_id": runbookID,
		})
	})
}

func getRunbookTx(ctx context.Context, tx *sql.Tx, id int64) (Runbook, error) {
	if id <= 0 {
		return Runbook{}, ErrNotFound
	}
	rb, err := scanRunbook(tx.QueryRowContext(ctx, `
		SELECT `+runbookSelectCols+`
		FROM runbooks
		WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Runbook{}, ErrNotFound
		}
		return Runbook{}, err
	}
	return rb, nil
}

func (s *Store) withTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return classifyDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return classifyDBError(err)
	}
	return nil
}

// ensure auth import used for scope helpers inside schedule_store.go.
var _ = auth.AccessScopeFilter{}
