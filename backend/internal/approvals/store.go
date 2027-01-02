package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"suar/internal/secposture"
)

const (
	defaultListLimit = 50
	maxListLimit     = 200

	sqlInsertApprovalRequest = `
		INSERT INTO approval_requests (
			kind,
			status,
			requester_user_id,
			requester_mcp_token_id,
			target_server_ids,
			capabilities,
			reason,
			payload_summary,
			payload_digest,
			payload_enc,
			requested_duration_minutes,
			pending_expires_at,
			created_at,
			updated_at
		) VALUES (
			$1, 'pending', $2, $3,
			$4::jsonb, $5::jsonb, $6, $7::jsonb, $8, $9, $10, $11, $12, $12
		)
		RETURNING
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at`

	sqlGetApprovalRequest = `
		SELECT
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at
		FROM approval_requests
		WHERE id = $1`

	sqlGetApprovalRequestForUpdate = `
		SELECT
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at
		FROM approval_requests
		WHERE id = $1
		FOR UPDATE`

	sqlListApprovalRequestsUnrestricted = `
		SELECT
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, NULL::text,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at
		FROM approval_requests
		WHERE ($1::bigint IS NULL OR requester_user_id = $1)
		  AND ($2::text = '' OR (CASE WHEN status = 'pending' AND pending_expires_at <= $5 THEN 'expired' ELSE status END) = $2)
		  AND ($3::text = '' OR kind = $3)
		  AND (NOT $4::boolean OR (kind = 'jit_access' AND status = 'approved' AND revoked_at IS NULL AND grant_expires_at > $5))
		  AND ($6::bigint IS NULL OR target_server_ids @> to_jsonb($6::bigint))
		ORDER BY created_at DESC, id DESC
		LIMIT $7 OFFSET $8`

	sqlListApprovalRequestsScoped = `
		SELECT
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, NULL::text,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at
		FROM approval_requests
		WHERE ($1::bigint IS NULL OR requester_user_id = $1)
		  AND ($2::text = '' OR (CASE WHEN status = 'pending' AND pending_expires_at <= $5 THEN 'expired' ELSE status END) = $2)
		  AND ($3::text = '' OR kind = $3)
		  AND (NOT $4::boolean OR (kind = 'jit_access' AND status = 'approved' AND revoked_at IS NULL AND grant_expires_at > $5))
		  AND ($6::bigint IS NULL OR target_server_ids @> to_jsonb($6::bigint))
		  AND jsonb_array_length(target_server_ids) > 0
		  AND NOT EXISTS (
		      SELECT 1
		      FROM jsonb_array_elements_text(target_server_ids) AS elem(val)
		      WHERE NOT (elem.val::bigint = ANY($7::bigint[]))
		  )
		ORDER BY created_at DESC, id DESC
		LIMIT $8 OFFSET $9`

	sqlCountApprovalSummaryUnrestricted = `
		SELECT
			COUNT(*) FILTER (WHERE status = 'pending' AND pending_expires_at > $2)::int,
			COUNT(*) FILTER (WHERE kind = 'jit_access' AND status = 'approved' AND revoked_at IS NULL AND grant_expires_at > $2)::int
		FROM approval_requests
		WHERE ($1::bigint IS NULL OR requester_user_id = $1)`

	sqlCountApprovalSummaryScoped = `
		SELECT
			COUNT(*) FILTER (WHERE status = 'pending' AND pending_expires_at > $2)::int,
			COUNT(*) FILTER (WHERE kind = 'jit_access' AND status = 'approved' AND revoked_at IS NULL AND grant_expires_at > $2)::int
		FROM approval_requests
		WHERE ($1::bigint IS NULL OR requester_user_id = $1)
		  AND jsonb_array_length(target_server_ids) > 0
		  AND NOT EXISTS (
		      SELECT 1
		      FROM jsonb_array_elements_text(target_server_ids) AS elem(val)
		      WHERE NOT (elem.val::bigint = ANY($3::bigint[]))
		  )`

	sqlMarkApprovalExpired = `
		UPDATE approval_requests
		SET status = 'expired', payload_enc = NULL, updated_at = $1
		WHERE id = $2 AND status = 'pending'`

	sqlApproveApprovalRequest = `
		UPDATE approval_requests
		SET
			status           = 'approved',
			decided_by       = $1,
			decided_at       = $2,
			decision_note    = $3,
			grant_expires_at = $4,
			execution_ref_id = $5,
			payload_enc      = NULL,
			updated_at       = $2
		WHERE id = $6
		RETURNING
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at`

	sqlRejectApprovalRequest = `
		UPDATE approval_requests
		SET
			status        = 'rejected',
			decided_by    = $1,
			decided_at    = $2,
			decision_note = $3,
			payload_enc   = NULL,
			updated_at    = $2
		WHERE id = $4
		RETURNING
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at`

	sqlCancelApprovalRequest = `
		UPDATE approval_requests
		SET
			status      = 'cancelled',
			payload_enc = NULL,
			updated_at  = $1
		WHERE id = $2
		RETURNING
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at`

	sqlRevokeApprovalGrant = `
		UPDATE approval_requests
		SET
			status        = 'revoked',
			revoked_by    = $1,
			revoked_at    = $2,
			decision_note = CASE WHEN $3::text <> '' THEN $3 ELSE decision_note END,
			payload_enc   = NULL,
			updated_at    = $2
		WHERE id = $4
		RETURNING
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at`

	sqlHasActiveJITGrant = `
		SELECT
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, NULL::text,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at
		FROM approval_requests
		WHERE requester_user_id = $1
		  AND kind = 'jit_access'
		  AND status = 'approved'
		  AND revoked_at IS NULL
		  AND grant_expires_at > $2
		  AND target_server_ids @> to_jsonb($3::bigint)
		  AND capabilities @> to_jsonb($4::text)
		ORDER BY grant_expires_at DESC, id DESC
		LIMIT 1`

	sqlExpireStaleApprovalRequests = `
		UPDATE approval_requests
		SET status = 'expired', payload_enc = NULL, updated_at = $1
		WHERE status = 'pending'
		  AND pending_expires_at <= $1`

	sqlCountActiveAdmins = `
		SELECT COUNT(*)
		FROM users
		WHERE role = 'admin'
		  AND disabled_at IS NULL`

	sqlUpdateApprovalExecutionOutcome = `
		UPDATE approval_requests
		SET
			execution_ref_id = CASE WHEN $1::text <> '' THEN $1 ELSE execution_ref_id END,
			payload_summary  = payload_summary || $2::jsonb,
			updated_at       = $3
		WHERE id = $4
		RETURNING
			id, kind, status, requester_user_id, requester_mcp_token_id,
			target_server_ids, capabilities, reason, payload_summary, payload_digest, payload_enc,
			requested_duration_minutes, pending_expires_at,
			decided_by, decided_at, decision_note, grant_expires_at,
			revoked_by, revoked_at, execution_ref_id, created_at, updated_at`
)

// Store persists and queries approval requests in PostgreSQL with row-level
// locking, Four-Eyes enforcement, and anti-TOCTOU digest checks.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// NewStore creates a new PostgreSQL approvals store using time.Now.
func NewStore(db *sql.DB) *Store {
	return NewStoreWithClock(db, nil)
}

// NewStoreWithClock creates a Store with an injectable clock (useful for tests).
func NewStoreWithClock(db *sql.DB, nowFn func() time.Time) *Store {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Store{db: db, now: nowFn}
}

func (s *Store) clock() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// CreateRequest creates a new pending approval request inside a transaction.
func (s *Store) CreateRequest(ctx context.Context, in CreateRequestInput) (ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin create approval tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	req, err := CreateRequestTx(ctx, tx, in, s.clock())
	if err != nil {
		return ApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApprovalRequest{}, fmt.Errorf("commit create approval tx: %w", err)
	}
	return req, nil
}

// CreateRequestTx validates and inserts a pending approval request within tx.
func CreateRequestTx(ctx context.Context, tx *sql.Tx, in CreateRequestInput, now time.Time) (ApprovalRequest, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	kind := strings.TrimSpace(in.Kind)
	if !IsValidKind(kind) {
		return ApprovalRequest{}, fmt.Errorf("%w: unsupported kind %q", ErrInvalidInput, in.Kind)
	}
	reason, err := ValidateReason(in.Reason)
	if err != nil {
		return ApprovalRequest{}, err
	}

	serverIDs, err := NormalizeServerIDs(in.TargetServerIDs)
	if err != nil {
		return ApprovalRequest{}, err
	}
	caps, err := NormalizeCapabilities(in.Capabilities)
	if err != nil {
		return ApprovalRequest{}, err
	}

	durationMins := in.RequestedDurationMinutes
	digest := strings.TrimSpace(in.PayloadDigest)

	switch kind {
	case KindJITAccess:
		if len(serverIDs) == 0 {
			return ApprovalRequest{}, fmt.Errorf("%w: jit_access requires at least one target server", ErrInvalidInput)
		}
		if len(caps) == 0 {
			return ApprovalRequest{}, fmt.Errorf("%w: jit_access requires at least one capability", ErrInvalidInput)
		}
		if durationMins < MinJITDurationMins || durationMins > MaxJITDurationMins {
			return ApprovalRequest{}, fmt.Errorf("%w: requested_duration_minutes must be between %d and %d", ErrInvalidInput, MinJITDurationMins, MaxJITDurationMins)
		}
	case KindRunbookExec:
		if len(serverIDs) == 0 {
			return ApprovalRequest{}, fmt.Errorf("%w: runbook_exec requires at least one target server", ErrInvalidInput)
		}
		if digest == "" {
			return ApprovalRequest{}, fmt.Errorf("%w: runbook_exec requires payload_digest", ErrInvalidInput)
		}
		if durationMins != 0 {
			return ApprovalRequest{}, fmt.Errorf("%w: requested_duration_minutes must be 0 for %s", ErrInvalidInput, kind)
		}
	case KindMCPAction:
		if digest == "" {
			return ApprovalRequest{}, fmt.Errorf("%w: mcp_action requires payload_digest", ErrInvalidInput)
		}
		if durationMins != 0 {
			return ApprovalRequest{}, fmt.Errorf("%w: requested_duration_minutes must be 0 for %s", ErrInvalidInput, kind)
		}
	}

	ttl := in.PendingTTL
	if ttl <= 0 {
		ttl = DefaultPendingTTL
	}
	pendingExpiresAt := now.Add(ttl)

	summary := in.PayloadSummary
	if summary == nil {
		summary = map[string]any{}
	}

	serverIDsJSON, err := json.Marshal(serverIDs)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("marshal target_server_ids: %w", err)
	}
	capsJSON, err := json.Marshal(caps)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("marshal capabilities: %w", err)
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("marshal payload_summary: %w", err)
	}

	var reqUserArg, reqMCPArg, payloadEncArg any
	if in.RequesterUserID != nil && *in.RequesterUserID > 0 {
		reqUserArg = *in.RequesterUserID
	}
	if in.RequesterMCPTokenID != nil && *in.RequesterMCPTokenID > 0 {
		reqMCPArg = *in.RequesterMCPTokenID
	}
	if strings.TrimSpace(in.PayloadEnc) != "" {
		payloadEncArg = in.PayloadEnc
	}

	row := tx.QueryRowContext(
		ctx,
		sqlInsertApprovalRequest,
		kind,
		reqUserArg,
		reqMCPArg,
		string(serverIDsJSON),
		string(capsJSON),
		reason,
		string(summaryJSON),
		digest,
		payloadEncArg,
		durationMins,
		pendingExpiresAt,
		now,
	)
	req, err := scanApprovalRow(row, now)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("insert approval_requests: %w", err)
	}
	return req, nil
}

// GetRequest fetches an approval request by ID, reflecting pending requests
// past pending_expires_at as expired.
func (s *Store) GetRequest(ctx context.Context, id int64) (ApprovalRequest, error) {
	if id <= 0 {
		return ApprovalRequest{}, fmt.Errorf("%w: id must be positive", ErrInvalidInput)
	}
	req, err := scanApprovalRow(s.db.QueryRowContext(ctx, sqlGetApprovalRequest, id), s.clock())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequest{}, ErrNotFound
		}
		return ApprovalRequest{}, fmt.Errorf("get approval request %d: %w", id, err)
	}
	return req, nil
}

// ListRequests lists approval requests filtered by requester, server scope,
// status, kind, target server, or active JIT grants.
func (s *Store) ListRequests(ctx context.Context, filter ListFilter) ([]ApprovalRequest, error) {
	if filter.AllowedServerIDs != nil && len(filter.AllowedServerIDs) == 0 {
		return []ApprovalRequest{}, nil
	}
	if filter.Status != "" && !IsValidStatus(filter.Status) {
		return nil, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, filter.Status)
	}
	if filter.Kind != "" && !IsValidKind(filter.Kind) {
		return nil, fmt.Errorf("%w: invalid kind %q", ErrInvalidInput, filter.Kind)
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	now := s.clock()
	var reqUserArg, serverIDArg any
	if filter.RequesterOnlyUserID != nil && *filter.RequesterOnlyUserID > 0 {
		reqUserArg = *filter.RequesterOnlyUserID
	}
	if filter.ServerID != nil && *filter.ServerID > 0 {
		serverIDArg = *filter.ServerID
	}

	var (
		rows *sql.Rows
		err  error
	)
	if filter.AllowedServerIDs == nil {
		rows, err = s.db.QueryContext(
			ctx,
			sqlListApprovalRequestsUnrestricted,
			reqUserArg,
			filter.Status,
			filter.Kind,
			filter.ActiveGrantsOnly,
			now,
			serverIDArg,
			limit,
			offset,
		)
	} else {
		rows, err = s.db.QueryContext(
			ctx,
			sqlListApprovalRequestsScoped,
			reqUserArg,
			filter.Status,
			filter.Kind,
			filter.ActiveGrantsOnly,
			now,
			serverIDArg,
			filter.AllowedServerIDs,
			limit,
			offset,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("list approval_requests: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]ApprovalRequest, 0)
	for rows.Next() {
		req, err := scanApprovalRow(rows, now)
		if err != nil {
			return nil, fmt.Errorf("scan approval_requests row: %w", err)
		}
		out = append(out, req)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate approval_requests: %w", err)
	}
	return out, nil
}

// CountSummary computes exact scoped pending and active JIT grant counts using
// a lightweight aggregate query without loading JSONB request payloads.
func (s *Store) CountSummary(ctx context.Context, filter ListFilter) (SummaryCounts, error) {
	if filter.AllowedServerIDs != nil && len(filter.AllowedServerIDs) == 0 {
		return SummaryCounts{}, nil
	}
	now := s.clock()
	var reqUserArg any
	if filter.RequesterOnlyUserID != nil && *filter.RequesterOnlyUserID > 0 {
		reqUserArg = *filter.RequesterOnlyUserID
	}

	var out SummaryCounts
	var err error
	if filter.AllowedServerIDs == nil {
		err = s.db.QueryRowContext(ctx, sqlCountApprovalSummaryUnrestricted, reqUserArg, now).
			Scan(&out.PendingCount, &out.ActiveGrantsCount)
	} else {
		err = s.db.QueryRowContext(ctx, sqlCountApprovalSummaryScoped, reqUserArg, now, filter.AllowedServerIDs).
			Scan(&out.PendingCount, &out.ActiveGrantsCount)
	}
	if err != nil {
		return SummaryCounts{}, fmt.Errorf("count approval_requests summary: %w", err)
	}
	return out, nil
}

// ApproveRequest atomically locks and approves a pending request, enforcing
// Four-Eyes separation, expiry checks, and anti-TOCTOU payload digest matching.
func (s *Store) ApproveRequest(
	ctx context.Context,
	id int64,
	deciderUserID int64,
	decisionNote string,
	expectedDigest string,
	executionRefID string,
) (ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin approve tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := s.clock()
	req, expiredNow, err := approveRequestTxInternal(ctx, tx, id, deciderUserID, decisionNote, expectedDigest, executionRefID, now)
	if err != nil {
		if expiredNow {
			_ = tx.Commit()
		}
		return ApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApprovalRequest{}, fmt.Errorf("commit approve tx: %w", err)
	}
	return req, nil
}

// ApproveRequestTx approves a pending request inside a caller-managed tx.
func ApproveRequestTx(
	ctx context.Context,
	tx *sql.Tx,
	id int64,
	deciderUserID int64,
	decisionNote string,
	expectedDigest string,
	executionRefID string,
	now time.Time,
) (ApprovalRequest, error) {
	req, _, err := approveRequestTxInternal(ctx, tx, id, deciderUserID, decisionNote, expectedDigest, executionRefID, now)
	return req, err
}

func approveRequestTxInternal(
	ctx context.Context,
	tx *sql.Tx,
	id int64,
	deciderUserID int64,
	decisionNote string,
	expectedDigest string,
	executionRefID string,
	now time.Time,
) (ApprovalRequest, bool, error) {
	if id <= 0 || deciderUserID <= 0 {
		return ApprovalRequest{}, false, fmt.Errorf("%w: id and deciderUserID must be positive", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cleanNote, err := ValidateDecisionNote(decisionNote)
	if err != nil {
		return ApprovalRequest{}, false, err
	}
	cleanRef := secposture.SanitizeSingleLine(executionRefID, 128)

	current, err := scanApprovalRowRaw(tx.QueryRowContext(ctx, sqlGetApprovalRequestForUpdate, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequest{}, false, ErrNotFound
		}
		return ApprovalRequest{}, false, fmt.Errorf("lock approval %d: %w", id, err)
	}

	if current.Status != StatusPending {
		return ApprovalRequest{}, false, ErrNotPending
	}
	if !now.Before(current.PendingExpiresAt) {
		if _, uErr := tx.ExecContext(ctx, sqlMarkApprovalExpired, now, id); uErr != nil {
			return ApprovalRequest{}, false, fmt.Errorf("expire stale approval %d: %w", id, uErr)
		}
		return ApprovalRequest{}, true, ErrNotPending
	}

	if current.RequesterUserID != nil && *current.RequesterUserID == deciderUserID {
		return ApprovalRequest{}, false, ErrSelfApprovalForbidden
	}

	if current.Kind == KindRunbookExec || current.Kind == KindMCPAction {
		if !VerifyDigest(expectedDigest, current.PayloadDigest) {
			return ApprovalRequest{}, false, ErrPayloadModified
		}
	}

	var grantExpiresArg any
	if current.Kind == KindJITAccess {
		exp := now.Add(time.Duration(current.RequestedDurationMinutes) * time.Minute)
		grantExpiresArg = exp
	}

	updated, err := scanApprovalRow(
		tx.QueryRowContext(ctx, sqlApproveApprovalRequest, deciderUserID, now, cleanNote, grantExpiresArg, cleanRef, id),
		now,
	)
	if err != nil {
		return ApprovalRequest{}, false, fmt.Errorf("approve approval %d: %w", id, err)
	}
	return updated, false, nil
}

// RejectRequest atomically locks and rejects a pending request (enforcing Four-Eyes).
func (s *Store) RejectRequest(ctx context.Context, id, deciderUserID int64, decisionNote string) (ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin reject tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := s.clock()
	req, expiredNow, err := rejectRequestTxInternal(ctx, tx, id, deciderUserID, decisionNote, now)
	if err != nil {
		if expiredNow {
			_ = tx.Commit()
		}
		return ApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApprovalRequest{}, fmt.Errorf("commit reject tx: %w", err)
	}
	return req, nil
}

// RejectRequestTx rejects a pending request inside a caller-managed tx.
func RejectRequestTx(ctx context.Context, tx *sql.Tx, id, deciderUserID int64, decisionNote string, now time.Time) (ApprovalRequest, error) {
	req, _, err := rejectRequestTxInternal(ctx, tx, id, deciderUserID, decisionNote, now)
	return req, err
}

func rejectRequestTxInternal(
	ctx context.Context,
	tx *sql.Tx,
	id int64,
	deciderUserID int64,
	decisionNote string,
	now time.Time,
) (ApprovalRequest, bool, error) {
	if id <= 0 || deciderUserID <= 0 {
		return ApprovalRequest{}, false, fmt.Errorf("%w: id and deciderUserID must be positive", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cleanNote, err := ValidateDecisionNote(decisionNote)
	if err != nil {
		return ApprovalRequest{}, false, err
	}

	current, err := scanApprovalRowRaw(tx.QueryRowContext(ctx, sqlGetApprovalRequestForUpdate, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequest{}, false, ErrNotFound
		}
		return ApprovalRequest{}, false, fmt.Errorf("lock approval %d: %w", id, err)
	}
	if current.Status != StatusPending {
		return ApprovalRequest{}, false, ErrNotPending
	}
	if !now.Before(current.PendingExpiresAt) {
		if _, uErr := tx.ExecContext(ctx, sqlMarkApprovalExpired, now, id); uErr != nil {
			return ApprovalRequest{}, false, fmt.Errorf("expire stale approval %d: %w", id, uErr)
		}
		return ApprovalRequest{}, true, ErrNotPending
	}
	if current.RequesterUserID != nil && *current.RequesterUserID == deciderUserID {
		return ApprovalRequest{}, false, ErrSelfApprovalForbidden
	}

	updated, err := scanApprovalRow(
		tx.QueryRowContext(ctx, sqlRejectApprovalRequest, deciderUserID, now, cleanNote, id),
		now,
	)
	if err != nil {
		return ApprovalRequest{}, false, fmt.Errorf("reject approval %d: %w", id, err)
	}
	return updated, false, nil
}

// CancelRequest lets the original requester cancel their own pending request.
func (s *Store) CancelRequest(ctx context.Context, id, actorUserID int64) (ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin cancel tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	req, err := CancelRequestTx(ctx, tx, id, actorUserID, s.clock())
	if err != nil {
		return ApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApprovalRequest{}, fmt.Errorf("commit cancel tx: %w", err)
	}
	return req, nil
}

// CancelRequestTx cancels a pending request inside a caller-managed tx.
func CancelRequestTx(ctx context.Context, tx *sql.Tx, id, actorUserID int64, now time.Time) (ApprovalRequest, error) {
	if id <= 0 || actorUserID <= 0 {
		return ApprovalRequest{}, fmt.Errorf("%w: id and actorUserID must be positive", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	current, err := scanApprovalRowRaw(tx.QueryRowContext(ctx, sqlGetApprovalRequestForUpdate, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequest{}, ErrNotFound
		}
		return ApprovalRequest{}, fmt.Errorf("lock approval %d: %w", id, err)
	}
	if current.RequesterUserID == nil || *current.RequesterUserID != actorUserID {
		return ApprovalRequest{}, ErrForbidden
	}
	if current.Status != StatusPending || !now.Before(current.PendingExpiresAt) {
		return ApprovalRequest{}, ErrNotPending
	}

	updated, err := scanApprovalRow(tx.QueryRowContext(ctx, sqlCancelApprovalRequest, now, id), now)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("cancel approval %d: %w", id, err)
	}
	return updated, nil
}

// RevokeGrant immediately revokes an active approved JIT access grant.
func (s *Store) RevokeGrant(ctx context.Context, id, actorUserID int64, note string) (ApprovalRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin revoke grant tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	req, err := RevokeGrantTx(ctx, tx, id, actorUserID, note, s.clock())
	if err != nil {
		return ApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApprovalRequest{}, fmt.Errorf("commit revoke grant tx: %w", err)
	}
	return req, nil
}

// RevokeGrantTx revokes an active JIT grant inside a caller-managed tx.
func RevokeGrantTx(ctx context.Context, tx *sql.Tx, id, actorUserID int64, note string, now time.Time) (ApprovalRequest, error) {
	if id <= 0 || actorUserID <= 0 {
		return ApprovalRequest{}, fmt.Errorf("%w: id and actorUserID must be positive", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cleanNote, err := ValidateDecisionNote(note)
	if err != nil {
		return ApprovalRequest{}, err
	}

	current, err := scanApprovalRowRaw(tx.QueryRowContext(ctx, sqlGetApprovalRequestForUpdate, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequest{}, ErrNotFound
		}
		return ApprovalRequest{}, fmt.Errorf("lock approval %d: %w", id, err)
	}
	if current.Kind != KindJITAccess ||
		current.Status != StatusApproved ||
		current.RevokedAt != nil ||
		current.GrantExpiresAt == nil ||
		!now.Before(*current.GrantExpiresAt) {
		return ApprovalRequest{}, ErrNotRevocable
	}

	updated, err := scanApprovalRow(tx.QueryRowContext(ctx, sqlRevokeApprovalGrant, actorUserID, now, cleanNote, id), now)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("revoke approval %d: %w", id, err)
	}
	return updated, nil
}

// HasActiveJITGrant reports whether userID currently holds an active, non-revoked
// JIT access grant covering serverID and capability, returning the longest-lived
// matching grant when present.
func (s *Store) HasActiveJITGrant(ctx context.Context, userID, serverID int64, capability string) (bool, *ApprovalRequest, error) {
	if userID <= 0 || serverID <= 0 {
		return false, nil, fmt.Errorf("%w: userID and serverID must be positive", ErrInvalidInput)
	}
	capNorm := strings.ToLower(strings.TrimSpace(capability))
	if capNorm != CapabilityWebSSH && capNorm != CapabilitySFTPWrite && capNorm != CapabilityRunbook {
		return false, nil, fmt.Errorf("%w: unsupported capability %q", ErrInvalidInput, capability)
	}

	now := s.clock()
	req, err := scanApprovalRow(s.db.QueryRowContext(ctx, sqlHasActiveJITGrant, userID, now, serverID, capNorm), now)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("check active JIT grant: %w", err)
	}
	return true, &req, nil
}

// ExpireStaleRequests marks all pending approval requests whose pending_expires_at
// has elapsed as expired and returns the count updated.
func (s *Store) ExpireStaleRequests(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, sqlExpireStaleApprovalRequests, s.clock())
	if err != nil {
		return 0, fmt.Errorf("expire stale approval requests: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("expire stale approval requests rows affected: %w", err)
	}
	return affected, nil
}

// CountActiveAdmins returns the number of enabled (disabled_at IS NULL) admin users.
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, sqlCountActiveAdmins).Scan(&count); err != nil {
		return 0, fmt.Errorf("count active admins: %w", err)
	}
	return count, nil
}

// RecordExecutionOutcome updates execution_ref_id and merges execution_summary
// into payload_summary after an approved runbook or MCP action runs.
func (s *Store) RecordExecutionOutcome(ctx context.Context, id int64, executionRefID string, execSummary map[string]any) (ApprovalRequest, error) {
	if id <= 0 {
		return ApprovalRequest{}, fmt.Errorf("%w: id must be positive", ErrInvalidInput)
	}
	patch := map[string]any{}
	if len(execSummary) > 0 {
		patch["execution_summary"] = execSummary
	}
	patchJSON, err := json.Marshal(patch)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("marshal execution summary: %w", err)
	}
	cleanRef := secposture.SanitizeSingleLine(executionRefID, 128)
	now := s.clock()
	req, err := scanApprovalRow(
		s.db.QueryRowContext(ctx, sqlUpdateApprovalExecutionOutcome, cleanRef, string(patchJSON), now, id),
		now,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ApprovalRequest{}, ErrNotFound
		}
		return ApprovalRequest{}, fmt.Errorf("record execution outcome %d: %w", id, err)
	}
	return req, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanApprovalRow(row rowScanner, now time.Time) (ApprovalRequest, error) {
	req, err := scanApprovalRowRaw(row)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if req.Status == StatusPending && !now.Before(req.PendingExpiresAt) {
		req.Status = StatusExpired
	}
	return req, nil
}

func scanApprovalRowRaw(row rowScanner) (ApprovalRequest, error) {
	var (
		req            ApprovalRequest
		reqUserID      sql.NullInt64
		reqMCPTokenID  sql.NullInt64
		targetsRaw     []byte
		capsRaw        []byte
		summaryRaw     []byte
		payloadEnc     sql.NullString
		decidedBy      sql.NullInt64
		decidedAt      sql.NullTime
		grantExpiresAt sql.NullTime
		revokedBy      sql.NullInt64
		revokedAt      sql.NullTime
	)
	if err := row.Scan(
		&req.ID,
		&req.Kind,
		&req.Status,
		&reqUserID,
		&reqMCPTokenID,
		&targetsRaw,
		&capsRaw,
		&req.Reason,
		&summaryRaw,
		&req.PayloadDigest,
		&payloadEnc,
		&req.RequestedDurationMinutes,
		&req.PendingExpiresAt,
		&decidedBy,
		&decidedAt,
		&req.DecisionNote,
		&grantExpiresAt,
		&revokedBy,
		&revokedAt,
		&req.ExecutionRefID,
		&req.CreatedAt,
		&req.UpdatedAt,
	); err != nil {
		return ApprovalRequest{}, err
	}
	if payloadEnc.Valid {
		req.PayloadEnc = payloadEnc.String
	}

	if reqUserID.Valid {
		v := reqUserID.Int64
		req.RequesterUserID = &v
	}
	if reqMCPTokenID.Valid {
		v := reqMCPTokenID.Int64
		req.RequesterMCPTokenID = &v
	}
	if decidedBy.Valid {
		v := decidedBy.Int64
		req.DecidedBy = &v
	}
	if decidedAt.Valid {
		t := decidedAt.Time.UTC()
		req.DecidedAt = &t
	}
	if grantExpiresAt.Valid {
		t := grantExpiresAt.Time.UTC()
		req.GrantExpiresAt = &t
	}
	if revokedBy.Valid {
		v := revokedBy.Int64
		req.RevokedBy = &v
	}
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		req.RevokedAt = &t
	}

	req.PendingExpiresAt = req.PendingExpiresAt.UTC()
	req.CreatedAt = req.CreatedAt.UTC()
	req.UpdatedAt = req.UpdatedAt.UTC()

	if len(targetsRaw) > 0 {
		if err := json.Unmarshal(targetsRaw, &req.TargetServerIDs); err != nil {
			return ApprovalRequest{}, fmt.Errorf("unmarshal target_server_ids: %w", err)
		}
	}
	if req.TargetServerIDs == nil {
		req.TargetServerIDs = []int64{}
	}
	if len(capsRaw) > 0 {
		if err := json.Unmarshal(capsRaw, &req.Capabilities); err != nil {
			return ApprovalRequest{}, fmt.Errorf("unmarshal capabilities: %w", err)
		}
	}
	if req.Capabilities == nil {
		req.Capabilities = []string{}
	}
	if len(summaryRaw) > 0 {
		if err := json.Unmarshal(summaryRaw, &req.PayloadSummary); err != nil {
			return ApprovalRequest{}, fmt.Errorf("unmarshal payload_summary: %w", err)
		}
	}
	if req.PayloadSummary == nil {
		req.PayloadSummary = map[string]any{}
	}

	return req, nil
}
