package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

func insertApprovalTestUser(t *testing.T, db *sql.DB, username, role string, disabled bool) int64 {
	t.Helper()
	var id int64
	var disabledAt any
	if disabled {
		disabledAt = time.Now().UTC()
	}
	err := db.QueryRowContext(context.Background(), `
		INSERT INTO users (username, password_hash, role, disabled_at, created_at, updated_at)
		VALUES ($1, 'hash', $2, $3, NOW(), NOW())
		RETURNING id`, username, role, disabledAt).Scan(&id)
	if err != nil {
		t.Fatalf("insert test user %s: %v", username, err)
	}
	return id
}

func insertApprovalTestServer(t *testing.T, db *sql.DB, name, host string) int64 {
	t.Helper()
	var id int64
	err := db.QueryRowContext(context.Background(), `
		INSERT INTO servers (name, hostname, port, username, auth_method)
		VALUES ($1, $2, 22, 'ops', 'ssh_key')
		RETURNING id`, name, host).Scan(&id)
	if err != nil {
		t.Fatalf("insert test server %s: %v", name, err)
	}
	return id
}

func TestStoreJITLifecycleFourEyesTOCTOUConcurrencyExpiryAndScoping(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	admin1 := insertApprovalTestUser(t, db, "jit-admin-1", "admin", false)
	admin2 := insertApprovalTestUser(t, db, "jit-admin-2", "admin", false)
	_ = insertApprovalTestUser(t, db, "jit-admin-disabled", "admin", true)
	op1 := insertApprovalTestUser(t, db, "jit-op-1", "operator", false)

	srvA := insertApprovalTestServer(t, db, "prod-a", "10.98.0.1")
	srvB := insertApprovalTestServer(t, db, "prod-b", "10.98.0.2")

	var muClock sync.Mutex
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time {
		muClock.Lock()
		defer muClock.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		muClock.Lock()
		now = now.Add(d)
		muClock.Unlock()
	}

	store := NewStoreWithClock(db, clock)

	// 1. CountActiveAdmins ignores disabled admin and operators.
	activeAdmins, err := store.CountActiveAdmins(ctx)
	if err != nil || activeAdmins != 2 {
		t.Fatalf("CountActiveAdmins = (%d, %v), want 2", activeAdmins, err)
	}

	// 2. Migration 0044 CHECK constraints reject invalid values.
	if _, err := db.ExecContext(ctx, `UPDATE servers SET jit_max_duration_minutes = 2 WHERE id = $1`, srvA); err == nil {
		t.Fatal("expected CHECK violation for jit_max_duration_minutes < 5")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, expires_at, approval_mode, max_blast_radius)
		VALUES ($1, 'bad', 'pfx', 'hash1', NOW() + INTERVAL '1 day', 'bogus', 5)`, admin1); err == nil {
		t.Fatal("expected CHECK violation for invalid mcp_tokens.approval_mode")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, expires_at, approval_mode, max_blast_radius)
		VALUES ($1, 'bad2', 'pfx2', 'hash2', NOW() + INTERVAL '1 day', 'mutating_only', 0)`, admin1); err == nil {
		t.Fatal("expected CHECK violation for max_blast_radius = 0")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO approval_requests (kind, status, reason, pending_expires_at)
		VALUES ('jit_access', 'pending', 'short', NOW() + INTERVAL '10 min')`); err == nil {
		t.Fatal("expected CHECK violation for reason < 10 chars")
	}

	// 3. Full JIT Access lifecycle: Create -> HasActiveJITGrant(false) -> Self-Approve rejected ->
	// Admin approve -> HasActiveJITGrant(true for matching cap/server, false for others) -> Revoke -> false.
	jitReq, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityWebSSH},
		Reason:                   "Emergency incident debugging on prod-a",
		RequestedDurationMinutes: 30,
	})
	if err != nil {
		t.Fatalf("CreateRequest jit_access: %v", err)
	}
	if jitReq.Status != StatusPending || len(jitReq.TargetServerIDs) != 1 {
		t.Fatalf("unexpected created jit request: %+v", jitReq)
	}

	has, _, err := store.HasActiveJITGrant(ctx, op1, srvA, CapabilityWebSSH)
	if err != nil || has {
		t.Fatalf("pending request must not grant JIT access: has=%v err=%v", has, err)
	}

	// Four-Eyes Principle: requester cannot approve or reject own request.
	if _, err := store.ApproveRequest(ctx, jitReq.ID, op1, "self", "", ""); !errors.Is(err, ErrSelfApprovalForbidden) {
		t.Fatalf("self-approve err = %v, want ErrSelfApprovalForbidden", err)
	}
	if _, err := store.RejectRequest(ctx, jitReq.ID, op1, "self"); !errors.Is(err, ErrSelfApprovalForbidden) {
		t.Fatalf("self-reject err = %v, want ErrSelfApprovalForbidden", err)
	}
	// Non-requester cannot cancel.
	if _, err := store.CancelRequest(ctx, jitReq.ID, admin1); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-requester cancel err = %v, want ErrForbidden", err)
	}

	// Approve by admin1.
	approved, err := store.ApproveRequest(ctx, jitReq.ID, admin1, "Approved for ticket INC-42", "", "")
	if err != nil {
		t.Fatalf("ApproveRequest jit_access: %v", err)
	}
	if approved.Status != StatusApproved || approved.GrantExpiresAt == nil || approved.DecidedBy == nil || *approved.DecidedBy != admin1 {
		t.Fatalf("unexpected approved jit grant: %+v", approved)
	}

	// Matching capability + server -> true; different capability or server -> false.
	has, grant, err := store.HasActiveJITGrant(ctx, op1, srvA, CapabilityWebSSH)
	if err != nil || !has || grant == nil || grant.ID != jitReq.ID {
		t.Fatalf("expected active JIT grant for webssh on srvA: has=%v grant=%+v err=%v", has, grant, err)
	}
	if hasSFTP, _, err := store.HasActiveJITGrant(ctx, op1, srvA, CapabilitySFTPWrite); err != nil || hasSFTP {
		t.Fatalf("grant must not cover unrequested capability sftp_write: has=%v err=%v", hasSFTP, err)
	}
	if hasOtherSrv, _, err := store.HasActiveJITGrant(ctx, op1, srvB, CapabilityWebSSH); err != nil || hasOtherSrv {
		t.Fatalf("grant must not cover srvB: has=%v err=%v", hasOtherSrv, err)
	}

	// Revoke active JIT grant -> immediately invalidates HasActiveJITGrant; second revoke -> ErrNotRevocable.
	revoked, err := store.RevokeGrant(ctx, jitReq.ID, admin2, "Incident resolved early")
	if err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if revoked.Status != StatusRevoked || revoked.RevokedBy == nil || *revoked.RevokedBy != admin2 || revoked.RevokedAt == nil {
		t.Fatalf("unexpected revoked grant: %+v", revoked)
	}
	if hasAfter, _, err := store.HasActiveJITGrant(ctx, op1, srvA, CapabilityWebSSH); err != nil || hasAfter {
		t.Fatalf("revoked grant must not be active: has=%v err=%v", hasAfter, err)
	}
	if _, err := store.RevokeGrant(ctx, jitReq.ID, admin2, "again"); !errors.Is(err, ErrNotRevocable) {
		t.Fatalf("double revoke err = %v, want ErrNotRevocable", err)
	}

	// 4. Anti-TOCTOU on runbook_exec: wrong digest -> ErrPayloadModified (stays pending); matching digest -> approved!
	rbDigest := ComputeRunbookDigest(7, "systemctl restart nginx", []int64{srvA, srvB}, map[string]string{"env": "prod"})
	rbReq, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:            KindRunbookExec,
		RequesterUserID: &op1,
		TargetServerIDs: []int64{srvA, srvB},
		Reason:          "Rolling nginx reload across prod-a and prod-b",
		PayloadSummary:  map[string]any{"runbook_name": "Reload Nginx"},
		PayloadDigest:   rbDigest,
	})
	if err != nil {
		t.Fatalf("CreateRequest runbook_exec: %v", err)
	}
	if _, err := store.ApproveRequest(ctx, rbReq.ID, admin1, "ok", "deadbeef", "run-1"); !errors.Is(err, ErrPayloadModified) {
		t.Fatalf("mismatched digest err = %v, want ErrPayloadModified", err)
	}
	stillPending, err := store.GetRequest(ctx, rbReq.ID)
	if err != nil || stillPending.Status != StatusPending {
		t.Fatalf("mismatched digest must leave request pending, got %+v err=%v", stillPending, err)
	}
	rbApproved, err := store.ApproveRequest(ctx, rbReq.ID, admin1, "verified", rbDigest, "run-99")
	if err != nil || rbApproved.Status != StatusApproved || rbApproved.ExecutionRefID != "run-99" {
		t.Fatalf("expected runbook approved with execution_ref_id, got %+v err=%v", rbApproved, err)
	}

	// 5. Concurrent Double-Approve Race Test (FOR UPDATE): 2 goroutines race on same pending request ->
	// exactly 1 succeeds and 1 receives ErrNotPending.
	mcpDigest := ComputeMCPActionDigest("restart_service", []int64{srvA}, []byte(`{"service":"caddy"}`))
	raceReq, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:            KindMCPAction,
		RequesterUserID: &op1,
		TargetServerIDs: []int64{srvA},
		Reason:          "MCP agent requests restarting caddy on prod-a",
		PayloadSummary:  map[string]any{"tool": "restart_service"},
		PayloadDigest:   mcpDigest,
	})
	if err != nil {
		t.Fatalf("CreateRequest mcp_action: %v", err)
	}

	startGate := make(chan struct{})
	var succeeded, notPending atomic.Int32
	var raceWG sync.WaitGroup
	for _, decider := range []int64{admin1, admin2} {
		raceWG.Add(1)
		go func(uid int64) {
			defer raceWG.Done()
			<-startGate
			_, aErr := store.ApproveRequest(ctx, raceReq.ID, uid, "approved", mcpDigest, "mcp-call-1")
			if aErr == nil {
				succeeded.Add(1)
			} else if errors.Is(aErr, ErrNotPending) {
				notPending.Add(1)
			} else {
				t.Errorf("unexpected concurrent approve error: %v", aErr)
			}
		}(decider)
	}
	close(startGate)
	raceWG.Wait()
	if succeeded.Load() != 1 || notPending.Load() != 1 {
		t.Fatalf("concurrent double-approve: succeeded=%d notPending=%d, want 1/1", succeeded.Load(), notPending.Load())
	}

	// 6. ListRequests scoping: RequesterOnlyUserID, AllowedServerIDs empty slice -> 0,
	// AllowedServerIDs: [srvA] hides rbReq (which also touches srvB) and empty-target requests!
	emptyTargetMCP, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:            KindMCPAction,
		RequesterUserID: &admin1,
		TargetServerIDs: []int64{},
		Reason:          "Global MCP diagnostic action requiring approval",
		PayloadDigest:   ComputeMCPActionDigest("global_check", nil, nil),
	})
	if err != nil {
		t.Fatalf("CreateRequest empty-target mcp: %v", err)
	}
	// Cancel emptyTargetMCP by requester admin1.
	cancelled, err := store.CancelRequest(ctx, emptyTargetMCP.ID, admin1)
	if err != nil || cancelled.Status != StatusCancelled {
		t.Fatalf("CancelRequest = (%+v, %v)", cancelled, err)
	}

	zeroList, err := store.ListRequests(ctx, ListFilter{AllowedServerIDs: []int64{}})
	if err != nil || len(zeroList) != 0 {
		t.Fatalf("empty AllowedServerIDs must return 0 results, got %d err=%v", len(zeroList), err)
	}

	scopedA, err := store.ListRequests(ctx, ListFilter{AllowedServerIDs: []int64{srvA}})
	if err != nil {
		t.Fatalf("ListRequests scoped srvA: %v", err)
	}
	for _, r := range scopedA {
		if r.ID == rbReq.ID || r.ID == emptyTargetMCP.ID {
			t.Fatalf("scoped srvA leaked out-of-scope request id=%d targets=%v", r.ID, r.TargetServerIDs)
		}
	}
	if len(scopedA) != 2 { // jitReq + raceReq
		t.Fatalf("scoped srvA len = %d, want 2", len(scopedA))
	}

	onlyAdmin1, err := store.ListRequests(ctx, ListFilter{RequesterOnlyUserID: &admin1})
	if err != nil || len(onlyAdmin1) != 1 || onlyAdmin1[0].ID != emptyTargetMCP.ID {
		t.Fatalf("RequesterOnlyUserID admin1 unexpected: %+v err=%v", onlyAdmin1, err)
	}

	// 7. RejectRequest by second admin + Expiry + Sweeper lifecycle.
	rejReq, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvB},
		Capabilities:             []string{CapabilitySFTPWrite},
		Reason:                   "Requesting temporary SFTP write on prod-b",
		RequestedDurationMinutes: 15,
	})
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := store.RejectRequest(ctx, rejReq.ID, admin2, "Use CI pipeline instead")
	if err != nil || rejected.Status != StatusRejected {
		t.Fatalf("RejectRequest = (%+v, %v)", rejected, err)
	}

	expReq1, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityRunbook},
		Reason:                   "Short-lived pending request to test expiry",
		RequestedDurationMinutes: 10,
		PendingTTL:               5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	expReq2, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityWebSSH},
		Reason:                   "Second pending request for sweeper test",
		RequestedDurationMinutes: 10,
		PendingTTL:               5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advance clock past 5m TTL.
	advance(10 * time.Minute)

	gotExp, err := store.GetRequest(ctx, expReq1.ID)
	if err != nil || gotExp.Status != StatusExpired {
		t.Fatalf("expired GetRequest status = %q, want expired", gotExp.Status)
	}
	if _, err := store.ApproveRequest(ctx, expReq1.ID, admin1, "late", "", ""); !errors.Is(err, ErrNotPending) {
		t.Fatalf("approving expired request err = %v, want ErrNotPending", err)
	}

	// Sweeper transitions expReq2 -> expired and stops cleanly.
	sweeper := NewSweeper(SweeperOptions{
		Store:    store,
		Interval: 20 * time.Millisecond,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	swept, err := sweeper.RunOnce(ctx)
	if err != nil || swept != 1 {
		t.Fatalf("Sweeper.RunOnce = (%d, %v), want 1 (expReq2)", swept, err)
	}
	sweeper.Start(ctx)
	stopCtx, cancelStop := context.WithTimeout(ctx, 2*time.Second)
	defer cancelStop()
	if err := sweeper.Stop(stopCtx); err != nil {
		t.Fatalf("Sweeper.Stop: %v", err)
	}
	gotExp2, err := store.GetRequest(ctx, expReq2.ID)
	if err != nil || gotExp2.Status != StatusExpired {
		t.Fatalf("expReq2 after sweep = %q, want expired", gotExp2.Status)
	}
}

func TestStoreEdgeCasesTxFiltersAndSweeper(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	admin1 := insertApprovalTestUser(t, db, "edge-admin-1", "admin", false)
	admin2 := insertApprovalTestUser(t, db, "edge-admin-2", "admin", false)
	op1 := insertApprovalTestUser(t, db, "edge-op-1", "operator", false)
	srvA := insertApprovalTestServer(t, db, "edge-a", "10.98.1.1")

	var mcpTokenID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO mcp_tokens (user_id, name, token_prefix, token_hash, expires_at, approval_mode, max_blast_radius)
		VALUES ($1, 'agent-tok', 'suar_m', 'hash-edge-tok', NOW() + INTERVAL '1 day', 'mutating_only', 5)
		RETURNING id`, op1).Scan(&mcpTokenID); err != nil {
		t.Fatalf("insert test mcp_token: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	store := NewStoreWithClock(db, clock)

	// NewStore (default clock) sanity check.
	defaultStore := NewStore(db)
	if n, err := defaultStore.CountActiveAdmins(ctx); err != nil || n != 2 {
		t.Fatalf("defaultStore.CountActiveAdmins = (%d, %v)", n, err)
	}

	// CreateRequest validation error branches.
	invalidCreates := []CreateRequestInput{
		{Kind: "bogus", Reason: "Valid reason length over ten chars"},
		{Kind: KindJITAccess, Reason: "short"},
		{Kind: KindJITAccess, TargetServerIDs: []int64{0}, Capabilities: []string{CapabilityWebSSH}, Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 30},
		{Kind: KindJITAccess, TargetServerIDs: []int64{srvA}, Capabilities: []string{"bad"}, Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 30},
		{Kind: KindJITAccess, TargetServerIDs: nil, Capabilities: []string{CapabilityWebSSH}, Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 30},
		{Kind: KindJITAccess, TargetServerIDs: []int64{srvA}, Capabilities: nil, Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 30},
		{Kind: KindJITAccess, TargetServerIDs: []int64{srvA}, Capabilities: []string{CapabilityWebSSH}, Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 1},
		{Kind: KindRunbookExec, TargetServerIDs: nil, PayloadDigest: "abc", Reason: "Valid reason length over ten chars"},
		{Kind: KindRunbookExec, TargetServerIDs: []int64{srvA}, PayloadDigest: "", Reason: "Valid reason length over ten chars"},
		{Kind: KindRunbookExec, TargetServerIDs: []int64{srvA}, PayloadDigest: "abc", Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 10},
		{Kind: KindMCPAction, PayloadDigest: "", Reason: "Valid reason length over ten chars"},
		{Kind: KindMCPAction, PayloadDigest: "abc", Reason: "Valid reason length over ten chars", RequestedDurationMinutes: 10},
	}
	for i, tc := range invalidCreates {
		if _, err := store.CreateRequest(ctx, tc); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalidCreates[%d] err = %v, want ErrInvalidInput", i, err)
		}
	}

	// GetRequest error paths.
	if _, err := store.GetRequest(ctx, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("GetRequest(0) err = %v, want ErrInvalidInput", err)
	}
	if _, err := store.GetRequest(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRequest(999999) err = %v, want ErrNotFound", err)
	}

	// HasActiveJITGrant invalid input paths.
	if _, _, err := store.HasActiveJITGrant(ctx, 0, srvA, CapabilityWebSSH); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("HasActiveJITGrant(0) err = %v, want ErrInvalidInput", err)
	}
	if _, _, err := store.HasActiveJITGrant(ctx, op1, srvA, "invalid"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("HasActiveJITGrant(invalid cap) err = %v, want ErrInvalidInput", err)
	}

	// Create MCP request linked to real mcp_tokens row & approve via ApproveRequestTx directly.
	mcpDigest := ComputeMCPActionDigest("deploy", []int64{srvA}, []byte(`{"v":1}`))
	mcpReq, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                KindMCPAction,
		RequesterUserID:     &op1,
		RequesterMCPTokenID: &mcpTokenID,
		TargetServerIDs:     []int64{srvA},
		Reason:              "MCP agent deploy request requiring approval",
		PayloadDigest:       mcpDigest,
	})
	if err != nil || mcpReq.RequesterMCPTokenID == nil || *mcpReq.RequesterMCPTokenID != mcpTokenID {
		t.Fatalf("CreateRequest mcp with token = (%+v, %v)", mcpReq, err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	approvedTx, err := ApproveRequestTx(ctx, tx, mcpReq.ID, admin1, "tx ok", mcpDigest, "ref-tx-1", time.Time{})
	if err != nil || approvedTx.Status != StatusApproved {
		_ = tx.Rollback()
		t.Fatalf("ApproveRequestTx = (%+v, %v)", approvedTx, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Revoking non-JIT approved request fails with ErrNotRevocable.
	if _, err := store.RevokeGrant(ctx, mcpReq.ID, admin2, "nope"); !errors.Is(err, ErrNotRevocable) {
		t.Fatalf("revoke non-jit err = %v, want ErrNotRevocable", err)
	}
	if _, err := store.RevokeGrant(ctx, 0, admin2, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("revoke invalid id err = %v, want ErrInvalidInput", err)
	}
	if _, err := store.RevokeGrant(ctx, 999999, admin2, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke missing id err = %v, want ErrNotFound", err)
	}

	// RejectRequestTx directly + Reject/Cancel/Approve invalid, missing, non-pending, and expired branches.
	jit1, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityWebSSH},
		Reason:                   "JIT request to exercise RejectRequestTx",
		RequestedDurationMinutes: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	rejectedTx, err := RejectRequestTx(ctx, tx2, jit1.ID, admin1, "no need", time.Time{})
	if err != nil || rejectedTx.Status != StatusRejected {
		_ = tx2.Rollback()
		t.Fatalf("RejectRequestTx = (%+v, %v)", rejectedTx, err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatal(err)
	}

	if _, err := store.RejectRequest(ctx, 0, admin1, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RejectRequest(0) err = %v", err)
	}
	if _, err := store.RejectRequest(ctx, 999999, admin1, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RejectRequest(missing) err = %v", err)
	}
	if _, err := store.RejectRequest(ctx, jit1.ID, admin2, "late"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("RejectRequest(already rejected) err = %v", err)
	}
	if _, err := store.ApproveRequest(ctx, 0, admin1, "", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ApproveRequest(0) err = %v", err)
	}
	if _, err := store.ApproveRequest(ctx, 999999, admin1, "", "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ApproveRequest(missing) err = %v", err)
	}
	if _, err := store.CancelRequest(ctx, 0, op1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CancelRequest(0) err = %v", err)
	}
	if _, err := store.CancelRequest(ctx, 999999, op1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CancelRequest(missing) err = %v", err)
	}
	if _, err := store.CancelRequest(ctx, jit1.ID, op1); !errors.Is(err, ErrNotPending) {
		t.Fatalf("CancelRequest(already rejected) err = %v", err)
	}

	// Active JIT grant + expired reject/cancel/revoke branches.
	jitActive, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityWebSSH},
		Reason:                   "JIT request for active grant listing test",
		RequestedDurationMinutes: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveRequest(ctx, jitActive.ID, admin1, "ok", "", ""); err != nil {
		t.Fatal(err)
	}

	// ListRequests filter branches: Status, Kind, ServerID, ActiveGrantsOnly, clamped Limit/Offset, invalid Status/Kind.
	if _, err := store.ListRequests(ctx, ListFilter{Status: "bogus"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ListRequests invalid status err = %v", err)
	}
	if _, err := store.ListRequests(ctx, ListFilter{Kind: "bogus"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ListRequests invalid kind err = %v", err)
	}
	activeGrants, err := store.ListRequests(ctx, ListFilter{
		Status:           StatusApproved,
		Kind:             KindJITAccess,
		ServerID:         &srvA,
		ActiveGrantsOnly: true,
		Limit:            999,
		Offset:           -5,
	})
	if err != nil || len(activeGrants) != 1 || activeGrants[0].ID != jitActive.ID {
		t.Fatalf("ListRequests activeGrants = (%+v, %v)", activeGrants, err)
	}

	// Expire pending request via RejectRequest and CancelRequest + expire active grant via RevokeGrant.
	expForReject, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityWebSSH},
		Reason:                   "Pending request that expires before reject",
		RequestedDurationMinutes: 10,
		PendingTTL:               5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	expForCancel, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srvA},
		Capabilities:             []string{CapabilityWebSSH},
		Reason:                   "Pending request that expires before cancel",
		RequestedDurationMinutes: 10,
		PendingTTL:               5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Minute)
	if _, err := store.RejectRequest(ctx, expForReject.ID, admin1, "too late"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("RejectRequest(expired) err = %v, want ErrNotPending", err)
	}
	if _, err := store.CancelRequest(ctx, expForCancel.ID, op1); !errors.Is(err, ErrNotPending) {
		t.Fatalf("CancelRequest(expired) err = %v, want ErrNotPending", err)
	}
	if _, err := store.RevokeGrant(ctx, jitActive.ID, admin2, "expired grant"); !errors.Is(err, ErrNotRevocable) {
		t.Fatalf("RevokeGrant(expired) err = %v, want ErrNotRevocable", err)
	}

	// Sweeper default options, double Start/Stop no-op, and nil RunOnce.
	var nilSweeper *Sweeper
	if n, err := nilSweeper.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("nilSweeper.RunOnce = (%d, %v)", n, err)
	}
	defSweeper := NewSweeper(SweeperOptions{Store: store})
	defSweeper.Start(ctx)
	defSweeper.Start(ctx) // idempotent no-op
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := defSweeper.Stop(stopCtx); err != nil {
		t.Fatalf("defSweeper.Stop: %v", err)
	}
	if err := defSweeper.Stop(stopCtx); err != nil {
		t.Fatalf("second defSweeper.Stop: %v", err)
	}
}

func TestApprovalPayloadEncHiddenFromJSONAndClearedOnTerminalTransitions(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewStoreWithClock(db, func() time.Time { return now })

	admin1 := insertApprovalTestUser(t, db, "enc-admin1", "admin", false)
	op1 := insertApprovalTestUser(t, db, "enc-op1", "operator", false)
	srv := insertApprovalTestServer(t, db, "enc-srv", "10.66.0.1")

	assertPayloadEncNull := func(id int64, wantNull bool, label string) {
		t.Helper()
		var enc sql.NullString
		if err := db.QueryRowContext(ctx, `SELECT payload_enc FROM approval_requests WHERE id = $1`, id).Scan(&enc); err != nil {
			t.Fatalf("%s: query payload_enc: %v", label, err)
		}
		if wantNull && enc.Valid {
			t.Fatalf("%s: expected payload_enc NULL, got %q", label, enc.String)
		}
		if !wantNull && (!enc.Valid || enc.String == "") {
			t.Fatalf("%s: expected payload_enc non-NULL, got %+v", label, enc)
		}
	}

	const cipherVal = "v1.nonce123.sealedSecretPayload"
	makeReq := func(ttl time.Duration) ApprovalRequest {
		r, err := store.CreateRequest(ctx, CreateRequestInput{
			Kind:            KindRunbookExec,
			RequesterUserID: &op1,
			TargetServerIDs: []int64{srv},
			Capabilities:    []string{CapabilityRunbook},
			Reason:          "Encrypted payload lifecycle check",
			PayloadSummary:  map[string]any{"runbook_id": 1},
			PayloadDigest:   "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
			PayloadEnc:      cipherVal,
			PendingTTL:      ttl,
		})
		if err != nil {
			t.Fatalf("CreateRequest: %v", err)
		}
		return r
	}

	// 1. Stored while pending, returned by GetRequest, projected as empty on ListRequests, NEVER serialized in JSON.
	rApprove := makeReq(time.Hour)
	assertPayloadEncNull(rApprove.ID, false, "pending")
	fetched, err := store.GetRequest(ctx, rApprove.ID)
	if err != nil || fetched.PayloadEnc != cipherVal {
		t.Fatalf("GetRequest PayloadEnc = %q, err=%v", fetched.PayloadEnc, err)
	}
	rawJSON, err := json.Marshal(fetched)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), cipherVal) || strings.Contains(string(rawJSON), "payload_enc") {
		t.Fatalf("ApprovalRequest JSON leaked PayloadEnc: %s", string(rawJSON))
	}
	listed, err := store.ListRequests(ctx, ListFilter{Status: StatusPending})
	if err != nil || len(listed) == 0 || listed[0].PayloadEnc != "" {
		t.Fatalf("ListRequests must omit payload_enc, got %+v err=%v", listed, err)
	}

	// 2. Approve clears payload_enc.
	if _, err := store.ApproveRequest(ctx, rApprove.ID, admin1, "ok", rApprove.PayloadDigest, ""); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	assertPayloadEncNull(rApprove.ID, true, "after approve")

	// 3. Reject clears payload_enc.
	rReject := makeReq(time.Hour)
	if _, err := store.RejectRequest(ctx, rReject.ID, admin1, "nope"); err != nil {
		t.Fatalf("RejectRequest: %v", err)
	}
	assertPayloadEncNull(rReject.ID, true, "after reject")

	// 4. Cancel clears payload_enc.
	rCancel := makeReq(time.Hour)
	if _, err := store.CancelRequest(ctx, rCancel.ID, op1); err != nil {
		t.Fatalf("CancelRequest: %v", err)
	}
	assertPayloadEncNull(rCancel.ID, true, "after cancel")

	// 5. Revoke clears payload_enc.
	rJIT, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind:                     KindJITAccess,
		RequesterUserID:          &op1,
		TargetServerIDs:          []int64{srv},
		Capabilities:             []string{CapabilityWebSSH},
		RequestedDurationMinutes: 30,
		Reason:                   "Revoke clears payload_enc check",
		PayloadEnc:               cipherVal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveRequest(ctx, rJIT.ID, admin1, "ok", "", ""); err != nil {
		t.Fatal(err)
	}
	// Re-seed payload_enc explicitly to verify RevokeGrantTx clears it defensively too.
	if _, err := db.ExecContext(ctx, `UPDATE approval_requests SET payload_enc = $1 WHERE id = $2`, cipherVal, rJIT.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeGrant(ctx, rJIT.ID, admin1, "revoked"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	assertPayloadEncNull(rJIT.ID, true, "after revoke")

	// 6. ExpireStaleRequests clears payload_enc.
	rExpire := makeReq(5 * time.Minute)
	now = now.Add(10 * time.Minute)
	if n, err := store.ExpireStaleRequests(ctx); err != nil || n == 0 {
		t.Fatalf("ExpireStaleRequests = (%d, %v)", n, err)
	}
	assertPayloadEncNull(rExpire.ID, true, "after expire")
}

func TestCountSummaryHonorsScopeRequesterAndExpiry(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	store := NewStoreWithClock(db, func() time.Time { return now })

	admin1 := insertApprovalTestUser(t, db, "cs-admin", "admin", false)
	op1 := insertApprovalTestUser(t, db, "cs-op1", "operator", false)
	op2 := insertApprovalTestUser(t, db, "cs-op2", "operator", false)
	srv1 := insertApprovalTestServer(t, db, "cs-srv1", "10.67.0.1")
	srv2 := insertApprovalTestServer(t, db, "cs-srv2", "10.67.0.2")

	// 1 live pending (op1, srv1), 1 live pending (op2, srv2), 1 expired pending (op1, srv1)
	if _, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind: KindJITAccess, RequesterUserID: &op1, TargetServerIDs: []int64{srv1},
		Capabilities: []string{CapabilityWebSSH}, Reason: "Live pending request for op1 srv1",
		RequestedDurationMinutes: 30, PendingTTL: time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind: KindJITAccess, RequesterUserID: &op2, TargetServerIDs: []int64{srv2},
		Capabilities: []string{CapabilityWebSSH}, Reason: "Live pending request for op2 srv2",
		RequestedDurationMinutes: 30, PendingTTL: time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind: KindJITAccess, RequesterUserID: &op1, TargetServerIDs: []int64{srv1},
		Capabilities: []string{CapabilityWebSSH}, Reason: "Short TTL pending request to expire",
		RequestedDurationMinutes: 30, PendingTTL: 5 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}

	// 1 active approved JIT grant (op1, srv1)
	grantReq, err := store.CreateRequest(ctx, CreateRequestInput{
		Kind: KindJITAccess, RequesterUserID: &op1, TargetServerIDs: []int64{srv1},
		Capabilities: []string{CapabilityWebSSH}, Reason: "Active JIT grant for CountSummary",
		RequestedDurationMinutes: 60, PendingTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveRequest(ctx, grantReq.ID, admin1, "approved", "", ""); err != nil {
		t.Fatal(err)
	}

	// Advance 10m so the 5m pending request is expired, while 1h requests and 60m grant stay live.
	now = now.Add(10 * time.Minute)

	all, err := store.CountSummary(ctx, ListFilter{})
	if err != nil || all.PendingCount != 2 || all.ActiveGrantsCount != 1 {
		t.Fatalf("CountSummary(all) = (%+v, %v), want pending=2 active=1", all, err)
	}

	op1Counts, err := store.CountSummary(ctx, ListFilter{RequesterOnlyUserID: &op1})
	if err != nil || op1Counts.PendingCount != 1 || op1Counts.ActiveGrantsCount != 1 {
		t.Fatalf("CountSummary(op1) = (%+v, %v), want pending=1 active=1", op1Counts, err)
	}

	srv2Counts, err := store.CountSummary(ctx, ListFilter{AllowedServerIDs: []int64{srv2}})
	if err != nil || srv2Counts.PendingCount != 1 || srv2Counts.ActiveGrantsCount != 0 {
		t.Fatalf("CountSummary(srv2) = (%+v, %v), want pending=1 active=0", srv2Counts, err)
	}

	emptyCounts, err := store.CountSummary(ctx, ListFilter{AllowedServerIDs: []int64{}})
	if err != nil || emptyCounts.PendingCount != 0 || emptyCounts.ActiveGrantsCount != 0 {
		t.Fatalf("CountSummary(empty) = (%+v, %v), want 0/0", emptyCounts, err)
	}
}
