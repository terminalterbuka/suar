package approvals

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAntiTOCTOUDigestsAndVerification(t *testing.T) {
	// Runbook digest determinism across targetServerIDs & params ordering.
	d1 := ComputeRunbookDigest(42, "#!/bin/sh\necho hi\n", []int64{9, 2, 5, 2}, map[string]string{
		"env":  "prod",
		"role": "web",
	})
	d2 := ComputeRunbookDigest(42, "#!/bin/sh\necho hi\n", []int64{2, 5, 9}, map[string]string{
		"role": "web",
		"env":  "prod",
	})
	if len(d1) != 64 || d1 != d2 {
		t.Fatalf("expected identical 64-char hex digests, got d1=%q d2=%q", d1, d2)
	}
	if !VerifyDigest(d1, d2) {
		t.Fatal("VerifyDigest should return true for matching digests")
	}

	// Single-character mutation in script, params, runbookID, or targets changes digest.
	dScript := ComputeRunbookDigest(42, "#!/bin/sh\necho Hi\n", []int64{2, 5, 9}, map[string]string{"env": "prod", "role": "web"})
	dParam := ComputeRunbookDigest(42, "#!/bin/sh\necho hi\n", []int64{2, 5, 9}, map[string]string{"env": "staging", "role": "web"})
	dTarget := ComputeRunbookDigest(42, "#!/bin/sh\necho hi\n", []int64{2, 5, 10}, map[string]string{"env": "prod", "role": "web"})
	if VerifyDigest(d1, dScript) || VerifyDigest(d1, dParam) || VerifyDigest(d1, dTarget) {
		t.Fatal("VerifyDigest must reject modified payload digests")
	}

	// MCP action digest canonicalizes JSON key ordering.
	m1 := ComputeMCPActionDigest("restart_service", []int64{3, 1}, []byte(`{"service":"nginx","force":true}`))
	m2 := ComputeMCPActionDigest("restart_service", []int64{1, 3, 1}, []byte(`{ "force" : true , "service" : "nginx" }`))
	if len(m1) != 64 || m1 != m2 {
		t.Fatalf("expected identical canonical MCP digests, got m1=%q m2=%q", m1, m2)
	}
	mDiff := ComputeMCPActionDigest("restart_service", []int64{1, 3}, []byte(`{"service":"postgres","force":true}`))
	if VerifyDigest(m1, mDiff) {
		t.Fatal("MCP digest must change when args change")
	}
	// Empty & non-JSON args fall back safely without panic.
	if len(ComputeMCPActionDigest("ping", nil, nil)) != 64 {
		t.Fatal("empty MCP args should still hash cleanly")
	}
	if len(ComputeMCPActionDigest("raw", []int64{0, -1, 1}, []byte("not-json"))) != 64 {
		t.Fatal("non-JSON MCP args should still hash cleanly")
	}

	// VerifyDigest edge cases.
	if VerifyDigest("", "") || VerifyDigest(d1, "") || VerifyDigest(d1, d1[:10]) {
		t.Fatal("VerifyDigest must reject empty or mismatched-length digests")
	}

	// MCP execute_runbook digest binds script, interpreter, mcp_allowed, locked targets, and args.
	rm1 := ComputeMCPRunbookActionDigest("execute_runbook", []int64{3, 1}, []byte(`{"runbook_id":7,"parameters":{"k":"v"}}`), 7, "echo hi", "sh", true)
	rm2 := ComputeMCPRunbookActionDigest("execute_runbook", []int64{1, 3, 1}, []byte(`{"parameters":{"k":"v"},"runbook_id":7}`), 7, "echo hi", "sh", true)
	if len(rm1) != 64 || rm1 != rm2 {
		t.Fatalf("ComputeMCPRunbookActionDigest determinism mismatch: %q vs %q", rm1, rm2)
	}
	if VerifyDigest(rm1, ComputeMCPRunbookActionDigest("execute_runbook", []int64{1, 3}, []byte(`{"runbook_id":7,"parameters":{"k":"v"}}`), 7, "echo evil", "sh", true)) {
		t.Fatal("MCP runbook digest must change when script changes")
	}
	if VerifyDigest(rm1, ComputeMCPRunbookActionDigest("execute_runbook", []int64{1, 3}, []byte(`{"runbook_id":7,"parameters":{"k":"v"}}`), 7, "echo hi", "bash", true)) {
		t.Fatal("MCP runbook digest must change when interpreter changes")
	}
	if VerifyDigest(rm1, ComputeMCPRunbookActionDigest("execute_runbook", []int64{1, 3}, []byte(`{"runbook_id":7,"parameters":{"k":"v"}}`), 7, "echo hi", "sh", false)) {
		t.Fatal("MCP runbook digest must change when mcpAllowed changes")
	}
	if string(PayloadAAD(KindMCPAction, rm1)) == string(PayloadAAD(KindRunbookExec, rm1)) {
		t.Fatal("PayloadAAD must separate domain by approval kind")
	}
}

func TestPoliciesAndValidators(t *testing.T) {
	// Solo admin lockout guard.
	if err := ValidateSoloAdminGuard(true, 1); !errors.Is(err, ErrSoloAdminLockout) {
		t.Fatalf("1 admin + enforce err = %v, want ErrSoloAdminLockout", err)
	}
	if err := ValidateSoloAdminGuard(true, 0); !errors.Is(err, ErrSoloAdminLockout) {
		t.Fatalf("0 admins + enforce err = %v, want ErrSoloAdminLockout", err)
	}
	if err := ValidateSoloAdminGuard(true, 2); err != nil {
		t.Fatalf("2 admins + enforce err = %v, want nil", err)
	}
	if err := ValidateSoloAdminGuard(false, 1); err != nil {
		t.Fatalf("1 admin + enforce=false err = %v, want nil", err)
	}

	// RequiresJITForActor matrix.
	off := ServerJITPolicy{JITApprovalRequired: false, JITEnforceForAdmins: true}
	if RequiresJITForActor(off, "operator") || RequiresJITForActor(off, "admin") {
		t.Fatal("disabled JIT policy must not require approval")
	}
	opsOnly := ServerJITPolicy{JITApprovalRequired: true, JITEnforceForAdmins: false}
	if !RequiresJITForActor(opsOnly, "operator") || RequiresJITForActor(opsOnly, "admin") {
		t.Fatal("ops-only JIT policy should require for operator and bypass for admin")
	}
	allRoles := ServerJITPolicy{JITApprovalRequired: true, JITEnforceForAdmins: true}
	if !RequiresJITForActor(allRoles, "operator") || !RequiresJITForActor(allRoles, "admin") {
		t.Fatal("admin-enforced JIT policy should require for both operator and admin")
	}

	// EvaluateMCPGuardrail matrix.
	d := EvaluateMCPGuardrail(ApprovalModeNone, 5, true, true, 3)
	if d.RequiresApproval || d.ExceedsBlastRadius || d.EffectiveMaxBlastRadius != 5 {
		t.Fatalf("mode=none within blast radius unexpected: %+v", d)
	}
	d = EvaluateMCPGuardrail(ApprovalModeNone, 0, false, false, 6)
	if !d.RequiresApproval || !d.ExceedsBlastRadius || d.EffectiveMaxBlastRadius != DefaultMaxBlastRadius {
		t.Fatalf("exceeding default blast radius must require approval: %+v", d)
	}
	d = EvaluateMCPGuardrail(ApprovalModeMutatingOnly, 10, false, true, 2)
	if d.RequiresApproval {
		t.Fatalf("mode=mutating_only should allow non-mutating exec within blast radius: %+v", d)
	}
	d = EvaluateMCPGuardrail(ApprovalModeMutatingOnly, 10, true, false, 2)
	if !d.RequiresApproval || d.ExceedsBlastRadius {
		t.Fatalf("mode=mutating_only must require approval for mutating call: %+v", d)
	}
	d = EvaluateMCPGuardrail(ApprovalModeAllExec, 10, false, true, 1)
	if !d.RequiresApproval {
		t.Fatalf("mode=all_exec must require approval for exec call: %+v", d)
	}
	d = EvaluateMCPGuardrail("weird_mode", 999, true, false, 1)
	if !d.RequiresApproval || d.EffectiveMaxBlastRadius != MaxAllowedBlastRadius {
		t.Fatalf("unknown mode must fail closed and clamp maxBlastRadius: %+v", d)
	}

	// Validators.
	if _, err := ValidateReason("too short"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("short reason err = %v", err)
	}
	if _, err := ValidateDecisionNote(strings.Repeat("x", MaxDecisionNoteLength+1)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("overlong decision note err = %v", err)
	}
	if caps, err := NormalizeCapabilities([]string{"SFTP_WRITE", "webssh", "webssh"}); err != nil || len(caps) != 2 || caps[0] != CapabilitySFTPWrite || caps[1] != CapabilityWebSSH {
		t.Fatalf("NormalizeCapabilities = (%v, %v)", caps, err)
	}
	if _, err := NormalizeCapabilities([]string{"invalid_cap"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid capability err = %v", err)
	}
	if _, err := NormalizeServerIDs([]int64{1, 0}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("non-positive server ID err = %v", err)
	}
	if mode, maxB, err := ValidateMCPPolicy("ALL_EXEC", 10); err != nil || mode != ApprovalModeAllExec || maxB != 10 {
		t.Fatalf("ValidateMCPPolicy = (%q, %d, %v)", mode, maxB, err)
	}
	if _, _, err := ValidateMCPPolicy("bad", 5); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad approval mode err = %v", err)
	}
	if _, _, err := ValidateMCPPolicy(ApprovalModeNone, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero blast radius err = %v", err)
	}
	if !IsValidStatus(StatusPending) || !IsValidStatus(StatusApproved) || !IsValidStatus(StatusRejected) ||
		!IsValidStatus(StatusExpired) || !IsValidStatus(StatusRevoked) || !IsValidStatus(StatusCancelled) ||
		IsValidStatus("bogus") {
		t.Fatal("IsValidStatus unexpected result")
	}
	if !IsValidKind(KindJITAccess) || !IsValidKind(KindRunbookExec) || !IsValidKind(KindMCPAction) || IsValidKind("bogus") {
		t.Fatal("IsValidKind unexpected result")
	}
	if _, err := ValidateReason(strings.Repeat("a", MaxReasonLength+1)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("overlong reason err = %v", err)
	}
	if caps, err := NormalizeCapabilities(nil); err != nil || len(caps) != 0 {
		t.Fatalf("NormalizeCapabilities(nil) = (%v, %v)", caps, err)
	}
	if ids, err := NormalizeServerIDs([]int64{5, 2, 5, 1}); err != nil || len(ids) != 3 || ids[0] != 1 || ids[2] != 5 {
		t.Fatalf("NormalizeServerIDs = (%v, %v)", ids, err)
	}
}

func TestSessionRegistryConcurrentRegisterUnregisterAndRevoke(t *testing.T) {
	reg := NewSessionRegistry()

	// Invalid inputs are safe no-ops.
	reg.Register(0, 1, "s", func() {})
	reg.Register(1, 1, "", func() {})
	reg.Register(1, 1, "s", nil)
	if reg.ActiveCount() != 0 {
		t.Fatalf("ActiveCount = %d, want 0", reg.ActiveCount())
	}

	// Register 3 sessions for (user 1, server 10) whose cancel funcs re-entrantly call Unregister
	// (verifies RevokeUserServerSessions invokes cancels outside the lock with zero deadlock!),
	// plus 1 session for (user 1, server 20) and 1 for (user 2, server 10) that must NOT be cancelled.
	var targetCancelled, otherCancelled atomic.Int32
	for i := 0; i < 3; i++ {
		sid := fmt.Sprintf("sess-target-%d", i)
		_, baseCancel := context.WithCancel(context.Background())
		reg.Register(1, 10, sid, func() {
			baseCancel()
			reg.Unregister(1, 10, sid)
			targetCancelled.Add(1)
		})
	}
	reg.Register(1, 20, "sess-other-srv", func() { otherCancelled.Add(1) })
	reg.Register(2, 10, "sess-other-usr", func() { otherCancelled.Add(1) })

	if reg.ActiveCount() != 5 {
		t.Fatalf("ActiveCount = %d, want 5", reg.ActiveCount())
	}

	// Concurrent revokes + concurrent register/unregister on unrelated buckets.
	var wg sync.WaitGroup
	var totalRevoked atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			totalRevoked.Add(int32(reg.RevokeUserServerSessions(1, 10)))
		}()
	}
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := fmt.Sprintf("ephem-%d", idx)
			reg.Register(99, 99, sid, func() {})
			reg.Unregister(99, 99, sid)
		}(i)
	}
	wg.Wait()

	if totalRevoked.Load() != 3 || targetCancelled.Load() != 3 {
		t.Fatalf("revoked=%d cancelled=%d, want 3/3", totalRevoked.Load(), targetCancelled.Load())
	}
	if otherCancelled.Load() != 0 {
		t.Fatalf("unrelated sessions cancelled = %d, want 0", otherCancelled.Load())
	}
	if reg.ActiveCount() != 2 {
		t.Fatalf("remaining ActiveCount = %d, want 2", reg.ActiveCount())
	}
	reg.Unregister(1, 20, "sess-other-srv")
	reg.Unregister(2, 10, "sess-other-usr")
	if reg.ActiveCount() != 0 {
		t.Fatalf("final ActiveCount = %d, want 0", reg.ActiveCount())
	}
}
