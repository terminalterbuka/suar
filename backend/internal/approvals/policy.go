package approvals

import (
	"fmt"
	"strings"
)

// ValidateSoloAdminGuard prevents enabling jit_enforce_for_admins when fewer
// than 2 active admin users exist (which would create a four-eyes lockout where
// the sole admin cannot approve their own JIT request).
func ValidateSoloAdminGuard(enforceForAdmins bool, activeAdminCount int) error {
	if enforceForAdmins && activeAdminCount < 2 {
		return ErrSoloAdminLockout
	}
	return nil
}

// RequiresJITForActor reports whether an actor with actorRole requires an
// active JIT approval grant to access a server governed by policy.
func RequiresJITForActor(policy ServerJITPolicy, actorRole string) bool {
	if !policy.JITApprovalRequired {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(actorRole), "admin") {
		return policy.JITEnforceForAdmins
	}
	return true
}

// EvaluateMCPGuardrail evaluates an MCP token's approval_mode and
// max_blast_radius guardrail for a tool invocation.
//
// Rules:
//   - maxBlastRadius <= 0 falls back to DefaultMaxBlastRadius (5).
//   - If targetCount > effectiveMax, ExceedsBlastRadius=true and RequiresApproval=true.
//   - Mode 'none': no approval required unless blast radius is exceeded.
//   - Mode 'mutating_only': approval required whenever isMutating is true.
//   - Mode 'all_exec': approval required whenever isMutating or isExec is true.
func EvaluateMCPGuardrail(
	approvalMode string,
	maxBlastRadius int,
	isMutating bool,
	isExec bool,
	targetCount int,
) MCPGuardrailDecision {
	effectiveMax := maxBlastRadius
	if effectiveMax <= 0 {
		effectiveMax = DefaultMaxBlastRadius
	}
	if effectiveMax > MaxAllowedBlastRadius {
		effectiveMax = MaxAllowedBlastRadius
	}

	decision := MCPGuardrailDecision{
		EffectiveMaxBlastRadius: effectiveMax,
	}

	if targetCount > effectiveMax {
		decision.ExceedsBlastRadius = true
		decision.RequiresApproval = true
		decision.Reason = fmt.Sprintf("target server count (%d) exceeds max_blast_radius (%d)", targetCount, effectiveMax)
	}

	mode := strings.ToLower(strings.TrimSpace(approvalMode))
	switch mode {
	case ApprovalModeAllExec:
		if isMutating || isExec {
			decision.RequiresApproval = true
			if decision.Reason == "" {
				decision.Reason = "MCP token approval_mode=all_exec requires human approval for execution and mutating tools"
			}
		}
	case ApprovalModeMutatingOnly:
		if isMutating {
			decision.RequiresApproval = true
			if decision.Reason == "" {
				decision.Reason = "MCP token approval_mode=mutating_only requires human approval for mutating tools"
			}
		}
	case ApprovalModeNone, "":
		// Only blast radius exceedance triggers RequiresApproval.
	default:
		// Fail closed on unknown mode strings for mutating/exec calls.
		if isMutating || isExec {
			decision.RequiresApproval = true
			if decision.Reason == "" {
				decision.Reason = "unknown MCP approval_mode; failing closed to require human approval"
			}
		}
	}

	return decision
}
