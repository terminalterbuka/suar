package monitoring

import (
	"context"
	"errors"

	"suar/internal/server"
)

// ErrOutputLimit is the single owner of the output-truncation policy.
var ErrOutputLimit = errors.New("collector output limit exceeded")

// ErrInternalInvariant aborts a collection without changing remote status.
var ErrInternalInvariant = errors.New("monitoring internal invariant failure")

type failureKind int

const (
	failureNone failureKind = iota
	failureInternal
	failureLifecycle
	failureCollectorTimeout
	failureCollectorFailure
	failureSSH
)

type classifiedFailure struct {
	kind   failureKind
	reason server.SSHReason
	code   string
}

// classifyExecutionError applies the agreed precedence: internal invariant,
// parent lifecycle, local cancellation, collector timeout, then typed SSH.
func classifyExecutionError(root, collector context.Context, err error) classifiedFailure {
	if err == nil {
		return classifiedFailure{kind: failureNone}
	}
	if errors.Is(err, server.ErrExecConcurrent) {
		return classifiedFailure{kind: failureInternal}
	}
	if errors.Is(err, ErrOutputLimit) {
		return classifiedFailure{kind: failureCollectorFailure, code: "output_limit"}
	}
	// Parent always wins when deadlines land together.
	if root.Err() != nil || errors.Is(err, context.Canceled) {
		return classifiedFailure{kind: failureLifecycle}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return classifiedFailure{kind: failureCollectorTimeout}
	}
	var failure *server.SSHFailure
	if errors.As(err, &failure) && server.IsSSHErrorCode(string(failure.Reason)) {
		return classifiedFailure{kind: failureSSH, reason: failure.Reason}
	}
	return classifiedFailure{kind: failureSSH, reason: server.ReasonSSHError}
}

// summaryCode applies the agreed priority over required collectors only.
func summaryCode(status server.CollectorStatus) (string, bool) {
	states := make(map[string]string)
	for _, name := range RequiredCollectors {
		states[string(name)] = status[string(name)].State
	}
	for _, state := range []string{StateUnsupported, StateNotRun, StateTimeout, StateFailed} {
		for _, name := range RequiredCollectors {
			if states[string(name)] == state {
				switch state {
				case StateUnsupported:
					return SummaryUnsupported, true
				case StateNotRun:
					return SummaryNotRun, true
				case StateTimeout:
					return SummaryTimeout, true
				case StateFailed:
					return SummaryFailed, true
				}
			}
		}
	}
	return "", false
}

func failureCode(err error) string {
	switch {
	case errors.Is(err, ErrOutputLimit):
		return "output_limit"
	case errors.Is(err, ErrParse):
		return "parse_failed"
	default:
		return "collector_failed"
	}
}

func applySSHFailure(res *EvaluationResult, reason server.SSHReason) {
	res.OperationalStatus = "offline"
	code := string(reason)
	res.ErrorCode = &code
	res.ErrorStage = server.ErrorStageSSHFailure
	// Collectors already completed keep their results; only not_run remains
	// for those that never executed.
}
