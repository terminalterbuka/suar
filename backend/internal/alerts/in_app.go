package alerts

import (
	"context"
	"fmt"
)

const (
	inAppKindFiring   = "alert.firing"
	inAppKindResolved = "alert.resolved"

	inAppSeverityResolved = "resolved"
)

// InAppEvent describes a real alert state transition to persist and broadcast
// to the in-app Notification Center and SSE stream.
type InAppEvent struct {
	Kind     string
	Severity string
	Title    string
	Body     string
	ServerID *int64
	ProbeID  *int64
	RuleID   *int64
	LinkPath string
}

// InAppNotifier persists and broadcasts in-app notification events.
type InAppNotifier interface {
	NotifyInApp(ctx context.Context, ev InAppEvent) error
}

func (s *Service) emitInAppAlert(
	ctx context.Context,
	eventType, ruleName, ruleSeverity, condition string,
	ruleID int64,
	serverID, probeID *int64,
	targetName, summary string,
) {
	if s == nil || s.inApp == nil {
		return
	}
	var kind, severity, title string
	switch eventType {
	case EventFiring:
		kind = inAppKindFiring
		severity = inAppAlertSeverity(condition, ruleSeverity)
		if targetName != "" {
			title = fmt.Sprintf("%s: %s", ruleName, targetName)
		} else {
			title = ruleName
		}
	case EventResolved:
		kind = inAppKindResolved
		severity = inAppSeverityResolved
		if targetName != "" {
			title = fmt.Sprintf("Resolved: %s (%s)", ruleName, targetName)
		} else {
			title = fmt.Sprintf("Resolved: %s", ruleName)
		}
	default:
		return
	}

	rid := ruleID
	ev := InAppEvent{
		Kind:     kind,
		Severity: severity,
		Title:    title,
		Body:     summary,
		ServerID: serverID,
		ProbeID:  probeID,
		RuleID:   &rid,
		LinkPath: inAppAlertLinkPath(condition, serverID),
	}
	if err := s.inApp.NotifyInApp(ctx, ev); err != nil {
		s.log.WarnContext(ctx, "in-app alert notification failed",
			"rule_id", ruleID,
			"condition", condition,
			"event_type", eventType,
			"error", err,
		)
	}
}

func inAppAlertSeverity(condition, ruleSeverity string) string {
	switch condition {
	case ConditionPublicPortDrift, ConditionTLSExpiring, ConditionProbeSecurityDrift, ConditionServerDegraded, ConditionServerSecurityPatchesDue, ConditionServerSecurityDrift, ConditionServerAuthFailedSpike:
		if ruleSeverity == SeverityCritical {
			return SeverityCritical
		}
		return SeverityWarning
	case ConditionZFSDegraded, ConditionRAIDDegraded:
		if ruleSeverity == SeverityWarning {
			return SeverityWarning
		}
		return SeverityCritical
	default:
		if ruleSeverity == SeverityWarning {
			return SeverityWarning
		}
		return SeverityCritical
	}
}

func inAppAlertLinkPath(condition string, serverID *int64) string {
	hasServer := serverID != nil && *serverID > 0
	switch condition {
	case ConditionZFSDegraded, ConditionRAIDDegraded, ConditionSMARTFailing:
		if hasServer {
			return fmt.Sprintf("/servers/%d?tab=posture#card-storage", *serverID)
		}
		return "/alerts"
	case ConditionPublicPortDrift, ConditionFirewallInactive:
		if hasServer {
			return fmt.Sprintf("/servers/%d?tab=posture#card-network", *serverID)
		}
		return "/alerts"
	case ConditionServiceDown:
		if hasServer {
			return fmt.Sprintf("/servers/%d?tab=services#card-watchlist", *serverID)
		}
		return "/alerts"
	case ConditionProbeDown, ConditionTLSExpiring, ConditionProbeSecurityDrift, ConditionProbeTLSWeak:
		if hasServer {
			return fmt.Sprintf("/servers/%d?tab=services#card-probes", *serverID)
		}
		return "/alerts"
	case ConditionServerSecurityPostureLow, ConditionServerSecurityPatchesDue, ConditionServerSecurityDrift, ConditionServerPersistenceChanged, ConditionServerAuthAnomaly, ConditionServerAuthFailedSpike:
		if hasServer {
			return fmt.Sprintf("/servers/%d?tab=security", *serverID)
		}
		return "/security"
	default:
		if hasServer {
			return fmt.Sprintf("/servers/%d?tab=telemetry", *serverID)
		}
		return "/alerts"
	}
}
