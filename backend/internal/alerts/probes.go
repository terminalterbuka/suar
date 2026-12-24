package alerts

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
)

// ProbeAlertEvent carries one persisted endpoint probe outcome into the alert engine.
type ProbeAlertEvent struct {
	ProbeID          int64
	ProbeName        string
	ProbeType        string
	Target           string
	ServerID         *int64
	GroupID          *int64
	Status           string
	TLSDaysRemaining *int
	TLSWarnDays      int
	ErrorCode        string
	ErrorMessage     string
}

type probeAlertKey struct {
	ruleID  int64
	probeID int64
}

var (
	probeStatesMu sync.Mutex
	probeStates   = map[probeAlertKey]string{}
)

// ResetProbeAlertStates clears in-memory probe transition states (used by tests).
func ResetProbeAlertStates() {
	probeStatesMu.Lock()
	probeStates = map[probeAlertKey]string{}
	probeStatesMu.Unlock()
}

type probeAlertRule struct {
	ID              int64
	Name            string
	Severity        string
	Condition       string
	Threshold       *float64
	NotifyOnResolve bool
	ScopeType       string
	ScopeID         *int64
	ChannelIDs      []int64
}

const sqlListEnabledProbeAlertRules = `
	SELECT id, name, severity, condition, threshold, notify_on_resolve, scope_type, scope_id
	FROM alert_rules
	WHERE enabled = TRUE AND condition IN ('probe_down', 'tls_expiring')
	ORDER BY id ASC`

const sqlListProbeAlertRuleChannels = `
	SELECT rc.rule_id, c.id, c.name, c.kind, c.encrypted_config
	FROM alert_rule_channels rc
	JOIN alert_channels c ON c.id = rc.channel_id
	WHERE rc.rule_id = ANY($1) AND c.enabled = TRUE
	ORDER BY rc.rule_id ASC, c.id ASC`

const sqlCheckProbeTargetSnoozed = `
	SELECT EXISTS (
		SELECT 1
		FROM alert_snoozes
		WHERE cleared_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $1)
		  AND (
			(scope_type = 'server' AND $2::bigint IS NOT NULL AND target_id = $2::bigint)
			OR (scope_type = 'group' AND $3::bigint IS NOT NULL AND target_id = $3::bigint)
		  )
	)`

func probeRuleMatchesScope(rule probeAlertRule, ev ProbeAlertEvent) bool {
	switch rule.ScopeType {
	case ScopeAll:
		return true
	case ScopeServer:
		return rule.ScopeID != nil && ev.ServerID != nil && *rule.ScopeID == *ev.ServerID
	case ScopeGroup:
		return rule.ScopeID != nil && ev.GroupID != nil && *rule.ScopeID == *ev.GroupID
	default:
		return false
	}
}

func evaluateProbeCondition(rule probeAlertRule, ev ProbeAlertEvent) (firing bool, val *float64, summary string) {
	switch rule.Condition {
	case ConditionProbeDown:
		if ev.Status == "down" {
			detail := ev.ErrorCode
			if ev.ErrorMessage != "" {
				detail = ev.ErrorMessage
			}
			if detail == "" {
				detail = "endpoint unreachable"
			}
			return true, nil, fmt.Sprintf("Probe %s (%s) is down: %s", ev.ProbeName, ev.Target, detail)
		}
		if ev.Status == "up" || ev.Status == "degraded" {
			return false, nil, fmt.Sprintf("Probe %s (%s) recovered (status: %s)", ev.ProbeName, ev.Target, ev.Status)
		}
		return false, nil, ""

	case ConditionTLSExpiring:
		threshold := float64(ev.TLSWarnDays)
		if rule.Threshold != nil {
			threshold = *rule.Threshold
		}
		if ev.TLSDaysRemaining != nil {
			days := float64(*ev.TLSDaysRemaining)
			if days <= threshold {
				return true, &days, fmt.Sprintf("TLS cert for %s expires in %d days (threshold %.0f)", ev.ProbeName, *ev.TLSDaysRemaining, threshold)
			}
			if ev.ErrorCode == "" || (ev.ErrorCode != "tls_expiring_warning" && ev.ErrorCode != "tls_expiring_critical" && ev.ErrorCode != "tls_cert_expired") {
				return false, &days, fmt.Sprintf("TLS cert for %s renewed (%d days remaining)", ev.ProbeName, *ev.TLSDaysRemaining)
			}
		}
		if ev.ErrorCode == "tls_cert_expired" || ev.ErrorCode == "tls_expiring_critical" || ev.ErrorCode == "tls_expiring_warning" {
			return true, nil, fmt.Sprintf("TLS cert warning for %s: %s", ev.ProbeName, ev.ErrorMessage)
		}
		return false, nil, ""

	default:
		return false, nil, ""
	}
}

// NotifyProbeResult evaluates enabled probe_down and tls_expiring alert rules
// against one persisted probe result, respecting active snoozes and recording
// deliveries in alert_deliveries.
func (s *Service) NotifyProbeResult(ctx context.Context, ev ProbeAlertEvent) error {
	if s == nil || s.store == nil || s.store.db == nil {
		return nil
	}
	now := s.store.clock()

	var snoozed bool
	if err := s.store.db.QueryRowContext(ctx, sqlCheckProbeTargetSnoozed, now, ev.ServerID, ev.GroupID).Scan(&snoozed); err != nil {
		return classifyDBError(err)
	}

	rules, err := s.loadProbeAlertRules(ctx)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}

	ruleIDs := make([]int64, 0, len(rules))
	matched := make([]probeAlertRule, 0, len(rules))
	for _, r := range rules {
		if probeRuleMatchesScope(r, ev) {
			ruleIDs = append(ruleIDs, r.ID)
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		return nil
	}

	channelsByRule, err := s.loadProbeRuleChannels(ctx, ruleIDs)
	if err != nil {
		return err
	}

	for _, rule := range matched {
		firing, value, summary := evaluateProbeCondition(rule, ev)
		if summary == "" {
			continue
		}
		key := probeAlertKey{ruleID: rule.ID, probeID: ev.ProbeID}

		probeStatesMu.Lock()
		prev := probeStates[key]
		if prev == "" {
			prev = StateOK
		}
		var eventType string
		if firing && prev == StateOK {
			if snoozed {
				probeStatesMu.Unlock()
				continue
			}
			probeStates[key] = StateFiring
			eventType = EventFiring
		} else if !firing && prev == StateFiring {
			probeStates[key] = StateOK
			if !rule.NotifyOnResolve || snoozed {
				probeStatesMu.Unlock()
				continue
			}
			eventType = EventResolved
		}
		probeStatesMu.Unlock()

		if eventType == "" {
			continue
		}

		channels := channelsByRule[rule.ID]
		if len(channels) == 0 {
			continue
		}

		rid := rule.ID
		payload := NotificationPayload{
			Event:     eventType,
			Severity:  rule.Severity,
			RuleID:    rule.ID,
			RuleName:  rule.Name,
			Condition: rule.Condition,
			Threshold: rule.Threshold,
			Server:    ev.ProbeName,
			Summary:   summary,
			Value:     value,
			Timestamp: now,
		}
		if ev.ServerID != nil {
			payload.ServerID = *ev.ServerID
		}

		for _, ch := range channels {
			cid := ch.ID
			var res SendResult
			if ch.DecryptErr != nil {
				res = SendResult{
					OK:           false,
					Status:       DeliveryFailed,
					ErrorMessage: "channel secret decryption unavailable",
				}
			} else {
				res = s.notifier.Send(ctx, ch.Kind, ch.Config, payload)
			}
			if err := s.store.insertDelivery(ctx, deliveryInsert{
				RuleID:         &rid,
				RuleName:       rule.Name,
				ServerID:       ev.ServerID,
				ServerName:     ev.ProbeName,
				ChannelID:      &cid,
				ChannelName:    ch.Name,
				ChannelKind:    ch.Kind,
				EventType:      eventType,
				Severity:       rule.Severity,
				Summary:        summary,
				DeliveryStatus: res.Status,
				HTTPStatus:     res.HTTPStatus,
				ErrorMessage:   res.ErrorMessage,
				CreatedAt:      now,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) loadProbeAlertRules(ctx context.Context) ([]probeAlertRule, error) {
	rows, err := s.store.db.QueryContext(ctx, sqlListEnabledProbeAlertRules)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	var out []probeAlertRule
	for rows.Next() {
		var r probeAlertRule
		var threshold sql.NullFloat64
		var scopeID sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Name, &r.Severity, &r.Condition, &threshold, &r.NotifyOnResolve, &r.ScopeType, &scopeID); err != nil {
			return nil, classifyDBError(err)
		}
		if threshold.Valid {
			v := threshold.Float64
			r.Threshold = &v
		}
		if scopeID.Valid {
			v := scopeID.Int64
			r.ScopeID = &v
		}
		out = append(out, r)
	}
	return out, classifyDBError(rows.Err())
}

func (s *Service) loadProbeRuleChannels(ctx context.Context, ruleIDs []int64) (map[int64][]evalChannel, error) {
	out := make(map[int64][]evalChannel, len(ruleIDs))
	rows, err := s.store.db.QueryContext(ctx, sqlListProbeAlertRuleChannels, ruleIDs)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	for rows.Next() {
		var ruleID, chID int64
		var chName, chKind string
		var encCfg []byte
		if err := rows.Scan(&ruleID, &chID, &chName, &chKind, &encCfg); err != nil {
			return nil, classifyDBError(err)
		}
		cfg, decErr := s.store.decryptChannelConfig(chKind, encCfg)
		out[ruleID] = append(out[ruleID], evalChannel{
			ID:         chID,
			Name:       chName,
			Kind:       chKind,
			Config:     cfg,
			DecryptErr: decErr,
		})
	}
	return out, classifyDBError(rows.Err())
}
