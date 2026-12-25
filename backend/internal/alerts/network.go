package alerts

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"suar/internal/network"
)

type networkAlertKey struct {
	ruleID   int64
	serverID int64
}

var (
	networkStatesMu sync.Mutex
	networkStates   = map[networkAlertKey]string{}
)

// ResetNetworkAlertStates clears in-memory network transition states (used by tests).
func ResetNetworkAlertStates() {
	networkStatesMu.Lock()
	networkStates = map[networkAlertKey]string{}
	networkStatesMu.Unlock()
}

const sqlListEnabledNetworkAlertRules = `
	SELECT id, name, severity, condition, notify_on_resolve, scope_type, scope_id
	FROM alert_rules
	WHERE enabled = TRUE AND condition IN ('public_port_drift', 'firewall_inactive')
	ORDER BY id ASC`

// NotifyNetworkSnapshot adapts Service to network.ResultObserver. It evaluates
// public_port_drift and firewall_inactive rules and logs errors without
// interrupting the background network scheduler.
func (s *Service) NotifyNetworkSnapshot(ctx context.Context, res network.CollectedResult) {
	if err := s.EvaluateNetworkSnapshot(ctx, res); err != nil {
		slog.Default().WarnContext(ctx, "network alert evaluation failed", "server_id", res.ServerID, "error", err)
	}
}

// EvaluateNetworkSnapshot evaluates enabled public_port_drift and
// firewall_inactive alert rules for a collected network exposure snapshot.
// Non-available capabilities (unsupported, permission_denied, error, unknown)
// are skipped so cloud VPS hosts and unconfigured sudoers never trigger false alarms.
func (s *Service) EvaluateNetworkSnapshot(ctx context.Context, res network.CollectedResult) error {
	if s == nil || s.store == nil || s.store.db == nil {
		return nil
	}
	now := s.store.clock()

	rules, err := s.loadNetworkAlertRules(ctx)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}

	serverName, err := s.loadStorageServerName(ctx, res.ServerID)
	if err != nil {
		return err
	}
	groupIDs, err := s.loadInt64Column(ctx, sqlListServerGroupIDs, res.ServerID)
	if err != nil {
		return err
	}
	tagIDs, err := s.loadInt64Column(ctx, sqlListServerTagIDs, res.ServerID)
	if err != nil {
		return err
	}

	groupSet := toInt64Set(groupIDs)
	tagSet := toInt64Set(tagIDs)

	ruleIDs := make([]int64, 0, len(rules))
	matched := make([]storageAlertRule, 0, len(rules))
	for _, r := range rules {
		if storageRuleMatchesScope(r, res.ServerID, groupSet, tagSet) {
			ruleIDs = append(ruleIDs, r.ID)
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		return nil
	}

	var snoozed bool
	if err := s.store.db.QueryRowContext(ctx, sqlCheckStorageServerSnoozed, now, res.ServerID, groupIDs).Scan(&snoozed); err != nil {
		return classifyDBError(err)
	}

	channelsByRule, err := s.loadProbeRuleChannels(ctx, ruleIDs)
	if err != nil {
		return err
	}

	for _, rule := range matched {
		evaluated, firing, summary := evaluateNetworkCondition(rule.Condition, serverName, res)
		if !evaluated {
			continue
		}

		eventType := nextNetworkEventType(networkAlertKey{ruleID: rule.ID, serverID: res.ServerID}, firing, rule.NotifyOnResolve, snoozed)
		if eventType == "" {
			continue
		}

		channels := channelsByRule[rule.ID]
		if len(channels) == 0 {
			continue
		}

		rid := rule.ID
		srvID := res.ServerID
		notif := NotificationPayload{
			Event:     eventType,
			Severity:  rule.Severity,
			RuleID:    rule.ID,
			RuleName:  rule.Name,
			Condition: rule.Condition,
			ServerID:  res.ServerID,
			Server:    serverName,
			Summary:   summary,
			Timestamp: now,
		}

		for _, ch := range channels {
			cid := ch.ID
			var sendRes SendResult
			if ch.DecryptErr != nil {
				sendRes = SendResult{
					OK:           false,
					Status:       DeliveryFailed,
					ErrorMessage: "channel secret decryption unavailable",
				}
			} else {
				sendRes = s.notifier.Send(ctx, ch.Kind, ch.Config, notif)
			}
			if err := s.store.insertDelivery(ctx, deliveryInsert{
				RuleID:         &rid,
				RuleName:       rule.Name,
				ServerID:       &srvID,
				ServerName:     serverName,
				ChannelID:      &cid,
				ChannelName:    ch.Name,
				ChannelKind:    ch.Kind,
				EventType:      eventType,
				Severity:       rule.Severity,
				Summary:        summary,
				DeliveryStatus: sendRes.Status,
				HTTPStatus:     sendRes.HTTPStatus,
				ErrorMessage:   sendRes.ErrorMessage,
				CreatedAt:      now,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func nextNetworkEventType(key networkAlertKey, firing, notifyOnResolve, snoozed bool) string {
	networkStatesMu.Lock()
	defer networkStatesMu.Unlock()

	prev := networkStates[key]
	if prev == "" {
		prev = StateOK
	}
	if firing && prev == StateOK {
		if snoozed {
			return ""
		}
		networkStates[key] = StateFiring
		return EventFiring
	}
	if !firing && prev == StateFiring {
		networkStates[key] = StateOK
		if !notifyOnResolve || snoozed {
			return ""
		}
		return EventResolved
	}
	return ""
}

func evaluateNetworkCondition(condition, serverName string, res network.CollectedResult) (evaluated bool, firing bool, summary string) {
	switch condition {
	case ConditionPublicPortDrift:
		if res.Payload.SocketsCapability != network.CapabilityAvailable {
			return false, false, ""
		}
		count := res.Snapshot.DriftPortCount
		if count > 0 {
			const maxListed = 5
			listed := make([]string, 0, maxListed)
			for i, dp := range res.Payload.DriftPorts {
				if i >= maxListed {
					break
				}
				listed = append(listed, fmt.Sprintf("%s/%d", dp.Protocol, dp.Port))
			}
			if len(res.Payload.DriftPorts) > maxListed {
				return true, true, fmt.Sprintf("%d new public ports exposed on %s outside baseline: %s, and %d more",
					count, serverName, strings.Join(listed, ", "), len(res.Payload.DriftPorts)-maxListed)
			}
			if len(listed) > 0 {
				return true, true, fmt.Sprintf("%d new public ports exposed on %s outside baseline: %s",
					count, serverName, strings.Join(listed, ", "))
			}
			return true, true, fmt.Sprintf("%d new public ports exposed on %s outside baseline", count, serverName)
		}
		return true, false, fmt.Sprintf("No unacknowledged public ports on %s", serverName)

	case ConditionFirewallInactive:
		switch res.Payload.Firewall.Status {
		case network.FirewallStatusInactive:
			backend := string(res.Payload.Firewall.Backend)
			if backend == "" || backend == string(network.FirewallBackendNone) {
				return true, true, fmt.Sprintf("Host firewall is inactive on %s", serverName)
			}
			return true, true, fmt.Sprintf("Host firewall (%s) is inactive on %s", backend, serverName)
		case network.FirewallStatusActive:
			backend := string(res.Payload.Firewall.Backend)
			if backend == "" || backend == string(network.FirewallBackendNone) {
				return true, false, fmt.Sprintf("Host firewall is active on %s", serverName)
			}
			return true, false, fmt.Sprintf("Host firewall (%s) is active on %s", backend, serverName)
		default:
			return false, false, ""
		}

	default:
		return false, false, ""
	}
}

func (s *Service) loadNetworkAlertRules(ctx context.Context) ([]storageAlertRule, error) {
	rows, err := s.store.db.QueryContext(ctx, sqlListEnabledNetworkAlertRules)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	var out []storageAlertRule
	for rows.Next() {
		var r storageAlertRule
		var scopeID sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Name, &r.Severity, &r.Condition, &r.NotifyOnResolve, &r.ScopeType, &scopeID); err != nil {
			return nil, classifyDBError(err)
		}
		if scopeID.Valid {
			v := scopeID.Int64
			r.ScopeID = &v
		}
		out = append(out, r)
	}
	return out, classifyDBError(rows.Err())
}
