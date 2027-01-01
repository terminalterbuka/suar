package alerts

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"math"
	"strings"

	"suar/internal/authwatch"
	"suar/internal/maintenance"
)

const sqlListEnabledServerAuthWatchAlertRules = `
	SELECT id, name, severity, condition, threshold, notify_on_resolve, scope_type, scope_id
	FROM alert_rules
	WHERE enabled = TRUE
	  AND condition IN (
		'server_auth_anomaly',
		'server_auth_failed_spike'
	  )
	ORDER BY id ASC`

type authWatchAlertRule struct {
	storageAlertRule
	Threshold *float64
}

// NotifyServerAuthWatchResult adapts Service to authwatch.ResultObserver.
// Errors are logged without interrupting the authwatch runner/scheduler or API.
func (s *Service) NotifyServerAuthWatchResult(ctx context.Context, snap authwatch.ServerAuthSnapshot) {
	if err := s.EvaluateServerAuthWatchSnapshot(ctx, snap); err != nil {
		slog.Default().WarnContext(ctx, "server auth watch alert evaluation failed", "server_id", snap.ServerID, "error", err)
	}
}

// EvaluateServerAuthWatchSnapshot evaluates enabled server_auth_anomaly and
// server_auth_failed_spike alert rules for a persisted server auth snapshot,
// honoring Maintenance Windows (all/group/tag/server), alert snoozes, and
// unreachable server status.
func (s *Service) EvaluateServerAuthWatchSnapshot(ctx context.Context, snap authwatch.ServerAuthSnapshot) error {
	if s == nil || s.store == nil || s.store.db == nil {
		return nil
	}
	now := s.store.clock()

	rules, err := s.loadServerAuthWatchAlertRules(ctx)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}

	var serverName, serverStatus string
	if err := s.store.db.QueryRowContext(ctx, sqlGetServerNameAndStatus, snap.ServerID).Scan(&serverName, &serverStatus); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return classifyDBError(err)
	}

	groupIDs, err := s.loadInt64Column(ctx, sqlListServerGroupIDs, snap.ServerID)
	if err != nil {
		return err
	}
	tagIDs, err := s.loadInt64Column(ctx, sqlListServerTagIDs, snap.ServerID)
	if err != nil {
		return err
	}

	groupSet := toInt64Set(groupIDs)
	tagSet := toInt64Set(tagIDs)

	ruleIDs := make([]int64, 0, len(rules))
	matched := make([]authWatchAlertRule, 0, len(rules))
	for _, r := range rules {
		if storageRuleMatchesScope(r.storageAlertRule, snap.ServerID, groupSet, tagSet) {
			ruleIDs = append(ruleIDs, r.ID)
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		return nil
	}

	var suppressed bool
	if err := s.store.db.QueryRowContext(ctx, sqlCheckStorageServerSnoozed, now, snap.ServerID, groupIDs).Scan(&suppressed); err != nil {
		return classifyDBError(err)
	}
	if !suppressed && s.maintenance != nil {
		m, mErr := s.maintenance.SuppressedServerIDs(ctx, []maintenance.ServerTarget{{
			ServerID: snap.ServerID,
			GroupIDs: groupIDs,
			TagIDs:   tagIDs,
		}}, now)
		if mErr != nil {
			return mErr
		}
		suppressed = m[snap.ServerID]
	}
	firingSuppressed := suppressed || strings.EqualFold(serverStatus, "unreachable")

	channelsByRule, err := s.loadProbeRuleChannels(ctx, ruleIDs)
	if err != nil {
		return err
	}

	plainServer := SanitizePlainAlertFragment(serverName)
	escapedServer := SanitizeAlertFragment(serverName)

	for _, rule := range matched {
		evaluated, firing, value, plainSummary := evaluateServerAuthWatchCondition(rule, plainServer, snap, false)
		if !evaluated || plainSummary == "" {
			continue
		}
		_, _, _, escapedSummary := evaluateServerAuthWatchCondition(rule, escapedServer, snap, true)

		effectiveSuppress := suppressed
		if firing {
			effectiveSuppress = firingSuppressed
		}

		eventType, err := s.applySimpleAlertStateTransition(ctx, rule.ID, snap.ServerID, firing, rule.NotifyOnResolve, effectiveSuppress, plainSummary, now)
		if err != nil {
			return err
		}
		if eventType == "" {
			continue
		}

		srvID := snap.ServerID
		s.emitInAppAlert(ctx, eventType, rule.Name, rule.Severity, rule.Condition, rule.ID, &srvID, nil, plainServer, plainSummary)

		channels := channelsByRule[rule.ID]
		if len(channels) == 0 {
			continue
		}

		rid := rule.ID
		for _, ch := range channels {
			cid := ch.ID
			chServer := plainServer
			chSummary := plainSummary
			if ch.Kind == KindTelegram || ch.Kind == KindSMTP {
				chServer = escapedServer
				chSummary = escapedSummary
			}

			notif := NotificationPayload{
				Event:     eventType,
				Severity:  rule.Severity,
				RuleID:    rule.ID,
				RuleName:  rule.Name,
				Condition: rule.Condition,
				ServerID:  snap.ServerID,
				Server:    chServer,
				Summary:   chSummary,
				Value:     value,
				Threshold: rule.Threshold,
				Timestamp: now,
			}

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
				ServerName:     plainServer,
				ChannelID:      &cid,
				ChannelName:    ch.Name,
				ChannelKind:    ch.Kind,
				EventType:      eventType,
				Severity:       rule.Severity,
				Summary:        plainSummary,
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

func evaluateServerAuthWatchCondition(
	rule authWatchAlertRule,
	serverLabel string,
	snap authwatch.ServerAuthSnapshot,
	escapeMarkup bool,
) (evaluated bool, firing bool, val *float64, summary string) {
	sanitize := SanitizePlainAlertFragment
	if escapeMarkup {
		sanitize = SanitizeAlertFragment
	}

	switch rule.Condition {
	case ConditionServerAuthAnomaly:
		if snap.AnomalyDetected {
			count := len(snap.Anomalies)
			v := float64(count)
			top := topAuthAnomalyLabels(snap.Anomalies, 3, sanitize)
			suffix := ""
			if len(top) > 0 {
				suffix = " | Top anomalies: " + strings.Join(top, "; ")
			}
			return true, true, &v, fmt.Sprintf("Server %s auth anomaly detected (%d active)%s",
				serverLabel, count, suffix)
		}
		return true, false, nil, fmt.Sprintf("Server %s auth watch anomalies cleared", serverLabel)

	case ConditionServerAuthFailedSpike:
		thresh := int(DefaultAuthFailedSpikeThreshold)
		if rule.Threshold != nil && !math.IsNaN(*rule.Threshold) && !math.IsInf(*rule.Threshold, 0) && *rule.Threshold > 0 {
			thresh = int(math.Ceil(*rule.Threshold))
		}
		v := float64(snap.FailedLogins1h)
		if !snap.LogSourceRestricted && snap.FailedLogins1h >= thresh {
			topIPs := topFailedIPLabels(snap.TopFailedIPs, 3, sanitize)
			suffix := ""
			if len(topIPs) > 0 {
				suffix = " | Top IPs: " + strings.Join(topIPs, ", ")
			}
			return true, true, &v, fmt.Sprintf("Server %s failed SSH login spike — %d/1h (threshold %d/1h, %d/24h)%s",
				serverLabel, snap.FailedLogins1h, thresh, snap.FailedLogins24h, suffix)
		}
		if snap.LogSourceRestricted {
			return true, false, nil, fmt.Sprintf("Server %s failed login spike alert cleared (auth log restricted)", serverLabel)
		}
		return true, false, &v, fmt.Sprintf("Server %s failed SSH logins back below threshold — %d/1h (threshold %d/1h)",
			serverLabel, snap.FailedLogins1h, thresh)

	default:
		return false, false, nil, ""
	}
}

func topAuthAnomalyLabels(anomalies []authwatch.AuthAnomaly, maxItems int, sanitize func(string) string) []string {
	out := make([]string, 0, maxItems)
	for _, a := range anomalies {
		label := sanitize(a.Title)
		if label == "" {
			label = sanitize(a.Code)
		}
		if label == "" {
			continue
		}
		out = append(out, label)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func topFailedIPLabels(ips []authwatch.TopFailedIP, maxItems int, sanitize func(string) string) []string {
	out := make([]string, 0, maxItems)
	for _, entry := range ips {
		ip := sanitize(entry.IP)
		if ip == "" {
			continue
		}
		out = append(out, fmt.Sprintf("%s (%d/1h)", ip, entry.Count1h))
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func (s *Service) loadServerAuthWatchAlertRules(ctx context.Context) ([]authWatchAlertRule, error) {
	rows, err := s.store.db.QueryContext(ctx, sqlListEnabledServerAuthWatchAlertRules)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer func() { _ = rows.Close() }()

	var out []authWatchAlertRule
	for rows.Next() {
		var (
			r         authWatchAlertRule
			threshold sql.NullFloat64
			scopeID   sql.NullInt64
		)
		if err := rows.Scan(
			&r.ID, &r.Name, &r.Severity, &r.Condition,
			&threshold, &r.NotifyOnResolve, &r.ScopeType, &scopeID,
		); err != nil {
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
