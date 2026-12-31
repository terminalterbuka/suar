package alerts

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"

	"suar/internal/hardening"
	"suar/internal/maintenance"
	"suar/internal/secposture"
)

const (
	sqlListEnabledServerSecurityAlertRules = `
		SELECT id, name, severity, condition, notify_on_resolve, scope_type, scope_id
		FROM alert_rules
		WHERE enabled = TRUE
		  AND condition IN (
			'server_security_posture_low',
			'server_security_patches_overdue',
			'server_security_drift',
			'server_persistence_changed'
		  )
		ORDER BY id ASC`

	sqlGetServerNameAndStatus = `
		SELECT name, status
		FROM servers
		WHERE id = $1`
)

// SanitizePlainAlertFragment strips control characters and normalizes
// whitespace without HTML-entity or Markdown encoding. Used for plain-text
// channels (ntfy) and structured JSON webhooks to avoid double-escaping.
func SanitizePlainAlertFragment(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if (r >= 0x00 && r <= 0x1f) || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return ""
	}
	return truncateRunes(cleaned, 160)
}

// NotifyServerSecuritySnapshot adapts Service to hardening.ResultObserver.
// Errors are logged without interrupting the hardening runner/scheduler or API.
func (s *Service) NotifyServerSecuritySnapshot(ctx context.Context, snap hardening.ServerSecuritySnapshot) {
	if err := s.EvaluateServerSecuritySnapshot(ctx, snap); err != nil {
		slog.Default().WarnContext(ctx, "server security posture alert evaluation failed", "server_id", snap.ServerID, "error", err)
	}
}

// EvaluateServerSecuritySnapshot evaluates enabled server_security_posture_low
// and server_security_patches_overdue alert rules for a persisted server
// hardening snapshot, respecting Maintenance Windows (all/group/tag/server),
// alert snoozes, and server status.
func (s *Service) EvaluateServerSecuritySnapshot(ctx context.Context, snap hardening.ServerSecuritySnapshot) error {
	if s == nil || s.store == nil || s.store.db == nil {
		return nil
	}
	now := s.store.clock()

	rules, err := s.loadServerSecurityAlertRules(ctx)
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
	matched := make([]storageAlertRule, 0, len(rules))
	for _, r := range rules {
		if storageRuleMatchesScope(r, snap.ServerID, groupSet, tagSet) {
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
	// Do not fire new alerts for servers currently marked unreachable.
	firingSuppressed := suppressed || strings.EqualFold(serverStatus, "unreachable")

	channelsByRule, err := s.loadProbeRuleChannels(ctx, ruleIDs)
	if err != nil {
		return err
	}

	plainServer := SanitizePlainAlertFragment(serverName)
	escapedServer := SanitizeAlertFragment(serverName)

	for _, rule := range matched {
		evaluated, firing, value, plainSummary := evaluateServerSecurityCondition(rule.Condition, plainServer, snap, false)
		if !evaluated || plainSummary == "" {
			continue
		}
		_, _, _, escapedSummary := evaluateServerSecurityCondition(rule.Condition, escapedServer, snap, true)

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

func evaluateServerSecurityCondition(
	condition string,
	serverLabel string,
	snap hardening.ServerSecuritySnapshot,
	escapeMarkup bool,
) (evaluated bool, firing bool, val *float64, summary string) {
	sanitize := SanitizePlainAlertFragment
	if escapeMarkup {
		sanitize = SanitizeAlertFragment
	}

	grade := strings.ToUpper(strings.TrimSpace(snap.Grade))
	openCrit, _ := secposture.CountOpenBySeverity(snap.Findings)
	scoreVal := float64(snap.Score)

	switch condition {
	case ConditionServerSecurityPostureLow:
		lowPosture := grade == secposture.GradeD || grade == secposture.GradeF || openCrit > 0
		if lowPosture {
			topOpen := topOpenFindingLabels(snap.Findings, 3, sanitize)
			suffix := ""
			if len(topOpen) > 0 {
				suffix = " | Top issues: " + strings.Join(topOpen, "; ")
			}
			return true, true, &scoreVal, fmt.Sprintf("Server %s security posture low — %s (%d/100)%s",
				serverLabel, sanitize(grade), snap.Score, suffix)
		}
		if grade == secposture.GradeA || grade == secposture.GradeB || grade == secposture.GradeC {
			return true, false, &scoreVal, fmt.Sprintf("Server %s security posture recovered — %s (%d/100)",
				serverLabel, sanitize(grade), snap.Score)
		}
		return false, false, nil, ""

	case ConditionServerSecurityPatchesDue:
		secUpdWaived := isFindingWaived(snap.Findings, hardening.CodePatchesSecurityUpdates)
		rebootWaived := isFindingWaived(snap.Findings, hardening.CodePatchesKernelRebootPending)

		secOverdue := snap.PatchExposure.SecurityUpdates > 0 && !secUpdWaived
		rebootOverdue := snap.PatchExposure.RebootRequired && snap.PatchExposure.RebootPendingDays >= 7 && !rebootWaived

		if secOverdue || rebootOverdue {
			parts := make([]string, 0, 2)
			if secOverdue {
				parts = append(parts, fmt.Sprintf("%d security update(s) pending", snap.PatchExposure.SecurityUpdates))
			}
			if rebootOverdue {
				parts = append(parts, fmt.Sprintf("reboot pending %dd", snap.PatchExposure.RebootPendingDays))
			}
			v := float64(snap.PatchExposure.SecurityUpdates)
			if !secOverdue {
				v = float64(snap.PatchExposure.RebootPendingDays)
			}
			return true, true, &v, fmt.Sprintf("Server %s security patches/reboot overdue — %s (%d/100): %s",
				serverLabel, sanitize(grade), snap.Score, strings.Join(parts, ", "))
		}
		return true, false, &scoreVal, fmt.Sprintf("Server %s security patches & reboot posture clear — %s (%d/100)",
			serverLabel, sanitize(grade), snap.Score)

	case ConditionServerSecurityDrift:
		if snap.DriftDetected {
			count := len(snap.DriftSummary)
			v := float64(count)
			topItems := topPostureDriftLabels(snap.DriftSummary, 3, sanitize)
			suffix := ""
			if len(topItems) > 0 {
				suffix = " | Drift: " + strings.Join(topItems, "; ")
			}
			return true, true, &v, fmt.Sprintf("Server %s security posture drift detected (%d change(s)) — %s (%d/100)%s",
				serverLabel, count, sanitize(grade), snap.Score, suffix)
		}
		return true, false, &scoreVal, fmt.Sprintf("Server %s security posture drift cleared — %s (%d/100)",
			serverLabel, sanitize(grade), snap.Score)

	case ConditionServerPersistenceChanged:
		if snap.PersistenceDriftDetected {
			activeCount := 0
			for _, p := range snap.PersistenceDriftSummary {
				if p.Severity != secposture.SeverityInfo {
					activeCount++
				}
			}
			if activeCount == 0 {
				activeCount = len(snap.PersistenceDriftSummary)
			}
			v := float64(activeCount)
			topItems := topPersistenceDriftLabels(snap.PersistenceDriftSummary, 3, sanitize)
			suffix := ""
			if len(topItems) > 0 {
				suffix = " | Changes: " + strings.Join(topItems, "; ")
			}
			return true, true, &v, fmt.Sprintf("Server %s persistence surface changed (%d change(s))%s",
				serverLabel, activeCount, suffix)
		}
		return true, false, nil, fmt.Sprintf("Server %s persistence watch baseline clean", serverLabel)

	default:
		return false, false, nil, ""
	}
}

func topPostureDriftLabels(entries []hardening.PostureDriftEntry, maxItems int, sanitize func(string) string) []string {
	out := make([]string, 0, maxItems)
	for _, e := range entries {
		field := sanitize(e.Field)
		cur := sanitize(e.Current)
		if field == "" {
			continue
		}
		if cur != "" {
			out = append(out, field+" ("+cur+")")
		} else {
			out = append(out, field)
		}
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func topPersistenceDriftLabels(entries []hardening.PersistenceDriftEntry, maxItems int, sanitize func(string) string) []string {
	out := make([]string, 0, maxItems)
	for _, e := range entries {
		if e.Severity == secposture.SeverityInfo {
			continue
		}
		label := strings.TrimSpace(sanitize(e.Change) + " " + sanitize(e.Kind) + " " + sanitize(e.Path))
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

func topOpenFindingLabels(findings []secposture.Finding, maxItems int, sanitize func(string) string) []string {
	out := make([]string, 0, maxItems)
	for _, f := range findings {
		if f.Status == secposture.FindingStatusWaived || f.Severity == secposture.SeverityInfo {
			continue
		}
		label := sanitize(f.Title)
		if label == "" {
			label = sanitize(f.Code)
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

func isFindingWaived(findings []secposture.Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code && f.Status == secposture.FindingStatusWaived {
			return true
		}
	}
	return false
}

func (s *Service) loadServerSecurityAlertRules(ctx context.Context) ([]storageAlertRule, error) {
	rows, err := s.store.db.QueryContext(ctx, sqlListEnabledServerSecurityAlertRules)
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
