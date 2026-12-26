package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"suar/internal/database"
	"suar/internal/maintenance"
	"suar/internal/storage"
)

const (
	sqlSelectAlertStateStatusForUpdate = `
		SELECT status
		FROM alert_states
		WHERE rule_id = $1 AND server_id = $2
		FOR UPDATE`

	sqlUpsertSimpleFiringAlertState = `
		INSERT INTO alert_states (
			rule_id, server_id, status, breach_count, last_value,
			summary, fired_at, last_notified_at, acknowledged_at, acknowledged_by, updated_at
		)
		VALUES ($1, $2, $3, 1, NULL, $4, $5, $5, NULL, NULL, $5)
		ON CONFLICT (rule_id, server_id) DO UPDATE SET
			status = EXCLUDED.status,
			breach_count = 1,
			last_value = NULL,
			summary = EXCLUDED.summary,
			fired_at = COALESCE(alert_states.fired_at, EXCLUDED.fired_at),
			last_notified_at = EXCLUDED.last_notified_at,
			acknowledged_at = NULL,
			acknowledged_by = NULL,
			updated_at = EXCLUDED.updated_at`

	sqlRefreshFiringAlertStateSummary = `
		UPDATE alert_states
		SET summary = $1, updated_at = $2
		WHERE rule_id = $3 AND server_id = $4`

	sqlResolveSimpleAlertState = `
		UPDATE alert_states
		SET status = $1, breach_count = 0, last_value = NULL, summary = $2,
		    fired_at = NULL, last_notified_at = NULL,
		    acknowledged_at = NULL, acknowledged_by = NULL, updated_at = $3
		WHERE rule_id = $4 AND server_id = $5`
)

type storageAlertRule struct {
	ID              int64
	Name            string
	Severity        string
	Condition       string
	NotifyOnResolve bool
	ScopeType       string
	ScopeID         *int64
}

const sqlListEnabledStorageAlertRules = `
	SELECT id, name, severity, condition, notify_on_resolve, scope_type, scope_id
	FROM alert_rules
	WHERE enabled = TRUE AND condition IN ('zfs_degraded', 'raid_degraded', 'smart_failing')
	ORDER BY id ASC`

const sqlGetStorageServerName = `
	SELECT name
	FROM servers
	WHERE id = $1`

const sqlListServerGroupIDs = `
	SELECT group_id
	FROM server_group_members
	WHERE server_id = $1`

const sqlListServerTagIDs = `
	SELECT tag_id
	FROM server_tag_members
	WHERE server_id = $1`

const sqlCheckStorageServerSnoozed = `
	SELECT EXISTS (
		SELECT 1
		FROM alert_snoozes
		WHERE cleared_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $1)
		  AND (
			(scope_type = 'server' AND target_id = $2)
			OR (scope_type = 'group' AND target_id = ANY($3))
		  )
	)`

// NotifyStorageSnapshot adapts Service to storage.ResultObserver. It evaluates
// zfs_degraded, raid_degraded, and smart_failing rules and logs evaluation errors
// without breaking the background storage scheduler.
func (s *Service) NotifyStorageSnapshot(ctx context.Context, snap database.ServerStorageSnapshot) {
	if err := s.EvaluateStorageSnapshot(ctx, snap); err != nil {
		slog.Default().WarnContext(ctx, "storage alert evaluation failed", "server_id", snap.ServerID, "error", err)
	}
}

// EvaluateStorageSnapshot evaluates enabled zfs_degraded, raid_degraded, and
// smart_failing alert rules for a persisted storage snapshot. Subsystems whose
// capability is not "available" (unsupported, permission_denied, error) are
// skipped so VPS hosts and unconfigured sudoers never produce false positives.
func (s *Service) EvaluateStorageSnapshot(ctx context.Context, snap database.ServerStorageSnapshot) error {
	if s == nil || s.store == nil || s.store.db == nil {
		return nil
	}
	now := s.store.clock()

	rules, err := s.loadStorageAlertRules(ctx)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return nil
	}

	serverName, err := s.loadStorageServerName(ctx, snap.ServerID)
	if err != nil {
		return err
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

	var snoozed bool
	if err := s.store.db.QueryRowContext(ctx, sqlCheckStorageServerSnoozed, now, snap.ServerID, groupIDs).Scan(&snoozed); err != nil {
		return classifyDBError(err)
	}
	if !snoozed && s.maintenance != nil {
		m, mErr := s.maintenance.SuppressedServerIDs(ctx, []maintenance.ServerTarget{{
			ServerID: snap.ServerID,
			GroupIDs: groupIDs,
			TagIDs:   tagIDs,
		}}, now)
		if mErr != nil {
			return mErr
		}
		snoozed = m[snap.ServerID]
	}

	channelsByRule, err := s.loadProbeRuleChannels(ctx, ruleIDs)
	if err != nil {
		return err
	}

	var payload storage.SnapshotPayload
	if len(snap.Payload) > 0 {
		if err := json.Unmarshal(snap.Payload, &payload); err != nil && s.log != nil {
			s.log.WarnContext(ctx, "failed to unmarshal storage snapshot payload for alert evaluation", "server_id", snap.ServerID, "error", err)
		}
	}

	for _, rule := range matched {
		evaluated, firing, summary := evaluateStorageCondition(rule.Condition, serverName, snap, payload)
		if !evaluated {
			continue
		}

		eventType, err := s.applySimpleAlertStateTransition(ctx, rule.ID, snap.ServerID, firing, rule.NotifyOnResolve, snoozed, summary, now)
		if err != nil {
			return err
		}
		if eventType == "" {
			continue
		}

		srvID := snap.ServerID
		s.emitInAppAlert(ctx, eventType, rule.Name, rule.Severity, rule.Condition, rule.ID, &srvID, nil, serverName, summary)

		channels := channelsByRule[rule.ID]
		if len(channels) == 0 {
			continue
		}

		rid := rule.ID
		notif := NotificationPayload{
			Event:     eventType,
			Severity:  rule.Severity,
			RuleID:    rule.ID,
			RuleName:  rule.Name,
			Condition: rule.Condition,
			ServerID:  snap.ServerID,
			Server:    serverName,
			Summary:   summary,
			Timestamp: now,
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
				res = s.notifier.Send(ctx, ch.Kind, ch.Config, notif)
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

func (s *Service) applySimpleAlertStateTransition(
	ctx context.Context,
	ruleID, serverID int64,
	firing, notifyOnResolve, snoozed bool,
	summary string,
	now time.Time,
) (string, error) {
	var eventType string
	err := s.store.runTx(ctx, func(tx *sql.Tx) error {
		var prevStatus string
		rowExists := true
		err := tx.QueryRowContext(ctx, sqlSelectAlertStateStatusForUpdate, ruleID, serverID).Scan(&prevStatus)
		if errors.Is(err, sql.ErrNoRows) {
			rowExists = false
			prevStatus = StateOK
		} else if err != nil {
			return err
		}

		if firing {
			if !rowExists || prevStatus == StateOK {
				if snoozed {
					return nil
				}
				if _, err := tx.ExecContext(ctx, sqlUpsertSimpleFiringAlertState, ruleID, serverID, StateFiring, summary, now); err != nil {
					return err
				}
				eventType = EventFiring
				return nil
			}
			if _, err := tx.ExecContext(ctx, sqlRefreshFiringAlertStateSummary, summary, now, ruleID, serverID); err != nil {
				return err
			}
			return nil
		}

		if rowExists && prevStatus == StateFiring {
			if _, err := tx.ExecContext(ctx, sqlResolveSimpleAlertState, StateOK, summary, now, ruleID, serverID); err != nil {
				return err
			}
			if notifyOnResolve && !snoozed {
				eventType = EventResolved
			}
		}
		return nil
	})
	return eventType, err
}

func evaluateStorageCondition(condition, serverName string, snap database.ServerStorageSnapshot, payload storage.SnapshotPayload) (evaluated bool, firing bool, summary string) {
	switch condition {
	case ConditionZFSDegraded:
		if snap.ZFSCapability != string(storage.CapabilityAvailable) {
			return false, false, ""
		}
		if snap.ZFSDegradedCount > 0 {
			details := describeDegradedZFSPools(payload.ZFS.Pools)
			if details != "" {
				return true, true, fmt.Sprintf("ZFS degraded on %s (%d pool(s)): %s", serverName, snap.ZFSDegradedCount, details)
			}
			return true, true, fmt.Sprintf("ZFS degraded on %s (%d pool(s))", serverName, snap.ZFSDegradedCount)
		}
		return true, false, fmt.Sprintf("ZFS healthy on %s", serverName)

	case ConditionRAIDDegraded:
		if snap.MdadmCapability != string(storage.CapabilityAvailable) {
			return false, false, ""
		}
		if snap.MdadmDegradedCount > 0 {
			details := describeDegradedMdadmArrays(payload.Mdadm.Arrays)
			if details != "" {
				return true, true, fmt.Sprintf("RAID degraded on %s (%d array(s)): %s", serverName, snap.MdadmDegradedCount, details)
			}
			return true, true, fmt.Sprintf("RAID degraded on %s (%d array(s))", serverName, snap.MdadmDegradedCount)
		}
		return true, false, fmt.Sprintf("RAID healthy on %s", serverName)

	case ConditionSMARTFailing:
		if snap.SMARTCapability != string(storage.CapabilityAvailable) {
			return false, false, ""
		}
		if snap.SMARTFailingCount > 0 {
			details := describeFailingSMARTDevices(payload.SMART.Devices)
			if details != "" {
				return true, true, fmt.Sprintf("SMART failing on %s (%d device(s)): %s", serverName, snap.SMARTFailingCount, details)
			}
			return true, true, fmt.Sprintf("SMART failing on %s (%d device(s))", serverName, snap.SMARTFailingCount)
		}
		return true, false, fmt.Sprintf("SMART healthy on %s", serverName)

	default:
		return false, false, ""
	}
}

func describeDegradedZFSPools(pools []storage.ZFSPool) string {
	parts := make([]string, 0)
	for _, p := range pools {
		h := strings.ToUpper(strings.TrimSpace(p.Health))
		if h != "" && h != "ONLINE" {
			parts = append(parts, fmt.Sprintf("%s (%s)", p.Name, h))
		} else if len(p.FaultedVdevs) > 0 || p.ReadErrors > 0 || p.WriteErrors > 0 || p.ChecksumErrs > 0 {
			parts = append(parts, fmt.Sprintf("%s (errors)", p.Name))
		}
	}
	return strings.Join(parts, ", ")
}

func describeDegradedMdadmArrays(arrays []storage.MdadmArray) string {
	parts := make([]string, 0)
	for _, a := range arrays {
		if !a.Degraded && !strings.EqualFold(a.State, "inactive") {
			continue
		}
		if a.Bitmap != "" {
			parts = append(parts, fmt.Sprintf("%s [%s]", a.Name, a.Bitmap))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%s)", a.Name, a.State))
		}
	}
	return strings.Join(parts, ", ")
}

func describeFailingSMARTDevices(devices []storage.SMARTDevice) string {
	parts := make([]string, 0)
	for _, d := range devices {
		if d.Health == storage.DeviceHealthFailed {
			parts = append(parts, d.DevicePath)
		}
	}
	return strings.Join(parts, ", ")
}

func storageRuleMatchesScope(rule storageAlertRule, serverID int64, groupSet, tagSet map[int64]struct{}) bool {
	switch rule.ScopeType {
	case ScopeAll:
		return true
	case ScopeServer:
		return rule.ScopeID != nil && *rule.ScopeID == serverID
	case ScopeGroup:
		if rule.ScopeID == nil {
			return false
		}
		_, ok := groupSet[*rule.ScopeID]
		return ok
	case ScopeTag:
		if rule.ScopeID == nil {
			return false
		}
		_, ok := tagSet[*rule.ScopeID]
		return ok
	default:
		return false
	}
}

func toInt64Set(ids []int64) map[int64]struct{} {
	if len(ids) == 0 {
		return nil
	}
	m := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		m[id] = struct{}{}
	}
	return m
}

func (s *Service) loadStorageAlertRules(ctx context.Context) ([]storageAlertRule, error) {
	rows, err := s.store.db.QueryContext(ctx, sqlListEnabledStorageAlertRules)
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

func (s *Service) loadStorageServerName(ctx context.Context, serverID int64) (string, error) {
	var name string
	if err := s.store.db.QueryRowContext(ctx, sqlGetStorageServerName, serverID).Scan(&name); err != nil {
		return "", classifyDBError(err)
	}
	return name, nil
}

func (s *Service) loadInt64Column(ctx context.Context, query string, serverID int64) ([]int64, error) {
	rows, err := s.store.db.QueryContext(ctx, query, serverID)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	out := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, classifyDBError(err)
		}
		out = append(out, id)
	}
	return out, classifyDBError(rows.Err())
}
