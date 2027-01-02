package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"suar/internal/auth"
	"suar/internal/forensics"
	"suar/internal/maintenance"
)

// --- 9. get_storage_health ---

type serverIDOnlyArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
}

func (s *Service) execGetStorageHealth(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args serverIDOnlyArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)
	filter := auth.ScopeFilterFrom(ctx)

	var resp map[string]any
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}
		var (
			overallStatus string
			zfsCap        string
			mdadmCap      string
			smartCap      string
			zfsPools      int
			zfsDegraded   int
			mdadmArrays   int
			mdadmDegraded int
			smartDevices  int
			smartFailing  int
			smartStandby  int
			errorSummary  string
			payloadRaw    []byte
			collectedAt   time.Time
		)
		err := tx.QueryRowContext(ctx, `
			SELECT overall_status, zfs_capability, mdadm_capability, smart_capability,
			       zfs_pool_count, zfs_degraded_count, mdadm_array_count, mdadm_degraded_count,
			       smart_device_count, smart_failing_count, smart_standby_count,
			       error_summary, payload, collected_at
			FROM server_storage_snapshots
			WHERE server_id = $1`, serverID,
		).Scan(
			&overallStatus, &zfsCap, &mdadmCap, &smartCap,
			&zfsPools, &zfsDegraded, &mdadmArrays, &mdadmDegraded,
			&smartDevices, &smartFailing, &smartStandby,
			&errorSummary, &payloadRaw, &collectedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			resp = map[string]any{
				"server_id":      serverID,
				"overall_status": "unknown",
				"available":      false,
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("query storage snapshot: %w", err)
		}
		var payload map[string]any
		if len(payloadRaw) > 0 {
			_ = json.Unmarshal(payloadRaw, &payload)
		}
		resp = map[string]any{
			"server_id":            serverID,
			"available":            true,
			"overall_status":       overallStatus,
			"zfs_capability":       zfsCap,
			"mdadm_capability":     mdadmCap,
			"smart_capability":     smartCap,
			"zfs_pool_count":       zfsPools,
			"zfs_degraded_count":   zfsDegraded,
			"mdadm_array_count":    mdadmArrays,
			"mdadm_degraded_count": mdadmDegraded,
			"smart_device_count":   smartDevices,
			"smart_failing_count":  smartFailing,
			"smart_standby_count":  smartStandby,
			"error_summary":        errorSummary,
			"collected_at":         collectedAt.UTC().Format(time.RFC3339),
			"details":              payload,
		}
		return nil
	})
	if err != nil {
		return nil, &serverID, err
	}
	return resp, &serverID, nil
}

// --- 10. get_network_exposure ---

func (s *Service) execGetNetworkExposure(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args serverIDOnlyArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)
	filter := auth.ScopeFilterFrom(ctx)

	var resp map[string]any
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}
		var (
			overallStatus  string
			socketsCap     string
			fwCap          string
			fwBackend      string
			fwStatus       string
			totalListening int
			wildcardCount  int
			publicCount    int
			privateCount   int
			loopbackCount  int
			driftCount     int
			sensitiveCount int
			errorSummary   string
			payloadRaw     []byte
			collectedAt    time.Time
		)
		err := tx.QueryRowContext(ctx, `
			SELECT overall_status, sockets_capability, firewall_capability, firewall_backend, firewall_status,
			       total_listening_count, wildcard_port_count, public_port_count, private_port_count,
			       loopback_port_count, drift_port_count, sensitive_exposed_count,
			       error_summary, payload_json, collected_at
			FROM server_network_snapshots
			WHERE server_id = $1`, serverID,
		).Scan(
			&overallStatus, &socketsCap, &fwCap, &fwBackend, &fwStatus,
			&totalListening, &wildcardCount, &publicCount, &privateCount,
			&loopbackCount, &driftCount, &sensitiveCount,
			&errorSummary, &payloadRaw, &collectedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			resp = map[string]any{
				"server_id":      serverID,
				"overall_status": "unknown",
				"available":      false,
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("query network snapshot: %w", err)
		}
		var payload map[string]any
		if len(payloadRaw) > 0 {
			_ = json.Unmarshal(payloadRaw, &payload)
		}
		resp = map[string]any{
			"server_id":               serverID,
			"available":               true,
			"overall_status":          overallStatus,
			"sockets_capability":      socketsCap,
			"firewall_capability":     fwCap,
			"firewall_backend":        fwBackend,
			"firewall_status":         fwStatus,
			"total_listening_count":   totalListening,
			"wildcard_port_count":     wildcardCount,
			"public_port_count":       publicCount,
			"private_port_count":      privateCount,
			"loopback_port_count":     loopbackCount,
			"drift_port_count":        driftCount,
			"sensitive_exposed_count": sensitiveCount,
			"error_summary":           errorSummary,
			"collected_at":            collectedAt.UTC().Format(time.RFC3339),
			"details":                 payload,
		}
		return nil
	})
	if err != nil {
		return nil, &serverID, err
	}
	return resp, &serverID, nil
}

// --- 11. list_probes ---

type listProbesArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Status   string       `json:"status"`
	Limit    *int         `json:"limit"`
}

func (s *Service) execListProbes(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listProbesArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	statusFilter := strings.ToLower(strings.TrimSpace(args.Status))
	switch statusFilter {
	case "", "up", "degraded", "down", "unknown":
	default:
		return nil, fmt.Errorf("%w: invalid status filter", ErrInvalidInput)
	}
	limit := 50
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 100 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 100", ErrInvalidInput)
		}
		limit = *args.Limit
	}
	filter := auth.ScopeFilterFrom(ctx)
	var filterServerID int64
	if args.ServerID != nil {
		filterServerID = int64(*args.ServerID)
	}

	items := make([]map[string]any, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if filterServerID > 0 {
			if err := checkServerAccessTx(ctx, tx, filter, filterServerID); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT id, name, probe_type, target, server_id, group_id, enabled,
			       last_status, last_checked_at, last_latency_ms, last_http_status,
			       last_tls_not_after, last_error_code, last_error_message
			FROM endpoint_probes
			ORDER BY LOWER(name) ASC, id ASC`)
		if err != nil {
			return fmt.Errorf("query endpoint probes: %w", err)
		}
		defer rows.Close()

		type probeRow struct {
			id              int64
			name            string
			probeType       string
			target          string
			serverID        sql.NullInt64
			groupID         sql.NullInt64
			enabled         bool
			lastStatus      string
			lastCheckedAt   sql.NullTime
			lastLatencyMS   sql.NullInt64
			lastHTTPStatus  sql.NullInt64
			lastTLSNotAfter sql.NullTime
			lastErrorCode   string
			lastErrorMsg    string
		}
		var rawRows []probeRow
		for rows.Next() {
			var p probeRow
			if err := rows.Scan(
				&p.id, &p.name, &p.probeType, &p.target, &p.serverID, &p.groupID, &p.enabled,
				&p.lastStatus, &p.lastCheckedAt, &p.lastLatencyMS, &p.lastHTTPStatus,
				&p.lastTLSNotAfter, &p.lastErrorCode, &p.lastErrorMsg,
			); err != nil {
				return err
			}
			rawRows = append(rawRows, p)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		for _, p := range rawRows {
			if len(items) >= limit {
				break
			}
			if statusFilter != "" && p.lastStatus != statusFilter {
				continue
			}
			if filterServerID > 0 && (!p.serverID.Valid || p.serverID.Int64 != filterServerID) {
				continue
			}
			if !filter.Unrestricted {
				if p.serverID.Valid {
					if err := checkServerAccessTx(ctx, tx, filter, p.serverID.Int64); err != nil {
						continue
					}
				} else if p.groupID.Valid {
					if !filter.HasGroup(p.groupID.Int64) {
						continue
					}
				} else {
					// Unattached global probes are visible only to unrestricted callers.
					continue
				}
			}
			item := map[string]any{
				"id":                 p.id,
				"name":               p.name,
				"probe_type":         p.probeType,
				"target":             p.target,
				"server_id":          nullInt64Ptr(p.serverID),
				"group_id":           nullInt64Ptr(p.groupID),
				"enabled":            p.enabled,
				"last_status":        p.lastStatus,
				"last_checked_at":    nullTimePtr(p.lastCheckedAt),
				"last_latency_ms":    nullInt64Ptr(p.lastLatencyMS),
				"last_http_status":   nullInt64Ptr(p.lastHTTPStatus),
				"last_tls_not_after": nullTimePtr(p.lastTLSNotAfter),
				"last_error_code":    p.lastErrorCode,
				"last_error_message": p.lastErrorMsg,
			}
			items = append(items, item)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"probes":         items,
		"total_returned": len(items),
	}, nil
}

// --- 12. get_watchlist ---

func (s *Service) execGetWatchlist(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args serverIDOnlyArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)
	filter := auth.ScopeFilterFrom(ctx)

	items := make([]map[string]any, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT runtime, unit_name, status, detail, checked_at, changed_at
			FROM server_service_statuses
			WHERE server_id = $1
			ORDER BY runtime ASC, unit_name ASC`, serverID)
		if err != nil {
			return fmt.Errorf("query watchlist statuses: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var runtimeName, unitName, status, detail string
			var checkedAt, changedAt time.Time
			if err := rows.Scan(&runtimeName, &unitName, &status, &detail, &checkedAt, &changedAt); err != nil {
				return err
			}
			items = append(items, map[string]any{
				"runtime":    runtimeName,
				"unit_name":  unitName,
				"status":     status,
				"detail":     detail,
				"checked_at": checkedAt.UTC().Format(time.RFC3339),
				"changed_at": changedAt.UTC().Format(time.RFC3339),
			})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, &serverID, err
	}
	return map[string]any{
		"server_id":      serverID,
		"items":          items,
		"total_returned": len(items),
	}, &serverID, nil
}

// --- 13. get_uptime_sla ---

type getUptimeSLAArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Days     *int         `json:"days"`
}

func (s *Service) execGetUptimeSLA(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args getUptimeSLAArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	days := 30
	if args.Days != nil {
		if *args.Days < 1 || *args.Days > 90 {
			return nil, nil, fmt.Errorf("%w: days must be between 1 and 90", ErrInvalidInput)
		}
		days = *args.Days
	}
	serverID := int64(*args.ServerID)
	filter := auth.ScopeFilterFrom(ctx)

	var maxInodePct *float64
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}
		var inodeVal sql.NullFloat64
		if err := tx.QueryRowContext(ctx, `
			SELECT max_inode_percent
			FROM server_monitoring_snapshots
			WHERE server_id = $1`, serverID,
		).Scan(&inodeVal); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if inodeVal.Valid {
			v := inodeVal.Float64
			maxInodePct = &v
		}
		return nil
	})
	if err != nil {
		return nil, &serverID, err
	}

	if s.uptime != nil {
		summary, err := s.uptime.GetServerUptime(ctx, serverID, days, 20)
		if err != nil {
			return nil, &serverID, err
		}
		return map[string]any{
			"server_id":              serverID,
			"max_inode_used_percent": maxInodePct,
			"uptime":                 summary,
		}, &serverID, nil
	}

	return map[string]any{
		"server_id":              serverID,
		"max_inode_used_percent": maxInodePct,
		"uptime":                 nil,
	}, &serverID, nil
}

// --- 14. list_alerts_and_incidents ---

type listAlertsArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Limit    *int         `json:"limit"`
}

func (s *Service) execListAlertsAndIncidents(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listAlertsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	limit := 25
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 100 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 100", ErrInvalidInput)
		}
		limit = *args.Limit
	}
	filter := auth.ScopeFilterFrom(ctx)
	var filterServerID int64
	if args.ServerID != nil {
		filterServerID = int64(*args.ServerID)
	}

	firing := make([]map[string]any, 0)
	events := make([]map[string]any, 0)
	notifications := make([]map[string]any, 0)

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if filterServerID > 0 {
			if err := checkServerAccessTx(ctx, tx, filter, filterServerID); err != nil {
				return err
			}
		}

		// 1. Firing alert states
		fRows, err := tx.QueryContext(ctx, `
			SELECT st.rule_id, r.name, r.severity, st.server_id, s.name, st.status,
			       st.summary, st.fired_at, st.acknowledged_at
			FROM alert_states st
			JOIN alert_rules r ON r.id = st.rule_id
			JOIN servers s ON s.id = st.server_id
			WHERE st.status = 'firing'
			ORDER BY st.fired_at DESC NULLS LAST, st.rule_id ASC
			LIMIT 200`)
		if err != nil {
			return fmt.Errorf("query firing alerts: %w", err)
		}
		defer fRows.Close()
		type fireRow struct {
			ruleID   int64
			ruleName string
			severity string
			serverID int64
			srvName  string
			status   string
			summary  string
			firedAt  sql.NullTime
			ackAt    sql.NullTime
		}
		var rawFire []fireRow
		for fRows.Next() {
			var f fireRow
			if err := fRows.Scan(&f.ruleID, &f.ruleName, &f.severity, &f.serverID, &f.srvName, &f.status, &f.summary, &f.firedAt, &f.ackAt); err != nil {
				return err
			}
			rawFire = append(rawFire, f)
		}
		if err := fRows.Err(); err != nil {
			return err
		}
		for _, f := range rawFire {
			if len(firing) >= limit {
				break
			}
			if filterServerID > 0 && f.serverID != filterServerID {
				continue
			}
			if !filter.Unrestricted {
				if err := checkServerAccessTx(ctx, tx, filter, f.serverID); err != nil {
					continue
				}
			}
			firing = append(firing, map[string]any{
				"rule_id":         f.ruleID,
				"rule_name":       f.ruleName,
				"severity":        f.severity,
				"server_id":       f.serverID,
				"server_name":     f.srvName,
				"status":          f.status,
				"summary":         f.summary,
				"fired_at":        nullTimePtr(f.firedAt),
				"acknowledged_at": nullTimePtr(f.ackAt),
			})
		}

		// 2. Recorded alert_events (incidents)
		eRows, err := tx.QueryContext(ctx, `
			SELECT id, rule_id, rule_name, condition, severity, server_id, server_name, summary, fired_at, resolved_at
			FROM alert_events
			ORDER BY fired_at DESC, id DESC
			LIMIT 200`)
		if err != nil {
			return fmt.Errorf("query alert events: %w", err)
		}
		defer eRows.Close()
		type evRow struct {
			id         int64
			ruleID     sql.NullInt64
			ruleName   string
			condition  string
			severity   string
			serverID   int64
			serverName string
			summary    string
			firedAt    time.Time
			resolvedAt sql.NullTime
		}
		var rawEv []evRow
		for eRows.Next() {
			var e evRow
			if err := eRows.Scan(&e.id, &e.ruleID, &e.ruleName, &e.condition, &e.severity, &e.serverID, &e.serverName, &e.summary, &e.firedAt, &e.resolvedAt); err != nil {
				return err
			}
			rawEv = append(rawEv, e)
		}
		if err := eRows.Err(); err != nil {
			return err
		}
		for _, e := range rawEv {
			if len(events) >= limit {
				break
			}
			if filterServerID > 0 && e.serverID != filterServerID {
				continue
			}
			if !filter.Unrestricted {
				if err := checkServerAccessTx(ctx, tx, filter, e.serverID); err != nil {
					continue
				}
			}
			events = append(events, map[string]any{
				"id":          e.id,
				"rule_id":     nullInt64Ptr(e.ruleID),
				"rule_name":   e.ruleName,
				"condition":   e.condition,
				"severity":    e.severity,
				"server_id":   e.serverID,
				"server_name": e.serverName,
				"summary":     e.summary,
				"fired_at":    e.firedAt.UTC().Format(time.RFC3339),
				"resolved_at": nullTimePtr(e.resolvedAt),
			})
		}

		// 3. Recent in-app notifications (scoped)
		nRows, err := tx.QueryContext(ctx, `
			SELECT id, kind, severity, title, body, server_id, created_at
			FROM in_app_notifications
			ORDER BY created_at DESC, id DESC
			LIMIT 100`)
		if err != nil {
			return fmt.Errorf("query notifications: %w", err)
		}
		defer nRows.Close()
		type notifRow struct {
			id        int64
			kind      string
			severity  string
			title     string
			body      string
			serverID  sql.NullInt64
			createdAt time.Time
		}
		var rawNotifs []notifRow
		for nRows.Next() {
			var n notifRow
			if err := nRows.Scan(&n.id, &n.kind, &n.severity, &n.title, &n.body, &n.serverID, &n.createdAt); err != nil {
				return err
			}
			rawNotifs = append(rawNotifs, n)
		}
		if err := nRows.Err(); err != nil {
			return err
		}
		for _, n := range rawNotifs {
			if len(notifications) >= limit {
				break
			}
			if filterServerID > 0 && (!n.serverID.Valid || n.serverID.Int64 != filterServerID) {
				continue
			}
			if !filter.Unrestricted {
				if !n.serverID.Valid {
					continue
				}
				if err := checkServerAccessTx(ctx, tx, filter, n.serverID.Int64); err != nil {
					continue
				}
			}
			notifications = append(notifications, map[string]any{
				"id":         n.id,
				"kind":       n.kind,
				"severity":   n.severity,
				"title":      n.title,
				"body":       n.body,
				"server_id":  nullInt64Ptr(n.serverID),
				"created_at": n.createdAt.UTC().Format(time.RFC3339),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"firing_alerts": firing,
		"incidents":     events,
		"notifications": notifications,
	}, nil
}

// --- 15. list_maintenance_windows ---

type listMaintenanceArgs struct {
	ActiveOnly bool `json:"active_only"`
}

func (s *Service) execListMaintenanceWindows(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listMaintenanceArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if s.maintenance == nil {
		return map[string]any{"windows": []maintenance.WindowView{}, "total_returned": 0}, nil
	}
	all, err := s.maintenance.List(ctx)
	if err != nil {
		return nil, err
	}
	filter := auth.ScopeFilterFrom(ctx)
	out := make([]maintenance.WindowView, 0, len(all))
	for _, w := range all {
		if args.ActiveOnly && w.Status != maintenance.StatusActive {
			continue
		}
		if !s.canAccessMaintenanceTarget(ctx, filter, w.TargetType, w.TargetID) {
			continue
		}
		out = append(out, w)
	}
	return map[string]any{
		"windows":        out,
		"total_returned": len(out),
	}, nil
}

func (s *Service) canAccessMaintenanceTarget(ctx context.Context, filter auth.AccessScopeFilter, targetType string, targetID *int64) bool {
	if filter.Unrestricted {
		return true
	}
	if filter.IsEmpty() {
		return false
	}
	switch targetType {
	case maintenance.TargetTypeAll:
		return false
	case maintenance.TargetTypeGroup:
		return targetID != nil && filter.HasGroup(*targetID)
	case maintenance.TargetTypeTag:
		return targetID != nil && filter.HasTag(*targetID)
	case maintenance.TargetTypeServer:
		if targetID == nil || *targetID <= 0 {
			return false
		}
		err := s.withReadTx(ctx, func(tx *sql.Tx) error {
			return checkServerAccessTx(ctx, tx, filter, *targetID)
		})
		return err == nil
	default:
		return false
	}
}

// --- 16. get_incident_forensics ---

type eventIDArgs struct {
	EventID int64 `json:"event_id"`
}

func (s *Service) execGetIncidentForensics(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args eventIDArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.EventID <= 0 {
		return nil, nil, fmt.Errorf("%w: event_id must be a positive integer", ErrInvalidInput)
	}
	if s.forensics == nil {
		return nil, nil, ErrNotFound
	}
	ev, err := s.forensics.GetEvent(ctx, args.EventID)
	if errors.Is(err, forensics.ErrNotFound) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	filter := auth.ScopeFilterFrom(ctx)
	if err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		return checkServerAccessTx(ctx, tx, filter, ev.ServerID)
	}); err != nil {
		if !filter.Unrestricted {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}

	var snapPtr *forensics.Snapshot
	if snap, err := s.forensics.GetSnapshotByEventID(ctx, ev.ID); err == nil {
		snapPtr = &snap
	} else if !errors.Is(err, forensics.ErrNotFound) {
		return nil, &ev.ServerID, err
	}

	var pmPtr *forensics.Postmortem
	if pm, err := s.forensics.GetPostmortemByEventID(ctx, ev.ID); err == nil {
		pmPtr = &pm
	} else if !errors.Is(err, forensics.ErrNotFound) {
		return nil, &ev.ServerID, err
	}

	return map[string]any{
		"event":      ev,
		"snapshot":   snapPtr,
		"postmortem": pmPtr,
	}, &ev.ServerID, nil
}

// --- 17. list_runbooks ---

type listRunbooksArgs struct {
	MCPAllowedOnly bool `json:"mcp_allowed_only"`
}

func (s *Service) execListRunbooks(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listRunbooksArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	filter := auth.ScopeFilterFrom(ctx)
	items := make([]map[string]any, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, name, description, interpreter, timeout_seconds, max_concurrency,
			       default_scope_type, default_scope_id, mcp_allowed, created_at, updated_at
			FROM runbooks
			ORDER BY LOWER(name) ASC, id ASC`)
		if err != nil {
			return fmt.Errorf("query runbooks: %w", err)
		}
		defer rows.Close()
		type rbRow struct {
			id               int64
			name             string
			description      string
			interpreter      string
			timeoutSeconds   int
			maxConcurrency   int
			defaultScopeType string
			defaultScopeID   sql.NullInt64
			mcpAllowed       bool
			createdAt        time.Time
			updatedAt        time.Time
		}
		var all []rbRow
		for rows.Next() {
			var r rbRow
			if err := rows.Scan(
				&r.id, &r.name, &r.description, &r.interpreter, &r.timeoutSeconds, &r.maxConcurrency,
				&r.defaultScopeType, &r.defaultScopeID, &r.mcpAllowed, &r.createdAt, &r.updatedAt,
			); err != nil {
				return err
			}
			all = append(all, r)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		for _, r := range all {
			if args.MCPAllowedOnly && !r.mcpAllowed {
				continue
			}
			if !filter.Unrestricted {
				if filter.IsEmpty() {
					continue
				}
				switch r.defaultScopeType {
				case "group":
					if !r.defaultScopeID.Valid || !slices.Contains(filter.GroupIDs, r.defaultScopeID.Int64) {
						continue
					}
				case "tag":
					if !r.defaultScopeID.Valid || !slices.Contains(filter.TagIDs, r.defaultScopeID.Int64) {
						continue
					}
				case "server":
					if !r.defaultScopeID.Valid {
						continue
					}
					if err := checkServerAccessTx(ctx, tx, filter, r.defaultScopeID.Int64); err != nil {
						continue
					}
				case "all":
					continue
				default:
					continue
				}
			}
			items = append(items, map[string]any{
				"id":                 r.id,
				"name":               r.name,
				"description":        r.description,
				"interpreter":        r.interpreter,
				"timeout_seconds":    r.timeoutSeconds,
				"max_concurrency":    r.maxConcurrency,
				"default_scope_type": r.defaultScopeType,
				"default_scope_id":   nullInt64Ptr(r.defaultScopeID),
				"mcp_allowed":        r.mcpAllowed,
				"created_at":         r.createdAt.UTC().Format(time.RFC3339),
				"updated_at":         r.updatedAt.UTC().Format(time.RFC3339),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"runbooks":       items,
		"total_returned": len(items),
	}, nil
}

// --- 18. list_runbook_executions ---

type listRunbookExecsArgs struct {
	RunbookID *int64 `json:"runbook_id"`
	Limit     *int   `json:"limit"`
}

func (s *Service) execListRunbookExecutions(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listRunbookExecsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	limit := 20
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 50 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 50", ErrInvalidInput)
		}
		limit = *args.Limit
	}
	if args.RunbookID != nil && *args.RunbookID <= 0 {
		return nil, fmt.Errorf("%w: runbook_id must be positive", ErrInvalidInput)
	}
	filter := auth.ScopeFilterFrom(ctx)
	runs := make([]map[string]any, 0)
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		if args.RunbookID != nil {
			rows, err = tx.QueryContext(ctx, `
				SELECT id, runbook_id, runbook_name, scope_type, scope_id, status,
				       target_count, succeeded_count, failed_count, canceled_count,
				       trigger_type, triggered_by_username, started_at, finished_at
				FROM runbook_runs
				WHERE runbook_id = $1
				ORDER BY started_at DESC, id DESC
				LIMIT 100`, *args.RunbookID)
		} else {
			rows, err = tx.QueryContext(ctx, `
				SELECT id, runbook_id, runbook_name, scope_type, scope_id, status,
				       target_count, succeeded_count, failed_count, canceled_count,
				       trigger_type, triggered_by_username, started_at, finished_at
				FROM runbook_runs
				ORDER BY started_at DESC, id DESC
				LIMIT 100`)
		}
		if err != nil {
			return fmt.Errorf("query runbook executions: %w", err)
		}
		defer rows.Close()
		type runRow struct {
			id             int64
			runbookID      sql.NullInt64
			runbookName    string
			scopeType      string
			scopeID        sql.NullInt64
			status         string
			targetCount    int
			succeededCount int
			failedCount    int
			canceledCount  int
			triggerType    string
			triggeredBy    string
			startedAt      time.Time
			finishedAt     sql.NullTime
		}
		var rawRuns []runRow
		for rows.Next() {
			var r runRow
			if err := rows.Scan(
				&r.id, &r.runbookID, &r.runbookName, &r.scopeType, &r.scopeID, &r.status,
				&r.targetCount, &r.succeededCount, &r.failedCount, &r.canceledCount,
				&r.triggerType, &r.triggeredBy, &r.startedAt, &r.finishedAt,
			); err != nil {
				return err
			}
			rawRuns = append(rawRuns, r)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// Preload target scope accessibility for any custom-scoped runs in one query.
		customAccessible := map[int64]bool{}
		if !filter.Unrestricted && !filter.IsEmpty() {
			var customRunIDs []int64
			for _, r := range rawRuns {
				if r.scopeType == "custom" {
					customRunIDs = append(customRunIDs, r.id)
				}
			}
			if len(customRunIDs) > 0 {
				gIDs := filter.GroupIDs
				if gIDs == nil {
					gIDs = []int64{}
				}
				tIDs := filter.TagIDs
				if tIDs == nil {
					tIDs = []int64{}
				}
				tRows, err := tx.QueryContext(ctx, `
					SELECT
						t.run_id,
						COUNT(*),
						COUNT(*) FILTER (
							WHERE srv.id IS NOT NULL AND (
								EXISTS (SELECT 1 FROM server_group_members sgm WHERE sgm.server_id = srv.id AND sgm.group_id = ANY($2))
								OR EXISTS (SELECT 1 FROM server_tag_members stm WHERE stm.server_id = srv.id AND stm.tag_id = ANY($3))
							)
						)
					FROM runbook_run_targets t
					LEFT JOIN servers srv ON srv.id = t.server_id
					WHERE t.run_id = ANY($1)
					GROUP BY t.run_id`, customRunIDs, gIDs, tIDs)
				if err != nil {
					return fmt.Errorf("check custom runbook execution scope: %w", err)
				}
				defer tRows.Close()
				for tRows.Next() {
					var runID int64
					var totalTargets, allowedTargets int
					if err := tRows.Scan(&runID, &totalTargets, &allowedTargets); err != nil {
						return err
					}
					if totalTargets > 0 && allowedTargets == totalTargets {
						customAccessible[runID] = true
					}
				}
				if err := tRows.Err(); err != nil {
					return err
				}
			}
		}

		for _, r := range rawRuns {
			if !filter.Unrestricted {
				if filter.IsEmpty() {
					continue
				}
				switch r.scopeType {
				case "group":
					if !r.scopeID.Valid || !filter.HasGroup(r.scopeID.Int64) {
						continue
					}
				case "tag":
					if !r.scopeID.Valid || !filter.HasTag(r.scopeID.Int64) {
						continue
					}
				case "server":
					if !r.scopeID.Valid {
						continue
					}
					if err := checkServerAccessTx(ctx, tx, filter, r.scopeID.Int64); err != nil {
						continue
					}
				case "custom":
					if !customAccessible[r.id] {
						continue
					}
				case "all":
					continue
				default:
					continue
				}
			}
			runs = append(runs, map[string]any{
				"id":                    r.id,
				"runbook_id":            nullInt64Ptr(r.runbookID),
				"runbook_name":          r.runbookName,
				"scope_type":            r.scopeType,
				"scope_id":              nullInt64Ptr(r.scopeID),
				"status":                r.status,
				"target_count":          r.targetCount,
				"succeeded_count":       r.succeededCount,
				"failed_count":          r.failedCount,
				"canceled_count":        r.canceledCount,
				"trigger_type":          r.triggerType,
				"triggered_by_username": r.triggeredBy,
				"started_at":            r.startedAt.UTC().Format(time.RFC3339),
				"finished_at":           nullTimePtr(r.finishedAt),
			})
			if len(runs) >= limit {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"executions":     runs,
		"total_returned": len(runs),
	}, nil
}

func nullTimePtr(nt sql.NullTime) *string {
	if !nt.Valid {
		return nil
	}
	s := nt.Time.UTC().Format(time.RFC3339)
	return &s
}
