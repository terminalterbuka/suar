package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
)

// ToolCallOutcome describes a completed or failed/denied MCP tool call.
type ToolCallOutcome struct {
	Result any
}

// AvailableToolsForToken returns the tools exposed to an authenticated MCP token.
func (s *Service) AvailableToolsForToken(authTok AuthenticatedToken) []ToolDefinition {
	return FilterAvailableTools(authTok.Identity.Role, s.disabledTools, authTok.Token.Scopes, authTok.Token.AllowedTools)
}

// CallTool validates permissions and strict arguments, executes one read-only
// PostgreSQL tool, and records a fail-closed audit log entry with source="mcp".
func (s *Service) CallTool(ctx context.Context, authTok AuthenticatedToken, toolName string, rawArgs json.RawMessage, remoteIP string) (any, error) {
	if !s.enabled {
		return nil, ErrMCPDisabled
	}
	cleanTool := strings.ToLower(strings.TrimSpace(toolName))
	if cleanTool == "" {
		return nil, fmt.Errorf("%w: tool name is required", ErrInvalidInput)
	}

	def, ok := LookupTool(cleanTool)
	if !ok {
		return nil, fmt.Errorf("%w: unknown tool %q", ErrInvalidInput, toolName)
	}

	var serverIDForAudit *int64
	if sid := extractServerIDHint(rawArgs); sid != nil {
		serverIDForAudit = sid
	}

	recordAudit := func(outcome string, extra map[string]any) error {
		meta := map[string]any{
			"mcp_token_id":     authTok.Token.ID,
			"mcp_token_prefix": authTok.Token.TokenPrefix,
			"tool":             def.Name,
		}
		if serverIDForAudit != nil {
			meta["server_id"] = *serverIDForAudit
		}
		if remoteIP != "" {
			meta["remote_ip"] = remoteIP
		}
		for k, v := range extra {
			meta[k] = v
		}
		return s.runTx(ctx, func(tx *sql.Tx) error {
			return s.writeAuditTx(ctx, tx, authTok.Identity.ID, audit.ActionMCPToolCall, serverIDForAudit, outcome, audit.SourceMCP, meta)
		})
	}

	// Verify global disable, RBAC permission, granular token scope, and optional tool allowlist.
	if _, disabled := s.disabledTools[def.Name]; disabled {
		if auditErr := recordAudit(audit.OutcomeDenied, map[string]any{"reason": "tool_disabled"}); auditErr != nil {
			return nil, auditErr
		}
		return nil, fmt.Errorf("%w: tool %q is disabled", ErrForbidden, def.Name)
	}
	if !authz.HasPermission(authTok.Identity.Role, def.RequiredPermission) {
		if auditErr := recordAudit(audit.OutcomeDenied, map[string]any{"reason": "insufficient_permissions"}); auditErr != nil {
			return nil, auditErr
		}
		return nil, fmt.Errorf("%w: insufficient permissions for %q", ErrForbidden, def.Name)
	}
	if !TokenHasScope(authTok.Token.Scopes, def.RequiredScope) {
		if auditErr := recordAudit(audit.OutcomeDenied, map[string]any{
			"reason":         "missing_scope",
			"required_scope": def.RequiredScope,
		}); auditErr != nil {
			return nil, auditErr
		}
		return nil, fmt.Errorf("%w: missing required scope %q for tool %q", ErrForbidden, def.RequiredScope, def.Name)
	}
	if len(authTok.Token.AllowedTools) > 0 && !containsTool(authTok.Token.AllowedTools, def.Name) {
		if auditErr := recordAudit(audit.OutcomeDenied, map[string]any{"reason": "token_scope_denied"}); auditErr != nil {
			return nil, auditErr
		}
		return nil, fmt.Errorf("%w: tool %q not permitted for this token", ErrForbidden, def.Name)
	}

	scopedCtx := auth.WithScopeFilter(ctx, authTok.Identity.ScopeFilter())

	if def.Name != "get_approval_status" {
		if queuedRes, handled, guardErr := s.evaluateAndEnforceGuardrail(scopedCtx, authTok, def, rawArgs, remoteIP, recordAudit); handled {
			return queuedRes, guardErr
		}
	}

	result, serverIDUsed, execErr := s.executeTool(scopedCtx, authTok, def.Name, rawArgs)
	if serverIDUsed != nil {
		serverIDForAudit = serverIDUsed
	}

	if execErr != nil {
		outcome := audit.OutcomeFailed
		if errors.Is(execErr, ErrForbidden) {
			outcome = audit.OutcomeDenied
		}
		if auditErr := recordAudit(outcome, map[string]any{"reason": classifyAuditReason(execErr)}); auditErr != nil {
			return nil, auditErr
		}
		return nil, execErr
	}

	if auditErr := recordAudit(audit.OutcomeSuccess, nil); auditErr != nil {
		return nil, auditErr
	}
	return result, nil
}

func containsTool(list []string, name string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), name) {
			return true
		}
	}
	return false
}

func classifyAuditReason(err error) string {
	switch {
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrInvalidInput):
		return "invalid_input"
	default:
		return "internal_error"
	}
}

func extractServerIDHint(raw json.RawMessage) *int64 {
	if len(bytesTrimSpace(raw)) == 0 {
		return nil
	}
	var probe struct {
		ServerID *ServerIDArg `json:"server_id"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil || probe.ServerID == nil {
		return nil
	}
	v := int64(*probe.ServerID)
	if v <= 0 {
		return nil
	}
	return &v
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func (s *Service) executeTool(ctx context.Context, authTok AuthenticatedToken, name string, rawArgs json.RawMessage) (any, *int64, error) {
	switch name {
	case "list_servers":
		res, err := s.execListServers(ctx, rawArgs)
		return res, nil, err
	case "get_server_overview":
		return s.execGetServerOverview(ctx, rawArgs)
	case "get_server_metrics_history":
		return s.execGetServerMetricsHistory(ctx, rawArgs)
	case "get_power_telemetry":
		return s.execGetPowerTelemetry(ctx, rawArgs)
	case "get_os_updates":
		return s.execGetOSUpdates(ctx, rawArgs)
	case "list_tls_certificates":
		res, err := s.execListTLSCertificates(ctx, rawArgs)
		return res, nil, err
	case "list_audit_events":
		res, err := s.execListAuditEvents(ctx, authTok, rawArgs)
		return res, nil, err
	case "get_server_triage_summary":
		res, err := s.execGetServerTriageSummary(ctx, authTok, rawArgs)
		return res, nil, err
	case "get_storage_health":
		return s.execGetStorageHealth(ctx, rawArgs)
	case "get_network_exposure":
		return s.execGetNetworkExposure(ctx, rawArgs)
	case "list_probes":
		res, err := s.execListProbes(ctx, rawArgs)
		return res, nil, err
	case "get_watchlist":
		return s.execGetWatchlist(ctx, rawArgs)
	case "get_uptime_sla":
		return s.execGetUptimeSLA(ctx, rawArgs)
	case "list_alerts_and_incidents":
		res, err := s.execListAlertsAndIncidents(ctx, rawArgs)
		return res, nil, err
	case "list_maintenance_windows":
		res, err := s.execListMaintenanceWindows(ctx, rawArgs)
		return res, nil, err
	case "get_incident_forensics":
		return s.execGetIncidentForensics(ctx, rawArgs)
	case "list_runbooks":
		res, err := s.execListRunbooks(ctx, rawArgs)
		return res, nil, err
	case "list_runbook_executions":
		res, err := s.execListRunbookExecutions(ctx, rawArgs)
		return res, nil, err
	case "get_runtime_logs":
		return s.execGetRuntimeLogs(ctx, authTok, rawArgs)
	case "run_server_triage":
		return s.execRunServerTriage(ctx, authTok, rawArgs)
	case "snooze_alert":
		return s.execSnoozeAlert(ctx, authTok, rawArgs)
	case "unsnooze_alert":
		return s.execUnsnoozeAlert(ctx, authTok, rawArgs)
	case "update_incident_postmortem":
		return s.execUpdateIncidentPostmortem(ctx, authTok, rawArgs)
	case "create_maintenance_window":
		res, err := s.execCreateMaintenanceWindow(ctx, authTok, rawArgs)
		return res, nil, err
	case "update_maintenance_window":
		res, err := s.execUpdateMaintenanceWindow(ctx, authTok, rawArgs)
		return res, nil, err
	case "delete_maintenance_window":
		res, err := s.execDeleteMaintenanceWindow(ctx, authTok, rawArgs)
		return res, nil, err
	case "execute_runbook":
		res, err := s.execExecuteRunbook(ctx, authTok, rawArgs)
		return res, nil, err
	case "get_approval_status":
		res, err := s.execGetApprovalStatus(ctx, authTok, rawArgs)
		return res, nil, err
	default:
		return nil, nil, fmt.Errorf("%w: unknown tool %q", ErrInvalidInput, name)
	}
}

// --- 1. list_servers ---

type listServersArgs struct {
	Group  string `json:"group"`
	Status string `json:"status"`
	Limit  *int   `json:"limit"`
}

type mcpServerSummaryItem struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	Hostname          string   `json:"hostname"`
	Port              int      `json:"port"`
	Status            string   `json:"status"`
	OperationalStatus string   `json:"operational_status"`
	OS                *string  `json:"os"`
	Architecture      *string  `json:"architecture"`
	Groups            []string `json:"groups"`
	Tags              []string `json:"tags"`
	CPUPercent        *float64 `json:"cpu_percent"`
	MemoryUsedPercent *float64 `json:"memory_used_percent"`
	DiskUsedPercent   *float64 `json:"disk_used_percent"`
	PowerWatts        *float64 `json:"power_watts"`
	PowerSource       *string  `json:"power_source"`
	CheckedAt         *string  `json:"checked_at"`
}

func (s *Service) execListServers(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listServersArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	groupFilter, err := validateSafeFilterString("group", args.Group)
	if err != nil {
		return nil, err
	}
	statusFilter := strings.ToLower(strings.TrimSpace(args.Status))
	switch statusFilter {
	case "", "online", "degraded", "offline", "unknown":
	default:
		return nil, fmt.Errorf("%w: status must be one of online, degraded, offline, unknown", ErrInvalidInput)
	}
	limit := 50
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 100 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 100", ErrInvalidInput)
		}
		limit = *args.Limit
	}

	filter := auth.ScopeFilterFrom(ctx)
	var items []mcpServerSummaryItem
	summary := map[string]int{"online": 0, "degraded": 0, "offline": 0, "unknown": 0}

	err = s.withReadTx(ctx, func(tx *sql.Tx) error {
		clauses := make([]string, 0, 3)
		qArgs := make([]any, 0, 5)
		idx := 1

		if !filter.Unrestricted {
			clause, scopeArgs, nextIdx := auth.SQLServerScopeClause("s", filter, idx)
			if clause != "" {
				clauses = append(clauses, clause)
				qArgs = append(qArgs, scopeArgs...)
				idx = nextIdx
			}
		}
		if groupFilter != "" {
			clauses = append(clauses, fmt.Sprintf(`EXISTS (
				SELECT 1 FROM server_group_members sgm
				JOIN server_groups sg ON sg.id = sgm.group_id
				WHERE sgm.server_id = s.id AND (LOWER(sg.name) = LOWER($%d) OR CAST(sg.id AS TEXT) = $%d)
			)`, idx, idx))
			qArgs = append(qArgs, groupFilter)
			idx++
		}
		if statusFilter != "" {
			clauses = append(clauses, fmt.Sprintf(`COALESCE(m.operational_status, 'unknown') = $%d`, idx))
			qArgs = append(qArgs, statusFilter)
			idx++
		}

		whereSQL := ""
		if len(clauses) > 0 {
			whereSQL = " WHERE " + strings.Join(clauses, " AND ")
		}

		qArgs = append(qArgs, limit)
		query := fmt.Sprintf(`
			SELECT s.id, s.name, s.hostname, s.port, s.status,
				COALESCE(m.operational_status, 'unknown') AS operational_status,
				COALESCE(NULLIF(m.os_name, ''), NULLIF(s.os, '')),
				COALESCE(NULLIF(m.architecture, ''), NULLIF(s.architecture, '')),
				m.cpu_percent, m.memory_used_percent, m.disk_data,
				m.power_watts, m.power_source, m.checked_at
			FROM servers s
			LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
			%s
			ORDER BY LOWER(s.name) ASC, s.id ASC
			LIMIT $%d`, whereSQL, idx)

		rows, err := tx.QueryContext(ctx, query, qArgs...)
		if err != nil {
			return fmt.Errorf("list servers: %w", err)
		}
		defer rows.Close()

		items = make([]mcpServerSummaryItem, 0)
		ids := make([]int64, 0)
		for rows.Next() {
			var it mcpServerSummaryItem
			var osName, arch, diskData, pwrSrc sql.NullString
			var cpu, mem, pwrWatts sql.NullFloat64
			var checkedAt sql.NullTime
			if err := rows.Scan(
				&it.ID, &it.Name, &it.Hostname, &it.Port, &it.Status, &it.OperationalStatus,
				&osName, &arch, &cpu, &mem, &diskData, &pwrWatts, &pwrSrc, &checkedAt,
			); err != nil {
				return err
			}
			it.OS = nullStrPtr(osName)
			it.Architecture = nullStrPtr(arch)
			it.CPUPercent = nullFloat64Ptr(cpu)
			it.MemoryUsedPercent = nullFloat64Ptr(mem)
			it.DiskUsedPercent = extractDiskUsedPercent(diskData)
			it.PowerWatts = nullFloat64Ptr(pwrWatts)
			it.PowerSource = nullStrPtr(pwrSrc)
			it.CheckedAt = nullTimeISO(checkedAt)
			it.Groups = []string{}
			it.Tags = []string{}
			summary[it.OperationalStatus]++
			ids = append(ids, it.ID)
			items = append(items, it)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		groupsMap, tagsMap, err := loadServerGroupsTagsTx(ctx, tx, ids)
		if err != nil {
			return err
		}
		for i := range items {
			if g := groupsMap[items[i].ID]; len(g) > 0 {
				items[i].Groups = g
			}
			if t := tagsMap[items[i].ID]; len(t) > 0 {
				items[i].Tags = t
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"servers":        items,
		"total_returned": len(items),
		"summary":        summary,
	}, nil
}

// --- 2. get_server_overview ---

type serverOverviewArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
}

func (s *Service) execGetServerOverview(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args serverOverviewArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)
	filter := auth.ScopeFilterFrom(ctx)
	now := s.clock()

	var payload map[string]any
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}

		var name, hostname, username, authMethod, hostKeyStatus, status, powerMode string
		var port int
		var jumpHostID sql.NullInt64
		var jumpHostName, osCol, kernelCol, archCol, remoteHostCol sql.NullString
		var idleWatts, maxWatts sql.NullFloat64
		var lastTestedAt sql.NullTime
		var createdAt, updatedAt time.Time

		var snapOpStatus, snapOS, snapKernel, snapArch, snapRemote, snapDisk, snapPkgMgr, snapPwrSrc, snapErrCode sql.NullString
		var snapCheckedAt, snapLastSuccess, snapNetSampledAt sql.NullTime
		var snapLatency, snapUptime, snapPending, snapSecurity sql.NullInt64
		var snapCPU, snapMem, snapLoad1, snapPwrWatts sql.NullFloat64
		var snapCPUUser, snapCPUSystem, snapCPUIowait, snapCPUIRQ, snapCPUOther, snapCPUIdle sql.NullFloat64
		var snapLoad5, snapLoad15, snapNetRXBps, snapNetTXBps sql.NullFloat64
		var snapRunq, snapProcsTotal, snapProcsBlocked, snapCPUCores, snapNetRXErr, snapNetTXErr sql.NullInt64
		var snapNetIface, snapTempSensors sql.NullString
		var snapTempCPUC, snapTempMaxC sql.NullFloat64
		var snapReboot sql.NullBool

		err := tx.QueryRowContext(ctx, `
			SELECT s.name, s.hostname, s.port, s.username, s.auth_method,
				CASE WHEN s.host_key IS NULL OR s.host_key = '' THEN 'untrusted' ELSE 'trusted' END,
				s.status, s.jump_host_id, jh.name, s.power_mode, s.idle_watts, s.max_watts,
				s.os, s.kernel, s.architecture, s.remote_hostname, s.last_tested_at, s.created_at, s.updated_at,
				m.operational_status, m.checked_at, m.last_success_at, m.latency_ms,
				m.cpu_percent, m.memory_used_percent, m.load_1, m.uptime_seconds, m.disk_data,
				m.os_name, m.kernel_version, m.architecture, m.detected_hostname,
				m.pending_updates, m.security_updates, m.reboot_required, m.package_manager,
				m.power_watts, m.power_source, m.error_code,
				m.cpu_user_pct, m.cpu_system_pct, m.cpu_iowait_pct, m.cpu_irq_pct, m.cpu_other_pct, m.cpu_idle_pct,
				m.load_5, m.load_15, m.runq_size, m.procs_total, m.procs_blocked, m.cpu_cores,
				m.net_interface, m.net_rx_bps, m.net_tx_bps, m.net_rx_errors, m.net_tx_errors, m.net_sampled_at,
				m.temp_cpu_c, m.temp_max_c, m.temp_sensors
			FROM servers s
			LEFT JOIN servers jh ON jh.id = s.jump_host_id
			LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
			WHERE s.id = $1`, serverID).Scan(
			&name, &hostname, &port, &username, &authMethod, &hostKeyStatus,
			&status, &jumpHostID, &jumpHostName, &powerMode, &idleWatts, &maxWatts,
			&osCol, &kernelCol, &archCol, &remoteHostCol, &lastTestedAt, &createdAt, &updatedAt,
			&snapOpStatus, &snapCheckedAt, &snapLastSuccess, &snapLatency,
			&snapCPU, &snapMem, &snapLoad1, &snapUptime, &snapDisk,
			&snapOS, &snapKernel, &snapArch, &snapRemote,
			&snapPending, &snapSecurity, &snapReboot, &snapPkgMgr,
			&snapPwrWatts, &snapPwrSrc, &snapErrCode,
			&snapCPUUser, &snapCPUSystem, &snapCPUIowait, &snapCPUIRQ, &snapCPUOther, &snapCPUIdle,
			&snapLoad5, &snapLoad15, &snapRunq, &snapProcsTotal, &snapProcsBlocked, &snapCPUCores,
			&snapNetIface, &snapNetRXBps, &snapNetTXBps, &snapNetRXErr, &snapNetTXErr, &snapNetSampledAt,
			&snapTempCPUC, &snapTempMaxC, &snapTempSensors,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("query server overview: %w", err)
		}

		groupsMap, tagsMap, err := loadServerGroupsTagsTx(ctx, tx, []int64{serverID})
		if err != nil {
			return err
		}
		groups := groupsMap[serverID]
		if groups == nil {
			groups = []string{}
		}
		tags := tagsMap[serverID]
		if tags == nil {
			tags = []string{}
		}

		energyMap, err := queryEnergyForServersTx(ctx, tx, []int64{serverID}, now.Add(-24*time.Hour), now)
		if err != nil {
			return err
		}

		opStatus := "unknown"
		if snapOpStatus.Valid && snapOpStatus.String != "" {
			opStatus = snapOpStatus.String
		}

		osVal := nullStrPtr(snapOS)
		if osVal == nil {
			osVal = nullStrPtr(osCol)
		}
		kernelVal := nullStrPtr(snapKernel)
		if kernelVal == nil {
			kernelVal = nullStrPtr(kernelCol)
		}
		archVal := nullStrPtr(snapArch)
		if archVal == nil {
			archVal = nullStrPtr(archCol)
		}
		remoteVal := nullStrPtr(snapRemote)
		if remoteVal == nil {
			remoteVal = nullStrPtr(remoteHostCol)
		}

		payload = map[string]any{
			"id":                  serverID,
			"name":                name,
			"hostname":            hostname,
			"port":                port,
			"username":            username,
			"auth_method":         authMethod,
			"host_key_status":     hostKeyStatus,
			"status":              status,
			"operational_status":  opStatus,
			"jump_host_id":        nullInt64Ptr(jumpHostID),
			"jump_host_name":      nullStrPtr(jumpHostName),
			"os":                  osVal,
			"kernel":              kernelVal,
			"architecture":        archVal,
			"remote_hostname":     remoteVal,
			"groups":              groups,
			"tags":                tags,
			"checked_at":          nullTimeISO(snapCheckedAt),
			"last_success_at":     nullTimeISO(snapLastSuccess),
			"last_tested_at":      nullTimeISO(lastTestedAt),
			"latency_ms":          nullInt64Ptr(snapLatency),
			"cpu_percent":         nullFloat64Ptr(snapCPU),
			"memory_used_percent": nullFloat64Ptr(snapMem),
			"disk_used_percent":   extractDiskUsedPercent(snapDisk),
			"load_1":              nullFloat64Ptr(snapLoad1),
			"uptime_seconds":      nullInt64Ptr(snapUptime),
			"pending_updates":     nullIntPtr(snapPending),
			"security_updates":    nullIntPtr(snapSecurity),
			"reboot_required":     nullBoolPtr(snapReboot),
			"package_manager":     nullStrPtr(snapPkgMgr),
			"power_mode":          powerMode,
			"idle_watts":          nullFloat64Ptr(idleWatts),
			"max_watts":           nullFloat64Ptr(maxWatts),
			"power_watts":         nullFloat64Ptr(snapPwrWatts),
			"power_source":        nullStrPtr(snapPwrSrc),
			"energy_kwh_24h":      energyMap[serverID],
			"error_code":          nullStrPtr(snapErrCode),
			"created_at":          createdAt.UTC().Format(time.RFC3339),
			"updated_at":          updatedAt.UTC().Format(time.RFC3339),
		}
		if snapLoad5.Valid {
			payload["load_5"] = snapLoad5.Float64
		}
		if snapLoad15.Valid {
			payload["load_15"] = snapLoad15.Float64
		}
		if snapRunq.Valid {
			payload["runq_size"] = int(snapRunq.Int64)
		}
		if snapProcsTotal.Valid {
			payload["procs_total"] = int(snapProcsTotal.Int64)
		}
		if snapProcsBlocked.Valid {
			payload["procs_blocked"] = int(snapProcsBlocked.Int64)
		}
		if snapCPUCores.Valid {
			payload["cpu_cores"] = int(snapCPUCores.Int64)
		}
		if snapCPUUser.Valid || snapCPUSystem.Valid || snapCPUIowait.Valid || snapCPUIRQ.Valid || snapCPUOther.Valid || snapCPUIdle.Valid {
			bd := map[string]any{}
			if snapCPUUser.Valid {
				bd["user_pct"] = snapCPUUser.Float64
			}
			if snapCPUSystem.Valid {
				bd["system_pct"] = snapCPUSystem.Float64
			}
			if snapCPUIowait.Valid {
				bd["iowait_pct"] = snapCPUIowait.Float64
			}
			if snapCPUIRQ.Valid {
				bd["irq_pct"] = snapCPUIRQ.Float64
			}
			if snapCPUOther.Valid {
				bd["other_pct"] = snapCPUOther.Float64
			}
			if snapCPUIdle.Valid {
				bd["idle_pct"] = snapCPUIdle.Float64
			}
			payload["cpu_breakdown"] = bd
		}
		if snapNetIface.Valid || snapNetRXBps.Valid || snapNetTXBps.Valid || snapNetRXErr.Valid || snapNetTXErr.Valid || snapNetSampledAt.Valid {
			netMap := map[string]any{}
			if snapNetIface.Valid {
				netMap["interface"] = snapNetIface.String
			}
			if snapNetRXBps.Valid {
				netMap["rx_bps"] = snapNetRXBps.Float64
			}
			if snapNetTXBps.Valid {
				netMap["tx_bps"] = snapNetTXBps.Float64
			}
			if snapNetRXErr.Valid {
				netMap["rx_errors"] = snapNetRXErr.Int64
			}
			if snapNetTXErr.Valid {
				netMap["tx_errors"] = snapNetTXErr.Int64
			}
			if snapNetSampledAt.Valid {
				netMap["sampled_at"] = snapNetSampledAt.Time.UTC().Format(time.RFC3339)
			}
			payload["network"] = netMap
		}
		if snapTempCPUC.Valid || snapTempMaxC.Valid || (snapTempSensors.Valid && snapTempSensors.String != "") {
			tempMap := map[string]any{}
			if snapTempCPUC.Valid {
				tempMap["cpu_c"] = snapTempCPUC.Float64
			}
			if snapTempMaxC.Valid {
				tempMap["max_c"] = snapTempMaxC.Float64
			}
			if snapTempSensors.Valid && snapTempSensors.String != "" {
				var sensors []any
				if err := json.Unmarshal([]byte(snapTempSensors.String), &sensors); err == nil && len(sensors) > 0 {
					tempMap["sensors"] = sensors
				}
			}
			if len(tempMap) > 0 {
				payload["temperature"] = tempMap
			}
		}
		return nil
	})
	if err != nil {
		return nil, &serverID, err
	}
	return payload, &serverID, nil
}

// --- 3. get_server_metrics_history ---

type metricsHistoryArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Range    string       `json:"range"`
}

type metricsPointDTO struct {
	Timestamp        string   `json:"timestamp"`
	SampleCount      int64    `json:"sample_count"`
	Status           string   `json:"status"`
	CPUPercentAvg    *float64 `json:"cpu_percent_avg"`
	CPUPercentMax    *float64 `json:"cpu_percent_max"`
	CPUUserPctAvg    *float64 `json:"cpu_user_pct_avg,omitempty"`
	CPUSystemPctAvg  *float64 `json:"cpu_system_pct_avg,omitempty"`
	CPUIowaitPctAvg  *float64 `json:"cpu_iowait_pct_avg,omitempty"`
	CPUIRQPctAvg     *float64 `json:"cpu_irq_pct_avg,omitempty"`
	CPUOtherPctAvg   *float64 `json:"cpu_other_pct_avg,omitempty"`
	CPUIdlePctAvg    *float64 `json:"cpu_idle_pct_avg,omitempty"`
	MemoryPercentAvg *float64 `json:"memory_percent_avg"`
	MemoryPercentMax *float64 `json:"memory_percent_max"`
	DiskPercentAvg   *float64 `json:"disk_percent_avg"`
	DiskPercentMax   *float64 `json:"disk_percent_max"`
	Load1Avg         *float64 `json:"load_1_avg"`
	Load1Max         *float64 `json:"load_1_max"`
	Load5Avg         *float64 `json:"load_5_avg,omitempty"`
	Load15Avg        *float64 `json:"load_15_avg,omitempty"`
	RunqSizeAvg      *float64 `json:"runq_size_avg,omitempty"`
	RunqSizeMax      *int     `json:"runq_size_max,omitempty"`
	ProcsTotalAvg    *float64 `json:"procs_total_avg,omitempty"`
	ProcsBlockedAvg  *float64 `json:"procs_blocked_avg,omitempty"`
	ProcsBlockedMax  *int     `json:"procs_blocked_max,omitempty"`
	CPUCores         *int     `json:"cpu_cores,omitempty"`
	LatencyMSAvg     *float64 `json:"latency_ms_avg"`
	LatencyMSMax     *float64 `json:"latency_ms_max"`
	PowerWattsAvg    *float64 `json:"power_watts_avg"`
	PowerWattsMax    *float64 `json:"power_watts_max"`
	NetRXBpsAvg      *float64 `json:"net_rx_bps_avg,omitempty"`
	NetRXBpsMax      *float64 `json:"net_rx_bps_max,omitempty"`
	NetTXBpsAvg      *float64 `json:"net_tx_bps_avg,omitempty"`
	NetTXBpsMax      *float64 `json:"net_tx_bps_max,omitempty"`
	NetRXErrorsSum   *int64   `json:"net_rx_errors_sum,omitempty"`
	NetTXErrorsSum   *int64   `json:"net_tx_errors_sum,omitempty"`
	TempCPUCAvg      *float64 `json:"temp_cpu_c_avg,omitempty"`
	TempCPUCMax      *float64 `json:"temp_cpu_c_max,omitempty"`
	TempMaxCAvg      *float64 `json:"temp_max_c_avg,omitempty"`
	TempMaxCMax      *float64 `json:"temp_max_c_max,omitempty"`
}

func (s *Service) execGetServerMetricsHistory(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args metricsHistoryArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	if args.ServerID == nil || *args.ServerID <= 0 {
		return nil, nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	serverID := int64(*args.ServerID)

	rangeName := strings.TrimSpace(args.Range)
	if rangeName == "" {
		rangeName = "24h"
	}
	var window time.Duration
	var bucketSec int64
	switch rangeName {
	case "1h":
		window = 1 * time.Hour
		bucketSec = 60
	case "6h":
		window = 6 * time.Hour
		bucketSec = 300
	case "24h":
		window = 24 * time.Hour
		bucketSec = 900
	case "7d":
		window = 7 * 24 * time.Hour
		bucketSec = 7200
	default:
		return nil, &serverID, fmt.Errorf("%w: range must be one of 1h, 6h, 24h, 7d", ErrInvalidInput)
	}

	filter := auth.ScopeFilterFrom(ctx)
	to := s.clock()
	from := to.Add(-window)

	var points []metricsPointDTO
	var totalSamples, upSamples int64
	var latestCPUCores sql.NullInt64
	var latestNetIface sql.NullString
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		if err := checkServerAccessTx(ctx, tx, filter, serverID); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*), COUNT(*) FILTER (WHERE status IN ('online', 'degraded')),
				(SELECT cpu_cores FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND cpu_cores IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1),
				(SELECT net_interface FROM server_metric_samples WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3 AND net_interface IS NOT NULL ORDER BY sampled_at DESC, id DESC LIMIT 1)
			FROM server_metric_samples
			WHERE server_id = $1 AND sampled_at >= $2 AND sampled_at <= $3`,
			serverID, from, to,
		).Scan(&totalSamples, &upSamples, &latestCPUCores, &latestNetIface); err != nil {
			return fmt.Errorf("count metrics samples: %w", err)
		}

		rows, err := tx.QueryContext(ctx, `
			SELECT bucket_ts, sample_count, status,
				cpu_avg, cpu_max,
				cpu_user_avg, cpu_sys_avg, cpu_io_avg, cpu_irq_avg, cpu_other_avg, cpu_idle_avg,
				mem_avg, mem_max, disk_avg, disk_max,
				load_avg, load_max, load5_avg, load15_avg,
				runq_avg, runq_max, procs_total_avg, procs_blocked_avg, procs_blocked_max, cpu_cores_max,
				lat_avg, lat_max, pwr_avg, pwr_max,
				rx_bps_avg, rx_bps_max, tx_bps_avg, tx_bps_max, rx_err_sum, tx_err_sum,
				temp_cpu_avg, temp_cpu_max, temp_max_avg, temp_max_max
			FROM (
				SELECT
					to_timestamp((floor(extract(epoch from sampled_at)::numeric / $4::numeric) * $4::numeric)::double precision) AS bucket_ts,
					COUNT(*) AS sample_count,
					CASE
						WHEN BOOL_OR(status = 'offline') THEN 'offline'
						WHEN BOOL_OR(status = 'degraded') THEN 'degraded'
						WHEN BOOL_OR(status = 'online') THEN 'online'
						ELSE 'unknown'
					END AS status,
					AVG(cpu_percent) AS cpu_avg, MAX(cpu_percent) AS cpu_max,
					AVG(cpu_user_pct) AS cpu_user_avg, AVG(cpu_system_pct) AS cpu_sys_avg,
					AVG(cpu_iowait_pct) AS cpu_io_avg, AVG(cpu_irq_pct) AS cpu_irq_avg,
					AVG(cpu_other_pct) AS cpu_other_avg, AVG(cpu_idle_pct) AS cpu_idle_avg,
					AVG(memory_percent) AS mem_avg, MAX(memory_percent) AS mem_max,
					AVG(disk_percent) AS disk_avg, MAX(disk_percent) AS disk_max,
					AVG(load_1) AS load_avg, MAX(load_1) AS load_max,
					AVG(load_5) AS load5_avg, AVG(load_15) AS load15_avg,
					AVG(runq_size)::double precision AS runq_avg, MAX(runq_size) AS runq_max,
					AVG(procs_total)::double precision AS procs_total_avg,
					AVG(procs_blocked)::double precision AS procs_blocked_avg, MAX(procs_blocked) AS procs_blocked_max,
					MAX(cpu_cores) AS cpu_cores_max,
					AVG(latency_ms) AS lat_avg, MAX(latency_ms) AS lat_max,
					AVG(power_watts) AS pwr_avg, MAX(power_watts) AS pwr_max,
					AVG(net_rx_bps) AS rx_bps_avg, MAX(net_rx_bps) AS rx_bps_max,
					AVG(net_tx_bps) AS tx_bps_avg, MAX(net_tx_bps) AS tx_bps_max,
					SUM(net_rx_errors)::bigint AS rx_err_sum, SUM(net_tx_errors)::bigint AS tx_err_sum,
					AVG(temp_cpu_c) AS temp_cpu_avg, MAX(temp_cpu_c) AS temp_cpu_max,
					AVG(temp_max_c) AS temp_max_avg, MAX(temp_max_c) AS temp_max_max
				FROM server_metric_samples
				WHERE server_id = $1
				  AND sampled_at >= $2
				  AND sampled_at <= $3
				GROUP BY 1
				ORDER BY 1 DESC
				LIMIT $5
			) AS recent
			ORDER BY bucket_ts ASC`,
			serverID, from, to, bucketSec, maxMetricsPointsLimit,
		)
		if err != nil {
			return fmt.Errorf("query metrics history: %w", err)
		}
		defer rows.Close()

		points = make([]metricsPointDTO, 0)
		for rows.Next() {
			var ts time.Time
			var pt metricsPointDTO
			var cpuAvg, cpuMax, memAvg, memMax, diskAvg, diskMax, loadAvg, loadMax, latAvg, latMax, pwrAvg, pwrMax sql.NullFloat64
			var cpuUserAvg, cpuSysAvg, cpuIOAvg, cpuIRQAvg, cpuOtherAvg, cpuIdleAvg sql.NullFloat64
			var load5Avg, load15Avg, runqAvg, procsTotalAvg, procsBlockedAvg sql.NullFloat64
			var runqMax, procsBlockedMax, cpuCoresMax sql.NullInt64
			var rxBpsAvg, rxBpsMax, txBpsAvg, txBpsMax sql.NullFloat64
			var rxErrSum, txErrSum sql.NullInt64
			var tempCPUAvg, tempCPUMax, tempMaxAvg, tempMaxMax sql.NullFloat64
			if err := rows.Scan(
				&ts, &pt.SampleCount, &pt.Status,
				&cpuAvg, &cpuMax,
				&cpuUserAvg, &cpuSysAvg, &cpuIOAvg, &cpuIRQAvg, &cpuOtherAvg, &cpuIdleAvg,
				&memAvg, &memMax, &diskAvg, &diskMax,
				&loadAvg, &loadMax, &load5Avg, &load15Avg,
				&runqAvg, &runqMax, &procsTotalAvg, &procsBlockedAvg, &procsBlockedMax, &cpuCoresMax,
				&latAvg, &latMax, &pwrAvg, &pwrMax,
				&rxBpsAvg, &rxBpsMax, &txBpsAvg, &txBpsMax, &rxErrSum, &txErrSum,
				&tempCPUAvg, &tempCPUMax, &tempMaxAvg, &tempMaxMax,
			); err != nil {
				return err
			}
			pt.Timestamp = ts.UTC().Format(time.RFC3339)
			pt.CPUPercentAvg = nullFloat64Ptr(cpuAvg)
			pt.CPUPercentMax = nullFloat64Ptr(cpuMax)
			pt.CPUUserPctAvg = nullFloat64Ptr(cpuUserAvg)
			pt.CPUSystemPctAvg = nullFloat64Ptr(cpuSysAvg)
			pt.CPUIowaitPctAvg = nullFloat64Ptr(cpuIOAvg)
			pt.CPUIRQPctAvg = nullFloat64Ptr(cpuIRQAvg)
			pt.CPUOtherPctAvg = nullFloat64Ptr(cpuOtherAvg)
			pt.CPUIdlePctAvg = nullFloat64Ptr(cpuIdleAvg)
			pt.MemoryPercentAvg = nullFloat64Ptr(memAvg)
			pt.MemoryPercentMax = nullFloat64Ptr(memMax)
			pt.DiskPercentAvg = nullFloat64Ptr(diskAvg)
			pt.DiskPercentMax = nullFloat64Ptr(diskMax)
			pt.Load1Avg = nullFloat64Ptr(loadAvg)
			pt.Load1Max = nullFloat64Ptr(loadMax)
			pt.Load5Avg = nullFloat64Ptr(load5Avg)
			pt.Load15Avg = nullFloat64Ptr(load15Avg)
			pt.RunqSizeAvg = nullFloat64Ptr(runqAvg)
			pt.RunqSizeMax = nullIntPtr(runqMax)
			pt.ProcsTotalAvg = nullFloat64Ptr(procsTotalAvg)
			pt.ProcsBlockedAvg = nullFloat64Ptr(procsBlockedAvg)
			pt.ProcsBlockedMax = nullIntPtr(procsBlockedMax)
			pt.CPUCores = nullIntPtr(cpuCoresMax)
			pt.LatencyMSAvg = nullFloat64Ptr(latAvg)
			pt.LatencyMSMax = nullFloat64Ptr(latMax)
			pt.PowerWattsAvg = nullFloat64Ptr(pwrAvg)
			pt.PowerWattsMax = nullFloat64Ptr(pwrMax)
			pt.NetRXBpsAvg = nullFloat64Ptr(rxBpsAvg)
			pt.NetRXBpsMax = nullFloat64Ptr(rxBpsMax)
			pt.NetTXBpsAvg = nullFloat64Ptr(txBpsAvg)
			pt.NetTXBpsMax = nullFloat64Ptr(txBpsMax)
			pt.NetRXErrorsSum = nullInt64Ptr(rxErrSum)
			pt.NetTXErrorsSum = nullInt64Ptr(txErrSum)
			pt.TempCPUCAvg = nullFloat64Ptr(tempCPUAvg)
			pt.TempCPUCMax = nullFloat64Ptr(tempCPUMax)
			pt.TempMaxCAvg = nullFloat64Ptr(tempMaxAvg)
			pt.TempMaxCMax = nullFloat64Ptr(tempMaxMax)
			points = append(points, pt)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, &serverID, err
	}

	var uptimePct *float64
	if totalSamples > 0 {
		pct := math.Round((float64(upSamples)/float64(totalSamples))*10000) / 100
		uptimePct = &pct
	}
	resMap := map[string]any{
		"server_id":      serverID,
		"range":          rangeName,
		"bucket_seconds": bucketSec,
		"from":           from.Format(time.RFC3339),
		"to":             to.Format(time.RFC3339),
		"total_samples":  totalSamples,
		"uptime_percent": uptimePct,
		"points":         points,
	}
	if latestCPUCores.Valid {
		resMap["cpu_cores"] = int(latestCPUCores.Int64)
	}
	if latestNetIface.Valid {
		resMap["net_interface"] = latestNetIface.String
	}
	return resMap, &serverID, nil
}

// --- 4. get_power_telemetry ---

type powerTelemetryArgs struct {
	ServerID *ServerIDArg `json:"server_id"`
	Range    string       `json:"range"`
}

type serverPowerItem struct {
	ServerID     int64    `json:"server_id"`
	ServerName   string   `json:"server_name"`
	PowerMode    string   `json:"power_mode"`
	CurrentWatts *float64 `json:"current_watts"`
	AvgWatts     *float64 `json:"avg_watts"`
	MaxWatts     *float64 `json:"max_watts"`
	EnergyKWh    *float64 `json:"energy_kwh"`
	PowerSource  *string  `json:"power_source"`
	IsEstimated  bool     `json:"is_estimated"`
	SampleCount  int64    `json:"sample_count"`
	CheckedAt    *string  `json:"checked_at"`
}

func (s *Service) execGetPowerTelemetry(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args powerTelemetryArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	rangeName := strings.TrimSpace(args.Range)
	if rangeName == "" {
		rangeName = "24h"
	}
	var window time.Duration
	switch rangeName {
	case "1h":
		window = 1 * time.Hour
	case "24h":
		window = 24 * time.Hour
	case "7d":
		window = 7 * 24 * time.Hour
	case "30d":
		window = 30 * 24 * time.Hour
	default:
		var sidPtr *int64
		if args.ServerID != nil {
			v := int64(*args.ServerID)
			sidPtr = &v
		}
		return nil, sidPtr, fmt.Errorf("%w: range must be one of 1h, 24h, 7d, 30d", ErrInvalidInput)
	}

	filter := auth.ScopeFilterFrom(ctx)
	to := s.clock()
	from := to.Add(-window)

	var sidPtr *int64
	if args.ServerID != nil {
		v := int64(*args.ServerID)
		sidPtr = &v
	}

	var items []serverPowerItem
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		clauses := make([]string, 0, 2)
		qArgs := make([]any, 0, 5)
		idx := 1

		if sidPtr != nil {
			if err := checkServerAccessTx(ctx, tx, filter, *sidPtr); err != nil {
				return err
			}
			clauses = append(clauses, fmt.Sprintf(`s.id = $%d`, idx))
			qArgs = append(qArgs, *sidPtr)
			idx++
		} else if !filter.Unrestricted {
			clause, scopeArgs, nextIdx := auth.SQLServerScopeClause("s", filter, idx)
			if clause != "" {
				clauses = append(clauses, clause)
				qArgs = append(qArgs, scopeArgs...)
				idx = nextIdx
			}
		}

		whereSQL := ""
		if len(clauses) > 0 {
			whereSQL = " WHERE " + strings.Join(clauses, " AND ")
		}

		fromParam := fmt.Sprintf("$%d", idx)
		toParam := fmt.Sprintf("$%d", idx+1)
		qArgs = append(qArgs, from, to)

		query := fmt.Sprintf(`
			SELECT s.id, s.name, s.power_mode,
				m.power_watts, m.power_source, m.checked_at,
				AVG(sm.power_watts), MAX(sm.power_watts),
				COUNT(sm.power_watts)
			FROM servers s
			LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
			LEFT JOIN server_metric_samples sm
				ON sm.server_id = s.id AND sm.sampled_at >= %s AND sm.sampled_at <= %s
			%s
			GROUP BY s.id, s.name, s.power_mode, m.power_watts, m.power_source, m.checked_at
			ORDER BY LOWER(s.name) ASC, s.id ASC`, fromParam, toParam, whereSQL)

		rows, err := tx.QueryContext(ctx, query, qArgs...)
		if err != nil {
			return fmt.Errorf("query power telemetry: %w", err)
		}
		defer rows.Close()

		items = make([]serverPowerItem, 0)
		ids := make([]int64, 0)
		for rows.Next() {
			var it serverPowerItem
			var currWatts, avgWatts, maxWatts sql.NullFloat64
			var pwrSrc sql.NullString
			var checkedAt sql.NullTime
			if err := rows.Scan(
				&it.ServerID, &it.ServerName, &it.PowerMode,
				&currWatts, &pwrSrc, &checkedAt,
				&avgWatts, &maxWatts, &it.SampleCount,
			); err != nil {
				return err
			}
			it.CurrentWatts = nullFloat64Ptr(currWatts)
			if avgWatts.Valid {
				rounded := math.Round(avgWatts.Float64*100) / 100
				it.AvgWatts = &rounded
			}
			it.MaxWatts = nullFloat64Ptr(maxWatts)
			it.PowerSource = nullStrPtr(pwrSrc)
			it.IsEstimated = it.PowerSource != nil && *it.PowerSource == "estimated"
			it.CheckedAt = nullTimeISO(checkedAt)
			ids = append(ids, it.ServerID)
			items = append(items, it)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		energyMap, err := queryEnergyForServersTx(ctx, tx, ids, from, to)
		if err != nil {
			return err
		}
		for i := range items {
			items[i].EnergyKWh = energyMap[items[i].ServerID]
		}
		return nil
	})
	if err != nil {
		return nil, sidPtr, err
	}

	var totalWatts, totalKWh float64
	var hasWatts, hasKWh bool
	var estimatedCount int
	for _, it := range items {
		if it.CurrentWatts != nil {
			totalWatts += *it.CurrentWatts
			hasWatts = true
		}
		if it.EnergyKWh != nil {
			totalKWh += *it.EnergyKWh
			hasKWh = true
		}
		if it.IsEstimated {
			estimatedCount++
		}
	}
	var totalWattsPtr, totalKWhPtr *float64
	if hasWatts {
		v := math.Round(totalWatts*100) / 100
		totalWattsPtr = &v
	}
	if hasKWh {
		v := math.Round(totalKWh*10000) / 10000
		totalKWhPtr = &v
	}

	if sidPtr != nil && len(items) == 1 {
		return map[string]any{
			"range":        rangeName,
			"from":         from.Format(time.RFC3339),
			"to":           to.Format(time.RFC3339),
			"unit_power":   "Watt",
			"unit_energy":  "kWh",
			"server":       items[0],
			"is_estimated": items[0].IsEstimated,
		}, sidPtr, nil
	}

	return map[string]any{
		"range":                  rangeName,
		"from":                   from.Format(time.RFC3339),
		"to":                     to.Format(time.RFC3339),
		"unit_power":             "Watt",
		"unit_energy":            "kWh",
		"total_current_watts":    totalWattsPtr,
		"total_energy_kwh":       totalKWhPtr,
		"server_count":           len(items),
		"estimated_server_count": estimatedCount,
		"servers":                items,
	}, sidPtr, nil
}

// --- 5. get_os_updates ---

type osUpdatesArgs struct {
	ServerID       *ServerIDArg `json:"server_id"`
	OnlyActionable bool         `json:"only_actionable"`
}

type osUpdateServerItem struct {
	ServerID          int64   `json:"server_id"`
	ServerName        string  `json:"server_name"`
	OperationalStatus string  `json:"operational_status"`
	PendingUpdates    *int    `json:"pending_updates"`
	SecurityUpdates   *int    `json:"security_updates"`
	RebootRequired    *bool   `json:"reboot_required"`
	PackageManager    *string `json:"package_manager"`
	CheckedAt         *string `json:"checked_at"`
}

func (s *Service) execGetOSUpdates(ctx context.Context, rawArgs json.RawMessage) (any, *int64, error) {
	var args osUpdatesArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, nil, err
	}
	var sidPtr *int64
	if args.ServerID != nil {
		v := int64(*args.ServerID)
		sidPtr = &v
	}
	filter := auth.ScopeFilterFrom(ctx)

	var items []osUpdateServerItem
	var totalPending, totalSecurity, serversWithUpdates, serversNeedingReboot int

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		clauses := make([]string, 0, 3)
		qArgs := make([]any, 0, 4)
		idx := 1

		if sidPtr != nil {
			if err := checkServerAccessTx(ctx, tx, filter, *sidPtr); err != nil {
				return err
			}
			clauses = append(clauses, fmt.Sprintf(`s.id = $%d`, idx))
			qArgs = append(qArgs, *sidPtr)
		} else if !filter.Unrestricted {
			clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, idx)
			if clause != "" {
				clauses = append(clauses, clause)
				qArgs = append(qArgs, scopeArgs...)
			}
		}

		if args.OnlyActionable {
			clauses = append(clauses, `(COALESCE(m.pending_updates, 0) > 0 OR COALESCE(m.security_updates, 0) > 0 OR COALESCE(m.reboot_required, FALSE) = TRUE)`)
		}

		whereSQL := ""
		if len(clauses) > 0 {
			whereSQL = " WHERE " + strings.Join(clauses, " AND ")
		}

		query := fmt.Sprintf(`
			SELECT s.id, s.name, COALESCE(m.operational_status, 'unknown'),
				m.pending_updates, m.security_updates, m.reboot_required, m.package_manager, m.checked_at
			FROM servers s
			LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
			%s
			ORDER BY COALESCE(m.security_updates, 0) DESC, COALESCE(m.pending_updates, 0) DESC, LOWER(s.name) ASC, s.id ASC`, whereSQL)

		rows, err := tx.QueryContext(ctx, query, qArgs...)
		if err != nil {
			return fmt.Errorf("query os updates: %w", err)
		}
		defer rows.Close()

		items = make([]osUpdateServerItem, 0)
		for rows.Next() {
			var it osUpdateServerItem
			var pending, security sql.NullInt64
			var reboot sql.NullBool
			var pkgMgr sql.NullString
			var checkedAt sql.NullTime
			if err := rows.Scan(
				&it.ServerID, &it.ServerName, &it.OperationalStatus,
				&pending, &security, &reboot, &pkgMgr, &checkedAt,
			); err != nil {
				return err
			}
			it.PendingUpdates = nullIntPtr(pending)
			it.SecurityUpdates = nullIntPtr(security)
			it.RebootRequired = nullBoolPtr(reboot)
			it.PackageManager = nullStrPtr(pkgMgr)
			it.CheckedAt = nullTimeISO(checkedAt)

			if it.PendingUpdates != nil {
				totalPending += *it.PendingUpdates
				if *it.PendingUpdates > 0 {
					serversWithUpdates++
				}
			}
			if it.SecurityUpdates != nil {
				totalSecurity += *it.SecurityUpdates
			}
			if it.RebootRequired != nil && *it.RebootRequired {
				serversNeedingReboot++
			}
			items = append(items, it)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, sidPtr, err
	}

	return map[string]any{
		"servers": items,
		"summary": map[string]int{
			"server_count":           len(items),
			"servers_with_updates":   serversWithUpdates,
			"servers_needing_reboot": serversNeedingReboot,
			"total_pending_updates":  totalPending,
			"total_security_updates": totalSecurity,
		},
	}, sidPtr, nil
}

// --- 6. list_tls_certificates ---

type listTLSCertsArgs struct {
	ExpiringWithinDays *int `json:"expiring_within_days"`
	Limit              *int `json:"limit"`
}

type tlsCertItem struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	Host              string   `json:"host"`
	Port              int      `json:"port"`
	SNI               *string  `json:"sni"`
	ServerID          *int64   `json:"server_id"`
	ServerName        *string  `json:"server_name"`
	Enabled           bool     `json:"enabled"`
	Status            string   `json:"status"`
	Subject           *string  `json:"subject"`
	Issuer            *string  `json:"issuer"`
	SANs              []string `json:"sans"`
	NotBefore         *string  `json:"not_before"`
	NotAfter          *string  `json:"not_after"`
	DaysRemaining     *int     `json:"days_remaining"`
	ChainValid        *bool    `json:"chain_valid"`
	FingerprintSHA256 *string  `json:"fingerprint_sha256"`
	LastCheckedAt     *string  `json:"last_checked_at"`
	LastError         *string  `json:"last_error"`
}

func (s *Service) execListTLSCertificates(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args listTLSCertsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	if args.ExpiringWithinDays != nil && (*args.ExpiringWithinDays < 0 || *args.ExpiringWithinDays > 3650) {
		return nil, fmt.Errorf("%w: expiring_within_days must be between 0 and 3650", ErrInvalidInput)
	}
	limit := 50
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 100 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 100", ErrInvalidInput)
		}
		limit = *args.Limit
	}

	filter := auth.ScopeFilterFrom(ctx)
	var items []tlsCertItem

	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		clauses := make([]string, 0, 2)
		qArgs := make([]any, 0, 4)
		idx := 1

		if !filter.Unrestricted {
			if filter.IsEmpty() {
				clauses = append(clauses, `c.server_id IS NULL`)
			} else {
				clause, scopeArgs, nextIdx := auth.SQLServerScopeClause("s", filter, idx)
				clauses = append(clauses, `(c.server_id IS NULL OR (s.id IS NOT NULL AND `+clause+`))`)
				qArgs = append(qArgs, scopeArgs...)
				idx = nextIdx
			}
		}
		if args.ExpiringWithinDays != nil {
			clauses = append(clauses, fmt.Sprintf(`c.days_remaining IS NOT NULL AND c.days_remaining <= $%d`, idx))
			qArgs = append(qArgs, *args.ExpiringWithinDays)
			idx++
		}

		whereSQL := ""
		if len(clauses) > 0 {
			whereSQL = " WHERE " + strings.Join(clauses, " AND ")
		}
		qArgs = append(qArgs, limit)

		query := fmt.Sprintf(`
			SELECT c.id, c.name, c.host, c.port, c.sni, c.server_id, s.name,
				c.enabled, c.status, c.subject, c.issuer, c.sans,
				c.not_before, c.not_after, c.days_remaining, c.chain_valid,
				c.fingerprint_sha256, c.last_checked_at, c.last_error
			FROM ssl_certificates c
			LEFT JOIN servers s ON s.id = c.server_id
			%s
			ORDER BY
				CASE c.status
					WHEN 'expired' THEN 0
					WHEN 'error' THEN 1
					WHEN 'expiring' THEN 2
					WHEN 'pending' THEN 3
					ELSE 4
				END ASC,
				c.not_after ASC NULLS LAST,
				LOWER(c.name) ASC,
				c.id ASC
			LIMIT $%d`, whereSQL, idx)

		rows, err := tx.QueryContext(ctx, query, qArgs...)
		if err != nil {
			return fmt.Errorf("list tls certificates: %w", err)
		}
		defer rows.Close()

		items = make([]tlsCertItem, 0)
		for rows.Next() {
			var it tlsCertItem
			var sni, serverName, subject, issuer, fp, lastErr sql.NullString
			var serverID, daysRem sql.NullInt64
			var sansRaw []byte
			var notBefore, notAfter, lastChecked sql.NullTime
			var chainValid sql.NullBool
			if err := rows.Scan(
				&it.ID, &it.Name, &it.Host, &it.Port, &sni, &serverID, &serverName,
				&it.Enabled, &it.Status, &subject, &issuer, &sansRaw,
				&notBefore, &notAfter, &daysRem, &chainValid,
				&fp, &lastChecked, &lastErr,
			); err != nil {
				return err
			}
			it.SNI = nullStrPtr(sni)
			it.ServerID = nullInt64Ptr(serverID)
			it.ServerName = nullStrPtr(serverName)
			it.Subject = nullStrPtr(subject)
			it.Issuer = nullStrPtr(issuer)
			it.SANs = []string{}
			if len(sansRaw) > 0 {
				var decoded []string
				if err := json.Unmarshal(sansRaw, &decoded); err == nil && decoded != nil {
					it.SANs = decoded
				}
			}
			it.NotBefore = nullTimeISO(notBefore)
			it.NotAfter = nullTimeISO(notAfter)
			it.DaysRemaining = nullIntPtr(daysRem)
			it.ChainValid = nullBoolPtr(chainValid)
			it.FingerprintSHA256 = nullStrPtr(fp)
			it.LastCheckedAt = nullTimeISO(lastChecked)
			it.LastError = nullStrPtr(lastErr)
			items = append(items, it)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"certificates":   items,
		"total_returned": len(items),
	}, nil
}

// --- 7. list_audit_events ---

type listAuditEventsArgs struct {
	Action string `json:"action"`
	Source string `json:"source"`
	Limit  *int   `json:"limit"`
}

func (s *Service) execListAuditEvents(ctx context.Context, authTok AuthenticatedToken, rawArgs json.RawMessage) (any, error) {
	if !authz.HasPermission(authTok.Identity.Role, authz.AuditRead) {
		return nil, fmt.Errorf("%w: audit.read permission required", ErrForbidden)
	}
	var args listAuditEventsArgs
	if err := decodeStrictArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	action, err := validateSafeFilterString("action", args.Action)
	if err != nil {
		return nil, err
	}
	source := strings.ToLower(strings.TrimSpace(args.Source))
	if source != "" && source != audit.SourceWeb && source != audit.SourceMCP {
		return nil, fmt.Errorf("%w: source must be web or mcp", ErrInvalidInput)
	}
	limit := 25
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > 50 {
			return nil, fmt.Errorf("%w: limit must be between 1 and 50", ErrInvalidInput)
		}
		limit = *args.Limit
	}

	res, err := s.listAuditEventsReadOnly(ctx, action, source, limit)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidQuery) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return nil, err
	}

	type auditItem struct {
		ID            int64          `json:"id"`
		UserID        *int64         `json:"user_id"`
		Username      *string        `json:"username"`
		UserRole      *string        `json:"user_role"`
		Action        string         `json:"action"`
		ResourceType  string         `json:"resource_type"`
		ResourceID    *int64         `json:"resource_id"`
		Outcome       string         `json:"outcome"`
		CorrelationID string         `json:"correlation_id"`
		Source        string         `json:"source"`
		Metadata      map[string]any `json:"metadata,omitempty"`
		CreatedAt     string         `json:"created_at"`
	}

	items := make([]auditItem, 0, len(res.Items))
	for _, it := range res.Items {
		items = append(items, auditItem{
			ID:            it.ID,
			UserID:        it.UserID,
			Username:      it.Username,
			UserRole:      it.UserRole,
			Action:        it.Action,
			ResourceType:  it.ResourceType,
			ResourceID:    it.ResourceID,
			Outcome:       it.Outcome,
			CorrelationID: it.CorrelationID,
			Source:        it.Source,
			Metadata:      it.Metadata,
			CreatedAt:     it.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	return map[string]any{
		"events":         items,
		"total_matching": res.Pagination.Total,
		"total_returned": len(items),
	}, nil
}
