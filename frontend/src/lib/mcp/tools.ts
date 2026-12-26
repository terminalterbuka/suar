export interface MCPToolMetadata {
	label: string;
	description: string;
}

export const MCP_TOOL_CATALOG: Readonly<Record<string, MCPToolMetadata>> = {
	list_servers: {
		label: 'List Servers',
		description: 'Fleet status & inventory'
	},
	get_server_overview: {
		label: 'Server Overview',
		description: 'Host specs & live metrics'
	},
	get_server_metrics_history: {
		label: 'Metrics History',
		description: 'CPU, RAM, disk & network trends'
	},
	get_power_telemetry: {
		label: 'Power Telemetry',
		description: 'Power (Watt) & energy (kWh)'
	},
	get_os_updates: {
		label: 'OS Updates',
		description: 'Pending packages & reboot status'
	},
	list_tls_certificates: {
		label: 'TLS Certificates',
		description: 'Certificate status & expiry'
	},
	list_audit_events: {
		label: 'Audit Events',
		description: 'Activity & MCP audit history'
	},
	get_server_triage_summary: {
		label: 'Triage Summary',
		description: 'Persisted diagnostic triage runs'
	},
	get_storage_health: {
		label: 'Storage Health',
		description: 'ZFS, mdadm RAID & SMART/NVMe snapshots'
	},
	get_network_exposure: {
		label: 'Network Exposure',
		description: 'Listening ports, firewall & baseline drift'
	},
	list_probes: {
		label: 'Endpoint Probes',
		description: 'HTTP/HTTPS/TLS/TCP probe status'
	},
	get_watchlist: {
		label: 'Service Watchlist',
		description: 'Watched systemd, Docker & Podman units'
	},
	get_uptime_sla: {
		label: 'Uptime SLA',
		description: '24h/7d/30d SLA & disk inode posture'
	},
	list_alerts_and_incidents: {
		label: 'Alerts & Incidents',
		description: 'Firing alerts, incident events & notifications'
	},
	list_maintenance_windows: {
		label: 'Maintenance Windows',
		description: 'Scheduled & active maintenance windows'
	},
	get_incident_forensics: {
		label: 'Incident Forensics',
		description: 'Auto-forensics snapshots & postmortems'
	},
	list_runbooks: {
		label: 'List Runbooks',
		description: 'Available runbooks & mcp_allowed flags'
	},
	list_runbook_executions: {
		label: 'Runbook Executions',
		description: 'Recent runbook execution history'
	},
	get_runtime_logs: {
		label: 'Runtime Logs',
		description: 'Bounded systemd, Docker, Podman & file logs'
	},
	run_server_triage: {
		label: 'Run Diagnostics Triage',
		description: 'Execute read-only host diagnostic checks'
	},
	snooze_alert: {
		label: 'Snooze Alert',
		description: 'Temporarily suppress alerts for a server or group'
	},
	unsnooze_alert: {
		label: 'Unsnooze Alert',
		description: 'Clear an active alert snooze'
	},
	update_incident_postmortem: {
		label: 'Update Postmortem',
		description: 'Edit incident postmortem notes and status'
	},
	create_maintenance_window: {
		label: 'Create Maintenance Window',
		description: 'Schedule a one-time or recurring window'
	},
	update_maintenance_window: {
		label: 'Update Maintenance Window',
		description: 'Modify an existing maintenance window'
	},
	delete_maintenance_window: {
		label: 'Delete Maintenance Window',
		description: 'Delete a scheduled maintenance window'
	},
	execute_runbook: {
		label: 'Execute Runbook',
		description: 'Run an mcp_allowed runbook against in-scope hosts'
	}
};

const MUTATING_MCP_SCOPES = new Set([
	'alerts:manage',
	'maintenance:manage',
	'runbooks:execute'
]);

export function isMutatingMcpScope(scope: string): boolean {
	return MUTATING_MCP_SCOPES.has(scope);
}

export function formatMcpToolLabel(toolName: string): string {
	const meta = MCP_TOOL_CATALOG[toolName];
	if (meta) return meta.label;
	return toolName
		.split('_')
		.filter(Boolean)
		.map((word) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
		.join(' ');
}

export function getMcpToolMetadata(toolName: string): MCPToolMetadata {
	return (
		MCP_TOOL_CATALOG[toolName] ?? {
			label: formatMcpToolLabel(toolName),
			description: 'Read-only MCP tool'
		}
	);
}
