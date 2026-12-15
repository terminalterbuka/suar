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
	}
};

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
