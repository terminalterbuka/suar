const ACTION_LABELS: Record<string, string> = {
	'auth.login': 'Signed in',
	'auth.logout': 'Signed out',
	'auth.password_changed': 'Password changed',
	'auth.2fa.enabled': 'Two-factor enabled',
	'auth.2fa.disabled': 'Two-factor disabled',
	'auth.2fa.recovery_regenerated': 'Recovery codes regenerated',
	'auth.2fa.recovery_used': 'Recovery code used',
	'auth.session.revoke': 'Session revoked',
	'auth.session.revoke_others': 'Other sessions signed out',
	'users.created': 'User created',
	'users.create': 'User created',
	'users.role_updated': 'Role updated',
	'users.disabled': 'User disabled',
	'users.enabled': 'User enabled',
	'users.password_reset': 'Password reset',
	'users.sessions_revoked': 'Sessions revoked',
	'users.2fa_reset': 'User two-factor reset',
	'users.scope_updated': 'User access scope updated',
	'terminal.session.open': 'Terminal opened',
	'terminal.session.close': 'Terminal closed',
	'logs.snapshot.read': 'Logs viewed',
	'logs.archives.list': 'Log archives listed',
	'logs.stream.open': 'Log stream opened',
	'logs.stream.close': 'Log stream closed',
	'files.list': 'Directory listed',
	'files.preview': 'File previewed',
	'files.download': 'File downloaded',
	'files.upload': 'File uploaded',
	'files.edit': 'File edited',
	'files.mkdir': 'Folder created',
	'files.rename': 'File renamed',
	'files.delete': 'File deleted',
	'monitoring.refresh.requested': 'Monitoring requested',
	'monitoring.refresh.completed': 'Monitoring completed',
	'monitoring.refresh.failed': 'Monitoring failed',
	'server_group.created': 'Group created',
	'server_group.updated': 'Group updated',
	'server_group.deleted': 'Group deleted',
	'server_group.members_replaced': 'Group members updated',
	'server_tag.created': 'Tag created',
	'server_tag.updated': 'Tag updated',
	'server_tag.deleted': 'Tag deleted',
	'server.groups_replaced': 'Server groups updated',
	'server.tags_replaced': 'Server tags updated',
	'alerts.channel.created': 'Alert channel created',
	'alerts.channel.updated': 'Alert channel updated',
	'alerts.channel.deleted': 'Alert channel deleted',
	'alerts.channel.tested': 'Alert test sent',
	'alerts.rule.created': 'Alert rule created',
	'alerts.rule.updated': 'Alert rule updated',
	'alerts.rule.deleted': 'Alert rule deleted',
	'alerts.state.acknowledged': 'Alert acknowledged',
	'runtime.service.action': 'Service action executed',
	'runtime.container.action': 'Container action executed',
	'runbooks.created': 'Runbook created',
	'runbooks.updated': 'Runbook updated',
	'runbooks.deleted': 'Runbook deleted',
	'runbooks.executed': 'Runbook executed',
	'runbooks.run.canceled': 'Runbook run canceled',
	'runbooks.schedule.created': 'Runbook schedule created',
	'runbooks.schedule.updated': 'Runbook schedule updated',
	'runbooks.schedule.deleted': 'Runbook schedule deleted',
	'runbooks.schedule.executed': 'Runbook schedule executed',
	'runbooks.schedule.skipped': 'Runbook schedule skipped',
	'ssh_keys.created': 'SSH key imported',
	'ssh_keys.generated': 'SSH key generated',
	'ssh_keys.updated': 'SSH key updated',
	'ssh_keys.rotated': 'SSH key rotated',
	'ssh_keys.deleted': 'SSH key deleted',
	'triage.run.started': 'Triage run started',
	'triage.run.completed': 'Triage run completed',
	'triage.schedule.created': 'Triage schedule created',
	'triage.schedule.updated': 'Triage schedule updated',
	'triage.schedule.deleted': 'Triage schedule deleted',
	'triage.schedule.executed': 'Triage schedule executed',
	'mcp.token.create': 'MCP token created',
	'mcp.token.revoke': 'MCP token revoked',
	'mcp.tool.call': 'MCP tool called'
};

const CATEGORY_LABELS: Record<string, string> = {
	users: 'Users',
	auth: 'Authentication',
	files: 'Files',
	logs: 'Logs',
	terminal: 'Terminal',
	monitoring: 'Monitoring',
	server_group: 'Server groups',
	server_tag: 'Server tags',
	server: 'Servers',
	alerts: 'Alerts',
	runtime: 'Runtime',
	runbooks: 'Runbooks',
	ssh_keys: 'SSH Keys',
	triage: 'Diagnostics & Triage',
	mcp: 'MCP'
};

export function formatAuditAction(action: string): string {
	const trimmed = action.trim();
	if (!trimmed) return 'Unknown action';
	const mapped = ACTION_LABELS[trimmed];
	if (mapped) return mapped;

	const words = trimmed
		.replace(/[._]+/g, ' ')
		.trim()
		.split(/\s+/)
		.filter(Boolean);
	if (words.length === 0) return 'Unknown action';
	const [first, ...rest] = words;
	return [
		first.charAt(0).toUpperCase() + first.slice(1).toLowerCase(),
		...rest.map((w) => w.toLowerCase())
	].join(' ');
}

const METADATA_ACRONYMS: Record<string, string> = {
	id: 'ID',
	ids: 'IDs',
	ssh: 'SSH',
	'2fa': '2FA',
	http: 'HTTP',
	url: 'URL',
	ip: 'IP',
	mcp: 'MCP'
};

function formatMetadataKeyLabel(key: string): string {
	const trimmed = key.trim();
	if (!trimmed) return 'Unknown';

	const words = trimmed
		.replace(/2[fF][aA]/g, ' 2fa ')
		.replace(/IDs(?=[A-Z_.\-\s]|$)/g, ' Ids ')
		.replace(/([a-z0-9])([A-Z])/g, '$1 $2')
		.replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
		.replace(/[._-]+/g, ' ')
		.trim()
		.split(/\s+/)
		.filter(Boolean);

	if (words.length === 0) return trimmed;

	return words
		.map((word, index) => {
			const lower = word.toLowerCase();
			if (METADATA_ACRONYMS[lower]) {
				return METADATA_ACRONYMS[lower];
			}
			if (index === 0) {
				return lower.charAt(0).toUpperCase() + lower.slice(1);
			}
			return lower;
		})
		.join(' ');
}

function formatMetadataScalarOrJson(value: unknown): string {
	if (value === null || value === undefined) return '—';
	if (typeof value === 'boolean') return value ? 'Yes' : 'No';
	if (typeof value === 'number') return String(value);
	if (typeof value === 'string') return value === '' ? '—' : value;
	try {
		return JSON.stringify(value) ?? String(value);
	} catch {
		return String(value);
	}
}

function formatMetadataValue(value: unknown): string {
	if (Array.isArray(value)) {
		if (value.length === 0) return 'None';
		return value.map((item) => formatMetadataScalarOrJson(item)).join(', ');
	}
	return formatMetadataScalarOrJson(value);
}

export function formatAuditCategory(category: string): string {
	const trimmed = category.trim();
	if (!trimmed) return 'All actions';
	return CATEGORY_LABELS[trimmed] ?? formatAuditAction(trimmed);
}

export function formatAuditMetadataEntries(
	metadata: Record<string, unknown> | null
): Array<{ key: string; label: string; value: string }> {
	if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
		return [];
	}
	return Object.entries(metadata).map(([key, value]) => ({
		key,
		label: formatMetadataKeyLabel(key),
		value: formatMetadataValue(value)
	}));
}
