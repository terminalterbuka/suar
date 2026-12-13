const ACTION_LABELS: Record<string, string> = {
	'auth.login': 'Signed in',
	'auth.logout': 'Signed out',
	'auth.password_changed': 'Password changed',
	'auth.2fa.enabled': 'Two-factor enabled',
	'auth.2fa.disabled': 'Two-factor disabled',
	'auth.2fa.recovery_regenerated': 'Recovery codes regenerated',
	'auth.2fa.recovery_used': 'Recovery code used',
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
	'ssh_keys.created': 'SSH key imported',
	'ssh_keys.generated': 'SSH key generated',
	'ssh_keys.updated': 'SSH key updated',
	'ssh_keys.rotated': 'SSH key rotated',
	'ssh_keys.deleted': 'SSH key deleted'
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
	ssh_keys: 'SSH Keys'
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

export function formatAuditCategory(category: string): string {
	const trimmed = category.trim();
	if (!trimmed) return 'All actions';
	return CATEGORY_LABELS[trimmed] ?? formatAuditAction(trimmed);
}
