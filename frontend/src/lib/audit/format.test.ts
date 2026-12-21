import { describe, expect, it } from 'vitest';
import { formatAuditAction, formatAuditCategory, formatAuditMetadataEntries } from './format';

describe('audit action formatter', () => {
	it('maps known IAM, auth, terminal, logs, files, and monitoring codes to human labels', () => {
		expect(formatAuditAction('auth.password_changed')).toBe('Password changed');
		expect(formatAuditAction('auth.2fa.enabled')).toBe('Two-factor enabled');
		expect(formatAuditAction('auth.2fa.disabled')).toBe('Two-factor disabled');
		expect(formatAuditAction('auth.2fa.recovery_regenerated')).toBe('Recovery codes regenerated');
		expect(formatAuditAction('auth.2fa.recovery_used')).toBe('Recovery code used');
		expect(formatAuditAction('auth.session.revoke')).toBe('Session revoked');
		expect(formatAuditAction('auth.session.revoke_others')).toBe('Other sessions signed out');
		expect(formatAuditAction('users.created')).toBe('User created');
		expect(formatAuditAction('users.role_updated')).toBe('Role updated');
		expect(formatAuditAction('users.disabled')).toBe('User disabled');
		expect(formatAuditAction('users.enabled')).toBe('User enabled');
		expect(formatAuditAction('users.password_reset')).toBe('Password reset');
		expect(formatAuditAction('users.sessions_revoked')).toBe('Sessions revoked');
		expect(formatAuditAction('users.2fa_reset')).toBe('User two-factor reset');
		expect(formatAuditAction('users.scope_updated')).toBe('User access scope updated');
		expect(formatAuditAction('terminal.session.open')).toBe('Terminal opened');
		expect(formatAuditAction('terminal.session.close')).toBe('Terminal closed');
		expect(formatAuditAction('logs.snapshot.read')).toBe('Logs viewed');
		expect(formatAuditAction('logs.archives.list')).toBe('Log archives listed');
		expect(formatAuditAction('files.upload')).toBe('File uploaded');
		expect(formatAuditAction('monitoring.refresh.completed')).toBe('Monitoring completed');
		expect(formatAuditAction('alerts.channel.created')).toBe('Alert channel created');
		expect(formatAuditAction('alerts.channel.updated')).toBe('Alert channel updated');
		expect(formatAuditAction('alerts.channel.deleted')).toBe('Alert channel deleted');
		expect(formatAuditAction('alerts.channel.tested')).toBe('Alert test sent');
		expect(formatAuditAction('alerts.rule.created')).toBe('Alert rule created');
		expect(formatAuditAction('alerts.rule.updated')).toBe('Alert rule updated');
		expect(formatAuditAction('alerts.rule.deleted')).toBe('Alert rule deleted');
		expect(formatAuditAction('alerts.state.acknowledged')).toBe('Alert acknowledged');
		expect(formatAuditAction('runtime.service.action')).toBe('Service action executed');
		expect(formatAuditAction('runtime.container.action')).toBe('Container action executed');
		expect(formatAuditAction('runbooks.created')).toBe('Runbook created');
		expect(formatAuditAction('runbooks.updated')).toBe('Runbook updated');
		expect(formatAuditAction('runbooks.deleted')).toBe('Runbook deleted');
		expect(formatAuditAction('runbooks.executed')).toBe('Runbook executed');
		expect(formatAuditAction('runbooks.run.canceled')).toBe('Runbook run canceled');
		expect(formatAuditAction('ssh_keys.created')).toBe('SSH key imported');
		expect(formatAuditAction('ssh_keys.generated')).toBe('SSH key generated');
		expect(formatAuditAction('ssh_keys.updated')).toBe('SSH key updated');
		expect(formatAuditAction('ssh_keys.rotated')).toBe('SSH key rotated');
		expect(formatAuditAction('ssh_keys.deleted')).toBe('SSH key deleted');
		expect(formatAuditAction('triage.run.started')).toBe('Triage run started');
		expect(formatAuditAction('triage.run.completed')).toBe('Triage run completed');
		expect(formatAuditAction('triage.schedule.created')).toBe('Triage schedule created');
		expect(formatAuditAction('triage.schedule.updated')).toBe('Triage schedule updated');
		expect(formatAuditAction('triage.schedule.deleted')).toBe('Triage schedule deleted');
		expect(formatAuditAction('triage.schedule.executed')).toBe('Triage schedule executed');
	});

	it('formats unknown dotted actions deterministically without raw dots', () => {
		expect(formatAuditAction('alerts.rule_triggered')).toBe('Alerts rule triggered');
		expect(formatAuditAction('')).toBe('Unknown action');
	});

	it('formats category labels cleanly', () => {
		expect(formatAuditCategory('users')).toBe('Users');
		expect(formatAuditCategory('auth')).toBe('Authentication');
		expect(formatAuditCategory('server_group')).toBe('Server groups');
		expect(formatAuditCategory('alerts')).toBe('Alerts');
		expect(formatAuditCategory('runtime')).toBe('Runtime');
		expect(formatAuditCategory('runbooks')).toBe('Runbooks');
		expect(formatAuditCategory('ssh_keys')).toBe('SSH Keys');
		expect(formatAuditCategory('triage')).toBe('Diagnostics & Triage');
	});

	it('formats audit metadata entries with readable labels, acronyms, and safe plain values', () => {
		expect(formatAuditMetadataEntries(null)).toEqual([]);
		expect(formatAuditMetadataEntries({})).toEqual([]);

		expect(
			formatAuditMetadataEntries({
				targetUsername: 'carol',
				userId: 42,
				serverIDs: [1, 2, 3],
				HTTPServer: 'nginx',
				SSHKey: 'ed25519',
				ssh_key_id: 9,
				'2fa_enabled': true,
				httpStatus: 200,
				callbackUrl: 'https://example.test/hook',
				ip_address: '10.0.0.5',
				dryRun: false,
				emptyList: [],
				nested: { scope: 'prod' },
				scriptPayload: '<script>alert(1)</script>'
			})
		).toEqual([
			{ key: 'targetUsername', label: 'Target username', value: 'carol' },
			{ key: 'userId', label: 'User ID', value: '42' },
			{ key: 'serverIDs', label: 'Server IDs', value: '1, 2, 3' },
			{ key: 'HTTPServer', label: 'HTTP server', value: 'nginx' },
			{ key: 'SSHKey', label: 'SSH key', value: 'ed25519' },
			{ key: 'ssh_key_id', label: 'SSH key ID', value: '9' },
			{ key: '2fa_enabled', label: '2FA enabled', value: 'Yes' },
			{ key: 'httpStatus', label: 'HTTP status', value: '200' },
			{ key: 'callbackUrl', label: 'Callback URL', value: 'https://example.test/hook' },
			{ key: 'ip_address', label: 'IP address', value: '10.0.0.5' },
			{ key: 'dryRun', label: 'Dry run', value: 'No' },
			{ key: 'emptyList', label: 'Empty list', value: 'None' },
			{ key: 'nested', label: 'Nested', value: '{"scope":"prod"}' },
			{ key: 'scriptPayload', label: 'Script payload', value: '<script>alert(1)</script>' }
		]);
	});
});
