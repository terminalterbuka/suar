import { describe, expect, it } from 'vitest';
import { formatAuditAction, formatAuditCategory } from './format';

describe('audit action formatter', () => {
	it('maps known IAM, auth, terminal, logs, files, and monitoring codes to human labels', () => {
		expect(formatAuditAction('auth.password_changed')).toBe('Password changed');
		expect(formatAuditAction('users.created')).toBe('User created');
		expect(formatAuditAction('users.role_updated')).toBe('Role updated');
		expect(formatAuditAction('users.disabled')).toBe('User disabled');
		expect(formatAuditAction('users.enabled')).toBe('User enabled');
		expect(formatAuditAction('users.password_reset')).toBe('Password reset');
		expect(formatAuditAction('users.sessions_revoked')).toBe('Sessions revoked');
		expect(formatAuditAction('terminal.session.open')).toBe('Terminal opened');
		expect(formatAuditAction('terminal.session.close')).toBe('Terminal closed');
		expect(formatAuditAction('logs.snapshot.read')).toBe('Logs viewed');
		expect(formatAuditAction('files.upload')).toBe('File uploaded');
		expect(formatAuditAction('monitoring.refresh.completed')).toBe('Monitoring completed');
	});

	it('formats unknown dotted actions deterministically without raw dots', () => {
		expect(formatAuditAction('alerts.rule_triggered')).toBe('Alerts rule triggered');
		expect(formatAuditAction('')).toBe('Unknown action');
	});

	it('formats category labels cleanly', () => {
		expect(formatAuditCategory('users')).toBe('Users');
		expect(formatAuditCategory('auth')).toBe('Authentication');
		expect(formatAuditCategory('server_group')).toBe('Server groups');
	});
});
