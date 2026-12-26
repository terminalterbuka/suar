import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import {
	createAlertRoutingRule,
	deleteAlertRoutingRule,
	listAlertRoutingRules,
	updateAlertRoutingRule,
	type AlertRoutingRule,
	type AlertRoutingRuleInput
} from './alertRouting';
import {
	createAlertChannel,
	formatAlertApiError,
	formatChannelKind,
	testAlertChannel,
	updateAlertChannel
} from '$lib/alerts/client';

const sampleRule: AlertRoutingRule = {
	id: 11,
	name: 'Prod Critical -> ntfy',
	enabled: true,
	priority: 10,
	channel_id: 3,
	channel_name: 'Ops ntfy',
	channel_kind: 'ntfy',
	severities: ['critical'],
	group_id: 7,
	group_name: 'Production',
	stop_on_match: true,
	created_by: 1,
	created_at: '2026-12-01T00:00:00Z',
	updated_at: '2026-12-01T00:00:00Z'
};

describe('alertRouting API client', () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('lists routing rules and defaults to empty array when rules is absent', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ rules: [sampleRule] }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({}), {
					status: 200,
					headers: { 'Content-Type': 'application/json' }
				})
			);
		vi.stubGlobal('fetch', fetchMock);

		const rules = await listAlertRoutingRules();
		expect(rules).toEqual([sampleRule]);
		expect(fetchMock).toHaveBeenNthCalledWith(
			1,
			'/api/v1/alerts/routing-rules',
			expect.objectContaining({ headers: { Accept: 'application/json' } })
		);

		const empty = await listAlertRoutingRules();
		expect(empty).toEqual([]);
	});

	it('creates, updates, and deletes routing rules', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ rule: sampleRule }), {
					status: 201,
					headers: { 'Content-Type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ rule: { ...sampleRule, priority: 20 } }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		const input: AlertRoutingRuleInput = {
			name: 'Prod Critical -> ntfy',
			enabled: true,
			priority: 10,
			channel_id: 3,
			severities: ['critical'],
			group_id: 7,
			stop_on_match: true
		};

		const created = await createAlertRoutingRule(input);
		expect(created.id).toBe(11);
		expect(fetchMock).toHaveBeenNthCalledWith(
			1,
			'/api/v1/alerts/routing-rules',
			expect.objectContaining({ method: 'POST', body: JSON.stringify(input) })
		);

		const updated = await updateAlertRoutingRule(11, { ...input, priority: 20 });
		expect(updated.priority).toBe(20);
		expect(fetchMock).toHaveBeenNthCalledWith(
			2,
			'/api/v1/alerts/routing-rules/11',
			expect.objectContaining({ method: 'PUT' })
		);

		await deleteAlertRoutingRule(11);
		expect(fetchMock).toHaveBeenNthCalledWith(
			3,
			'/api/v1/alerts/routing-rules/11',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('propagates ApiError on failure', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ error: 'audit_unavailable', message: 'Audit offline' }), {
					status: 503,
					headers: { 'Content-Type': 'application/json' }
				})
			)
		);

		await expect(
			createAlertRoutingRule({
				name: 'Rule',
				enabled: true,
				priority: 100,
				channel_id: 1,
				severities: [],
				group_id: null,
				stop_on_match: false
			})
		).rejects.toBeInstanceOf(ApiError);
	});
});

describe('ntfy & SMTP alert channel client helpers', () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('formats channel kinds and audit_unavailable error', () => {
		expect(formatChannelKind('ntfy')).toBe('ntfy');
		expect(formatChannelKind('smtp')).toBe('SMTP');
		expect(formatChannelKind('telegram')).toBe('Telegram');
		expect(formatChannelKind('webhook')).toBe('Webhook');

		const auditErr = new ApiError(503, 'audit_unavailable', 'Audit store offline');
		expect(formatAlertApiError(auditErr, 'Fallback')).toBe(
			'Audit logging is temporarily unavailable. Please try again shortly.'
		);
	});

	it('sends ntfy & SMTP channel create/update/test requests cleanly', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						channel: {
							id: 21,
							name: 'Ops ntfy',
							kind: 'ntfy',
							enabled: true,
							targetHint: 'https://ntfy.sh/suar-ops',
							hasSecret: true,
							ntfy: {
								server_url: 'https://ntfy.sh',
								topic: 'suar-ops',
								auth_mode: 'bearer',
								has_secret: true
							},
							createdAt: '2026-12-01T00:00:00Z',
							updatedAt: '2026-12-01T00:00:00Z'
						}
					}),
					{ status: 201, headers: { 'Content-Type': 'application/json' } }
				)
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						channel: {
							id: 22,
							name: 'Ops SMTP',
							kind: 'smtp',
							enabled: true,
							targetHint: 'smtp.example.com:587 (2 recipients)',
							hasSecret: false,
							smtp: {
								host: 'smtp.example.com',
								port: 587,
								tls_mode: 'starttls',
								from_address: 'alerts@example.com',
								to_addresses: ['oncall@example.com'],
								subject_prefix: '[Suar]',
								has_password: false
							},
							createdAt: '2026-12-01T00:00:00Z',
							updatedAt: '2026-12-01T00:00:00Z'
						}
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				)
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({ ok: true, status: 'sent', httpStatus: 200, latencyMs: 142, error: '' }),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				)
			);
		vi.stubGlobal('fetch', fetchMock);

		const created = await createAlertChannel({
			name: 'Ops ntfy',
			kind: 'ntfy',
			enabled: true,
			ntfy: {
				server_url: 'https://ntfy.sh',
				topic: 'suar-ops',
				auth_mode: 'bearer',
				secret: 'tk_secret'
			}
		});
		expect(created.ntfy?.has_secret).toBe(true);

		const updated = await updateAlertChannel(22, {
			name: 'Ops SMTP',
			kind: 'smtp',
			enabled: true,
			smtp: {
				host: 'smtp.example.com',
				port: 587,
				tls_mode: 'starttls',
				clear_password: true,
				from_address: 'alerts@example.com',
				to_addresses: ['oncall@example.com'],
				subject_prefix: '[Suar]'
			}
		});
		expect(updated.smtp?.has_password).toBe(false);

		const testRes = await testAlertChannel(21);
		expect(testRes).toEqual({
			ok: true,
			status: 'sent',
			httpStatus: 200,
			latencyMs: 142,
			error: ''
		});
	});
});
