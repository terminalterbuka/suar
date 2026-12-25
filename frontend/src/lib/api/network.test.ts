import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	buildBaselineFromExposedSockets,
	formatBindScope,
	formatFirewallBackend,
	formatFirewallStatus,
	formatNetworkApiError,
	formatOverallNetworkStatus,
	getNetworkSummary,
	getServerNetwork,
	NetworkApiError,
	refreshServerNetwork,
	updateServerNetworkBaseline,
	type ServerNetworkResponse
} from './network';
import { invalidateCurrentUserCache, registerUnauthorizedHandler } from '$lib/api/client';

const sampleSnapshot: ServerNetworkResponse = {
	collected: true,
	serverId: 9,
	overallStatus: 'healthy',
	socketsCapability: 'available',
	firewallCapability: 'available',
	firewallBackend: 'ufw',
	firewallStatus: 'active',
	totalListeningCount: 2,
	wildcardPortCount: 1,
	publicPortCount: 0,
	privatePortCount: 0,
	loopbackPortCount: 1,
	driftPortCount: 0,
	sensitiveExposedCount: 0,
	errorSummary: '',
	collectedAt: '2026-12-25T10:00:00Z',
	payload: {
		schemaVersion: 1,
		socketsCapability: 'available',
		processAttributionAvailable: true,
		sockets: [
			{
				protocol: 'tcp',
				address: '0.0.0.0',
				port: 22,
				scope: 'wildcard',
				process: 'sshd',
				pid: 500,
				unacknowledged: false
			}
		],
		driftPorts: [],
		firewall: {
			capability: 'available',
			backend: 'ufw',
			status: 'active',
			defaultIncoming: 'deny',
			ruleCount: 3
		}
	},
	baseline: {
		initialized: true,
		source: 'auto',
		updatedAt: '2026-12-25T10:00:00Z',
		entries: [{ protocol: 'tcp', port: 22, note: 'SSH' }]
	}
};

describe('network API client', () => {
	afterEach(() => {
		invalidateCurrentUserCache();
		vi.restoreAllMocks();
	});

	it('calls get, summary, refresh, and update baseline endpoints', async () => {
		const summary = {
			counts: {
				total: 1,
				healthy: 1,
				drift: 0,
				firewallInactive: 0,
				permissionDenied: 0,
				unsupported: 0,
				error: 0,
				unknown: 0
			},
			items: []
		};
		const fetchFn = vi
			.fn()
			.mockResolvedValueOnce(new Response(JSON.stringify(sampleSnapshot), { status: 200 }))
			.mockResolvedValueOnce(new Response(JSON.stringify(summary), { status: 200 }))
			.mockResolvedValueOnce(new Response(JSON.stringify(sampleSnapshot), { status: 200 }))
			.mockResolvedValueOnce(new Response(JSON.stringify(sampleSnapshot), { status: 200 }));

		await expect(getServerNetwork(9, fetchFn)).resolves.toMatchObject({
			serverId: 9,
			overallStatus: 'healthy'
		});
		await expect(getNetworkSummary(fetchFn)).resolves.toMatchObject({
			counts: { total: 1, healthy: 1 }
		});
		await expect(refreshServerNetwork(9, fetchFn)).resolves.toMatchObject({ collected: true });
		expect(fetchFn.mock.calls[2]?.[1]).toMatchObject({ method: 'POST' });

		const entries = [{ protocol: 'tcp' as const, port: 22, note: 'SSH' }];
		await expect(updateServerNetworkBaseline(9, entries, fetchFn)).resolves.toMatchObject({
			serverId: 9
		});
		expect(fetchFn.mock.calls[3]?.[0]).toContain('/servers/9/network/baseline');
		expect(fetchFn.mock.calls[3]?.[1]).toMatchObject({
			method: 'PUT',
			body: JSON.stringify({ entries })
		});
	});

	it('parses 429 Retry-After header and JSON retryAfterSeconds fallback', async () => {
		const fetchHeader = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({ error: { code: 'rate_limited', message: 'slow down' } }),
				{ status: 429, headers: { 'Retry-After': '24' } }
			)
		);
		await expect(refreshServerNetwork(1, fetchHeader)).rejects.toMatchObject({
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 24
		});

		const fetchBody = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({
					error: { code: 'rate_limited', message: 'slow down', retryAfterSeconds: 11 }
				}),
				{ status: 429 }
			)
		);
		await expect(refreshServerNetwork(1, fetchBody)).rejects.toMatchObject({
			status: 429,
			retryAfterSeconds: 11
		});
	});

	it('handles 400, 403, 502, 503, 401 and network errors cleanly', async () => {
		const onUnauth = vi.fn();
		const unregister = registerUnauthorizedHandler(onUnauth);
		try {
			const fetch401 = vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'expired' } }), {
					status: 401
				})
			);
			await expect(getServerNetwork(1, fetch401)).rejects.toMatchObject({
				status: 401,
				code: 'unauthorized'
			});
			expect(onUnauth).toHaveBeenCalledTimes(1);

			const fetch400 = vi.fn().mockResolvedValue(
				new Response(
					JSON.stringify({ error: { code: 'invalid_request', message: 'invalid port' } }),
					{ status: 400 }
				)
			);
			await expect(updateServerNetworkBaseline(1, [], fetch400)).rejects.toMatchObject({
				status: 400,
				code: 'invalid_request',
				message: 'invalid port'
			});
			expect(onUnauth).toHaveBeenCalledTimes(1);
		} finally {
			unregister();
		}

		const fetchNet = vi.fn().mockRejectedValue(new Error('offline'));
		await expect(getServerNetwork(1, fetchNet)).rejects.toMatchObject({
			status: 0,
			code: 'network_error'
		});

		expect(formatNetworkApiError(new NetworkApiError(429, 'rate_limited', 'limit', 15))).toContain('15s');
		expect(formatNetworkApiError(new NetworkApiError(429, 'rate_limited', 'limit'))).toContain('Rate limited');
		expect(formatNetworkApiError(new NetworkApiError(502, 'network_refresh_failed', ''))).toContain('Failed to collect');
		expect(formatNetworkApiError(new NetworkApiError(503, 'network_unavailable', ''))).toContain('temporarily unavailable');
		expect(formatNetworkApiError(new NetworkApiError(403, 'forbidden', ''))).toContain('permission');
		expect(formatNetworkApiError(new Error('boom'))).toBe('boom');
		expect(formatNetworkApiError('unknown')).toBe('Network exposure request failed.');
	});

	it('formats status, backend, firewall, and bind scope labels', () => {
		expect(formatOverallNetworkStatus('healthy')).toBe('Healthy');
		expect(formatOverallNetworkStatus('drift')).toBe('Port Drift');
		expect(formatOverallNetworkStatus('firewall_inactive')).toBe('Firewall Inactive');
		expect(formatOverallNetworkStatus('permission_denied')).toBe('Permission Denied');
		expect(formatOverallNetworkStatus('unsupported')).toBe('Unsupported');
		expect(formatOverallNetworkStatus('error')).toBe('Error');
		expect(formatOverallNetworkStatus('unknown')).toBe('Not Collected');

		expect(formatFirewallBackend('ufw')).toBe('ufw');
		expect(formatFirewallBackend('firewalld')).toBe('firewalld');
		expect(formatFirewallBackend('nftables')).toBe('nftables');
		expect(formatFirewallBackend('iptables')).toBe('iptables');
		expect(formatFirewallBackend('none')).toBe('No local firewall');

		expect(formatFirewallStatus('active')).toBe('Active');
		expect(formatFirewallStatus('inactive')).toBe('Inactive');
		expect(formatFirewallStatus('permission_denied')).toBe('Permission required');
		expect(formatFirewallStatus('unsupported')).toBe('No local firewall');
		expect(formatFirewallStatus('error')).toBe('Error');
		expect(formatFirewallStatus('unknown')).toBe('Unknown');

		expect(formatBindScope('wildcard')).toBe('Wildcard');
		expect(formatBindScope('public')).toBe('Public');
		expect(formatBindScope('private')).toBe('Private');
		expect(formatBindScope('loopback')).toBe('Loopback');
	});

	it('builds baseline from exposed sockets excluding UDP ephemeral >= 32768 and keeping notes', () => {
		const entries = buildBaselineFromExposedSockets(
			[
				{ protocol: 'tcp', address: '0.0.0.0', port: 443, scope: 'wildcard', unacknowledged: false },
				{ protocol: 'tcp', address: '0.0.0.0', port: 22, scope: 'wildcard', unacknowledged: false },
				{ protocol: 'tcp', address: '::', port: 22, scope: 'wildcard', unacknowledged: false },
				{ protocol: 'udp', address: '0.0.0.0', port: 53, scope: 'public', unacknowledged: true },
				{ protocol: 'udp', address: '0.0.0.0', port: 32768, scope: 'wildcard', unacknowledged: true },
				{ protocol: 'tcp', address: '0.0.0.0', port: 49152, scope: 'public', unacknowledged: true },
				{ protocol: 'tcp', address: '10.0.0.1', port: 5432, scope: 'private', unacknowledged: false },
				{ protocol: 'tcp', address: '127.0.0.1', port: 6379, scope: 'loopback', unacknowledged: false }
			],
			[{ protocol: 'tcp', port: 22, note: 'SSH bastion' }]
		);

		expect(entries).toEqual([
			{ protocol: 'tcp', port: 22, note: 'SSH bastion' },
			{ protocol: 'udp', port: 53 },
			{ protocol: 'tcp', port: 443 },
			{ protocol: 'tcp', port: 49152 }
		]);
	});
});
