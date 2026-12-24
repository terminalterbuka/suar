import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	formatDeviceHealth,
	formatOverallStorageStatus,
	formatStorageApiError,
	getServerStorage,
	getStorageSummary,
	refreshServerStorage,
	StorageApiError
} from './storage';
import { invalidateCurrentUserCache, registerUnauthorizedHandler } from '$lib/api/client';

describe('storage API client', () => {
	afterEach(() => {
		invalidateCurrentUserCache();
		vi.restoreAllMocks();
	});

	it('fetches server storage, summary, and refreshes storage', async () => {
		const snap = {
			collected: true,
			serverId: 7,
			overallStatus: 'healthy',
			zfsCapability: 'available',
			mdadmCapability: 'unsupported',
			smartCapability: 'available',
			zfsPoolCount: 1,
			zfsDegradedCount: 0,
			mdadmArrayCount: 0,
			mdadmDegradedCount: 0,
			smartDeviceCount: 2,
			smartFailingCount: 0,
			smartStandbyCount: 0,
			errorSummary: '',
			collectedAt: '2026-12-24T10:00:00Z',
			payload: {
				schemaVersion: 1,
				zfs: { capability: 'available', pools: [] },
				mdadm: { capability: 'unsupported', arrays: [] },
				smart: { capability: 'available', devices: [] }
			}
		};
		const summary = {
			counts: {
				total: 1,
				healthy: 1,
				degraded: 0,
				failing: 0,
				permissionDenied: 0,
				unsupported: 0,
				error: 0,
				unknown: 0
			},
			items: []
		};
		const fetchFn = vi
			.fn()
			.mockResolvedValueOnce(new Response(JSON.stringify(snap), { status: 200 }))
			.mockResolvedValueOnce(new Response(JSON.stringify(summary), { status: 200 }))
			.mockResolvedValueOnce(new Response(JSON.stringify(snap), { status: 200 }));

		await expect(getServerStorage(7, fetchFn)).resolves.toMatchObject({ serverId: 7, overallStatus: 'healthy' });
		await expect(getStorageSummary(fetchFn)).resolves.toMatchObject({ counts: { total: 1, healthy: 1 } });
		await expect(refreshServerStorage(7, fetchFn)).resolves.toMatchObject({ collected: true });
		expect(fetchFn.mock.calls[2]?.[1]).toMatchObject({ method: 'POST' });
	});

	it('parses 429 Retry-After header and JSON fallback', async () => {
		const fetchHeader = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({ error: { code: 'rate_limited', message: 'slow down' } }),
				{ status: 429, headers: { 'Retry-After': '25' } }
			)
		);
		await expect(refreshServerStorage(1, fetchHeader)).rejects.toMatchObject({
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 25
		});

		const fetchBody = vi.fn().mockResolvedValue(
			new Response(
				JSON.stringify({ error: { code: 'rate_limited', message: 'slow down', retryAfterSeconds: 12 } }),
				{ status: 429 }
			)
		);
		await expect(refreshServerStorage(1, fetchBody)).rejects.toMatchObject({
			status: 429,
			retryAfterSeconds: 12
		});
	});

	it('triggers unauthorized handler on 401 and wraps network/502/503 errors', async () => {
		const onUnauth = vi.fn();
		const unregister = registerUnauthorizedHandler(onUnauth);
		try {
			const fetch401 = vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'expired' } }), {
					status: 401
				})
			);
			await expect(getServerStorage(1, fetch401)).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
			expect(onUnauth).toHaveBeenCalledTimes(1);

			// Second 401 is deduplicated while unauthorizedNotified is set.
			await expect(getServerStorage(1, fetch401)).rejects.toMatchObject({ status: 401 });
			expect(onUnauth).toHaveBeenCalledTimes(1);
		} finally {
			unregister();
		}

		const fetchNet = vi.fn().mockRejectedValue(new Error('offline'));
		await expect(getServerStorage(1, fetchNet)).rejects.toMatchObject({ status: 0, code: 'network_error' });

		expect(formatStorageApiError(new StorageApiError(429, 'rate_limited', 'limit', 15))).toContain('15s');
		expect(formatStorageApiError(new StorageApiError(429, 'rate_limited', 'limit'))).toContain('Rate limited');
		expect(formatStorageApiError(new StorageApiError(502, 'storage_refresh_failed', ''))).toContain('Failed to collect');
		expect(formatStorageApiError(new StorageApiError(503, 'storage_unavailable', ''))).toContain('temporarily unavailable');
		expect(formatStorageApiError(new StorageApiError(403, 'forbidden', ''))).toContain('permission');
		expect(formatStorageApiError(new Error('boom'))).toBe('boom');
		expect(formatStorageApiError('unknown')).toBe('Storage health request failed.');
	});

	it('formats overall storage status and device health labels', () => {
		expect(formatOverallStorageStatus('healthy')).toBe('Healthy');
		expect(formatOverallStorageStatus('degraded')).toBe('Degraded');
		expect(formatOverallStorageStatus('failing')).toBe('Failing');
		expect(formatOverallStorageStatus('permission_denied')).toBe('Permission required');
		expect(formatOverallStorageStatus('unsupported')).toBe('Not supported');
		expect(formatOverallStorageStatus('error')).toBe('Error');
		expect(formatOverallStorageStatus('unknown')).toBe('Pending');

		expect(formatDeviceHealth('passed')).toBe('Passed');
		expect(formatDeviceHealth('warning')).toBe('Warning');
		expect(formatDeviceHealth('failed')).toBe('Failed');
		expect(formatDeviceHealth('standby')).toBe('Standby');
		expect(formatDeviceHealth('unknown')).toBe('Unknown');
	});
});
