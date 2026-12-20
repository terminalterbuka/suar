import { describe, expect, it, vi } from 'vitest';
import { fetchRadarSnapshot, type RadarSnapshot } from './radar';

function mockOk(payload: RadarSnapshot) {
	return vi.fn(async () => ({
		ok: true,
		status: 200,
		json: async () => payload
	})) as unknown as typeof fetch;
}

const emptySnapshot: RadarSnapshot = {
	generatedAt: '2026-12-20T12:00:00Z',
	poller: {
		enabled: true,
		status: 'running',
		intervalSeconds: 30,
		staleAfterSeconds: 120,
		inflight: 0
	},
	summary: { total: 0, online: 0, warning: 0, offline: 0, paused: 0, unknown: 0 },
	groups: [],
	nodes: []
};

describe('fetchRadarSnapshot', () => {
	it('calls /api/v1/radar/snapshot without query string by default', async () => {
		const fetchFn = mockOk(emptySnapshot);
		const result = await fetchRadarSnapshot(undefined, { fetchFn });
		expect(result.summary.total).toBe(0);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/radar/snapshot',
			expect.objectContaining({ headers: expect.objectContaining({ Accept: 'application/json' }) })
		);
	});

	it('encodes groupId, tag, and status filters and omits status=all', async () => {
		const fetchFn = mockOk(emptySnapshot);
		await fetchRadarSnapshot(
			{ groupId: 7, tag: ' prod ', status: 'issues' },
			{ fetchFn, background: true }
		);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/radar/snapshot?groupId=7&tag=prod&status=issues',
			expect.objectContaining({
				headers: expect.objectContaining({
					Accept: 'application/json',
					'X-Suar-Background': '1'
				})
			})
		);

		await fetchRadarSnapshot({ status: 'all' }, { fetchFn });
		expect(fetchFn).toHaveBeenLastCalledWith('/api/v1/radar/snapshot', expect.anything());
	});

	it('forwards AbortSignal to fetch', async () => {
		const fetchFn = mockOk(emptySnapshot);
		const controller = new AbortController();
		await fetchRadarSnapshot({}, { fetchFn, signal: controller.signal });
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/radar/snapshot',
			expect.objectContaining({ signal: controller.signal })
		);
	});
});
