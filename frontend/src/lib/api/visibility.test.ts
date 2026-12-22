import { describe, expect, it, vi } from 'vitest';
import { setServerVisibility } from './client';

describe('setServerVisibility', () => {
	it('sends PATCH /api/v1/servers/{id}/visibility with hiddenFromFleet payload', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ id: 7, hiddenFromFleet: true }), {
				status: 200,
				headers: { 'Content-Type': 'application/json' }
			})
		);

		const res = await setServerVisibility(7, true, fetchMock as unknown as typeof fetch);
		expect(res.hiddenFromFleet).toBe(true);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toContain('/servers/7/visibility');
		expect(init?.method).toBe('PATCH');
		expect(JSON.parse(String(init?.body))).toEqual({ hiddenFromFleet: true });
	});
});
