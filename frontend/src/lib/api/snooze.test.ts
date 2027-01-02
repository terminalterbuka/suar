import { describe, expect, it, vi } from 'vitest';
import { clearAlertSnooze, createAlertSnooze, listActiveAlertSnoozes } from './snooze';

describe('alert snooze API client', () => {
	it('lists active alert snoozes and forwards X-Suar-Background: 1 when background=true', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ snoozes: [{ id: 1, scopeType: 'server', targetId: 2 }] }), {
				status: 200
			})
		);
		const res = await listActiveAlertSnoozes(fetchMock as unknown as typeof fetch);
		expect(res).toHaveLength(1);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/alerts/snoozes',
			expect.objectContaining({ headers: expect.objectContaining({ Accept: 'application/json' }) })
		);

		fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ snoozes: [] }), { status: 200 }));
		await listActiveAlertSnoozes(fetchMock as unknown as typeof fetch, { background: true });
		expect(fetchMock).toHaveBeenLastCalledWith(
			'/api/v1/alerts/snoozes',
			expect.objectContaining({
				headers: expect.objectContaining({
					Accept: 'application/json',
					'X-Suar-Background': '1'
				})
			})
		);
	});

	it('creates a snooze with trimmed reason and nullable durationMinutes', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ id: 5, scopeType: 'server', targetId: 2, expiresAt: null }), {
				status: 201
			})
		);
		const res = await createAlertSnooze(
			{ scopeType: 'server', targetId: 2, durationMinutes: null, reason: '  patching  ' },
			fetchMock as unknown as typeof fetch
		);
		expect(res.id).toBe(5);
		const [, init] = fetchMock.mock.calls[0];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			scopeType: 'server',
			targetId: 2,
			durationMinutes: null,
			reason: 'patching'
		});
	});

	it('clears a snooze by id', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ id: 5, clearedAt: '2026-12-23T01:00:00Z' }), { status: 200 })
		);
		await clearAlertSnooze(5, fetchMock as unknown as typeof fetch);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/alerts/snoozes/5',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('throws on non-OK responses and handles missing snoozes array', async () => {
		const emptyList = vi.fn().mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));
		expect(await listActiveAlertSnoozes(emptyList as unknown as typeof fetch)).toEqual([]);

		const fail500 = vi.fn().mockResolvedValue(new Response('err', { status: 500 }));
		await expect(listActiveAlertSnoozes(fail500 as unknown as typeof fetch)).rejects.toThrow('500');
		await expect(
			createAlertSnooze({ scopeType: 'server', targetId: 1, durationMinutes: 30 }, fail500 as unknown as typeof fetch)
		).rejects.toThrow('500');
		await expect(clearAlertSnooze(1, fail500 as unknown as typeof fetch)).rejects.toThrow('500');
	});
});
