import { describe, expect, it, vi } from 'vitest';
import { clearAlertSnooze, createAlertSnooze, listActiveAlertSnoozes } from './snooze';

describe('alert snooze API client', () => {
	it('lists active alert snoozes', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ snoozes: [{ id: 1, scopeType: 'server', targetId: 2 }] }), {
				status: 200
			})
		);
		const res = await listActiveAlertSnoozes(fetchMock as unknown as typeof fetch);
		expect(res).toHaveLength(1);
		expect(fetchMock).toHaveBeenCalledWith('/api/v1/alerts/snoozes', { credentials: 'include' });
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
		expect(fetchMock).toHaveBeenCalledWith('/api/v1/alerts/snoozes/5', {
			method: 'DELETE',
			credentials: 'include'
		});
	});
});
