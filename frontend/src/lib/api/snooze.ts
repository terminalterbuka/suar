import { fetchApi, initForOptions, type RequestOptions } from '$lib/api/client';

export type AlertSnoozeScope = 'server' | 'group';

export interface AlertSnooze {
	id: number;
	scopeType: AlertSnoozeScope;
	targetId: number;
	targetName: string;
	reason: string;
	startsAt: string;
	expiresAt: string | null;
	createdBy?: number | null;
	createdAt: string;
	clearedAt?: string | null;
	clearedBy?: number | null;
}

export interface CreateAlertSnoozeInput {
	scopeType: AlertSnoozeScope;
	targetId: number;
	durationMinutes: number | null;
	reason?: string;
}

type Fetch = typeof fetch;

export async function listActiveAlertSnoozes(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<AlertSnooze[]> {
	const data = await fetchApi<{ snoozes?: AlertSnooze[] }>('/alerts/snoozes', fetchFn, {
		init: initForOptions(options)
	});
	return data?.snoozes ?? [];
}

export async function createAlertSnooze(
	input: CreateAlertSnoozeInput,
	fetchFn: Fetch = fetch
): Promise<AlertSnooze> {
	return fetchApi<AlertSnooze>('/alerts/snoozes', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				scopeType: input.scopeType,
				targetId: input.targetId,
				durationMinutes: input.durationMinutes,
				reason: (input.reason ?? '').trim()
			})
		}
	});
}

export async function clearAlertSnooze(id: number, fetchFn: Fetch = fetch): Promise<AlertSnooze> {
	return fetchApi<AlertSnooze>(`/alerts/snoozes/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}
