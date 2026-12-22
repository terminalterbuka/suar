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

export async function listActiveAlertSnoozes(fetchFn: Fetch = fetch): Promise<AlertSnooze[]> {
	const res = await fetchFn('/api/v1/alerts/snoozes', {
		credentials: 'include'
	});
	if (!res.ok) {
		throw new Error(`Failed to load alert snoozes (${res.status})`);
	}
	const data = (await res.json()) as { snoozes?: AlertSnooze[] };
	return data.snoozes ?? [];
}

export async function createAlertSnooze(
	input: CreateAlertSnoozeInput,
	fetchFn: Fetch = fetch
): Promise<AlertSnooze> {
	const res = await fetchFn('/api/v1/alerts/snoozes', {
		method: 'POST',
		credentials: 'include',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({
			scopeType: input.scopeType,
			targetId: input.targetId,
			durationMinutes: input.durationMinutes,
			reason: (input.reason ?? '').trim()
		})
	});
	if (!res.ok) {
		throw new Error(`Failed to create alert snooze (${res.status})`);
	}
	return (await res.json()) as AlertSnooze;
}

export async function clearAlertSnooze(id: number, fetchFn: Fetch = fetch): Promise<AlertSnooze> {
	const res = await fetchFn(`/api/v1/alerts/snoozes/${id}`, {
		method: 'DELETE',
		credentials: 'include'
	});
	if (!res.ok) {
		throw new Error(`Failed to clear alert snooze (${res.status})`);
	}
	return (await res.json()) as AlertSnooze;
}
