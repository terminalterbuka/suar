// Typed client for atomic bulk server management endpoints (/api/v1/servers/bulk/*).

import { API_BASE, ApiError, notifyUnauthorizedIfSessionExpired } from '$lib/api/client';

export interface BulkServerResult {
	affected: number;
	serverIds: number[];
}

type FetchFn = typeof fetch;

async function bulkPost(
	path: string,
	body: unknown,
	fetchFn: FetchFn = fetch
): Promise<BulkServerResult> {
	const res = await fetchFn(`${API_BASE}${path}`, {
		method: 'POST',
		credentials: 'same-origin',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(body)
	});
	if (!res.ok) {
		const data: unknown = await res.json().catch(() => null);
		let code = 'http_error';
		let message = `HTTP ${res.status}`;
		if (typeof data === 'object' && data !== null && 'error' in data) {
			const e = data.error;
			if (typeof e === 'object' && e !== null) {
				if ('code' in e && typeof e.code === 'string') code = e.code;
				if ('message' in e && typeof e.message === 'string') message = e.message;
			}
		}
		if (res.status === 401) {
			notifyUnauthorizedIfSessionExpired(path, res.status, code);
		}
		throw new ApiError(res.status, code, message);
	}
	return (await res.json()) as BulkServerResult;
}

export function bulkSetFleetVisibility(
	serverIds: number[],
	hiddenFromFleet: boolean,
	fetchFn: FetchFn = fetch
): Promise<BulkServerResult> {
	return bulkPost('/servers/bulk/fleet-visibility', { serverIds, hiddenFromFleet }, fetchFn);
}

export function bulkAssignGroup(
	serverIds: number[],
	groupId: number | null,
	fetchFn: FetchFn = fetch
): Promise<BulkServerResult> {
	return bulkPost('/servers/bulk/group', { serverIds, groupId }, fetchFn);
}

export function bulkUpdateTags(
	serverIds: number[],
	addTagIds: number[],
	removeTagIds: number[],
	fetchFn: FetchFn = fetch
): Promise<BulkServerResult> {
	return bulkPost('/servers/bulk/tags', { serverIds, addTagIds, removeTagIds }, fetchFn);
}

export function bulkSnoozeServers(
	serverIds: number[],
	durationMinutes: number | null,
	reason: string,
	fetchFn: FetchFn = fetch
): Promise<BulkServerResult> {
	return bulkPost('/servers/bulk/snooze', { serverIds, durationMinutes, reason }, fetchFn);
}

export function bulkDeleteServers(
	serverIds: number[],
	fetchFn: FetchFn = fetch
): Promise<BulkServerResult> {
	return bulkPost('/servers/bulk/delete', { serverIds }, fetchFn);
}
