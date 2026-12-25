export type WatchlistRuntime = 'systemd' | 'docker' | 'podman';
export type WatchlistMode = 'inherit' | 'override';
export type ServiceHealthStatus =
	| 'active'
	| 'inactive'
	| 'failed'
	| 'not_found'
	| 'unavailable'
	| 'unknown';

export const MAX_WATCHLIST_ITEMS = 30;
const UNIT_NAME_REGEX = /^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$/;

export interface WatchlistItem {
	id?: number;
	scopeType?: 'server' | 'group';
	targetId?: number;
	runtime: WatchlistRuntime;
	unitName: string;
	displayName: string;
	enabled: boolean;
	source?: 'server' | 'group';
}

export interface WatchlistItemInput {
	runtime: WatchlistRuntime;
	unitName: string;
	displayName?: string;
	enabled: boolean;
}

export interface ServiceStatus {
	serverId: number;
	runtime: WatchlistRuntime;
	unitName: string;
	status: ServiceHealthStatus;
	detail: string;
	checkedAt: string;
	changedAt: string;
}

export interface WatchlistSummary {
	total: number;
	active: number;
	down: number;
}

export interface ServerWatchlistResponse {
	serverId: number;
	watchlistMode: WatchlistMode;
	serverItems: WatchlistItem[];
	effectiveItems: WatchlistItem[];
	statuses: ServiceStatus[];
}

export interface GroupWatchlistResponse {
	groupId: number;
	items: WatchlistItem[];
}

type Fetch = typeof fetch;

/** Mirrors backend strict unit/container name allowlist to prevent command injection. */
export function validateWatchlistUnitName(name: string): string | null {
	const trimmed = name.trim();
	if (!trimmed) return 'Unit or container name is required.';
	if (trimmed.length > 128) return 'Name must be 128 characters or fewer.';
	if (trimmed.includes('..') || !UNIT_NAME_REGEX.test(trimmed)) {
		return 'Use only letters, numbers, @, ., _, :, or - (no spaces or shell characters).';
	}
	return null;
}

export async function getServerWatchlist(
	serverId: number,
	fetchFn: Fetch = fetch,
	init?: RequestInit
): Promise<ServerWatchlistResponse> {
	const res = await fetchFn(`/api/v1/servers/${serverId}/watchlist`, {
		credentials: 'include',
		...init
	});
	if (!res.ok) throw new Error(`Failed to load server watchlist (${res.status})`);
	return (await res.json()) as ServerWatchlistResponse;
}

export async function putServerWatchlist(
	serverId: number,
	payload: { watchlistMode: WatchlistMode; items: WatchlistItemInput[] },
	fetchFn: Fetch = fetch
): Promise<ServerWatchlistResponse> {
	const res = await fetchFn(`/api/v1/servers/${serverId}/watchlist`, {
		method: 'PUT',
		credentials: 'include',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(payload)
	});
	if (!res.ok) throw new Error(`Failed to save server watchlist (${res.status})`);
	return (await res.json()) as ServerWatchlistResponse;
}

export async function getGroupWatchlist(
	groupId: number,
	fetchFn: Fetch = fetch
): Promise<GroupWatchlistResponse> {
	const res = await fetchFn(`/api/v1/groups/${groupId}/watchlist`, { credentials: 'include' });
	if (!res.ok) throw new Error(`Failed to load group watchlist (${res.status})`);
	return (await res.json()) as GroupWatchlistResponse;
}

export async function putGroupWatchlist(
	groupId: number,
	payload: { items: WatchlistItemInput[] },
	fetchFn: Fetch = fetch
): Promise<GroupWatchlistResponse> {
	const res = await fetchFn(`/api/v1/groups/${groupId}/watchlist`, {
		method: 'PUT',
		credentials: 'include',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(payload)
	});
	if (!res.ok) throw new Error(`Failed to save group watchlist (${res.status})`);
	return (await res.json()) as GroupWatchlistResponse;
}
