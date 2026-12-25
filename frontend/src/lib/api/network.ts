// Typed client for Suar's Network Exposure & Firewall Visibility API
// (/api/v1/servers/{id}/network, /api/v1/network/summary).

import { API_BASE, notifyUnauthorizedIfSessionExpired } from '$lib/api/client';

export type NetworkCapabilityState = 'available' | 'unsupported' | 'permission_denied' | 'error';

export type NetworkBindScope = 'wildcard' | 'public' | 'private' | 'loopback';

export type NetworkFirewallBackend = 'ufw' | 'firewalld' | 'nftables' | 'iptables' | 'none';

export type NetworkFirewallStatus =
	| 'active'
	| 'inactive'
	| 'unsupported'
	| 'permission_denied'
	| 'error'
	| 'unknown';

export type NetworkOverallStatus =
	| 'unknown'
	| 'healthy'
	| 'drift'
	| 'firewall_inactive'
	| 'permission_denied'
	| 'unsupported'
	| 'error';

export interface ListeningSocket {
	protocol: 'tcp' | 'udp';
	address: string;
	interface?: string;
	port: number;
	scope: NetworkBindScope;
	process?: string;
	pid?: number;
	sensitiveLabel?: string;
	unacknowledged: boolean;
}

export interface FirewallInfo {
	capability: NetworkCapabilityState;
	backend: NetworkFirewallBackend;
	status: NetworkFirewallStatus;
	defaultIncoming?: string;
	ruleCount: number;
	detail?: string;
}

export interface NetworkBaselineEntry {
	protocol: 'tcp' | 'udp';
	port: number;
	note?: string;
}

export interface NetworkBaseline {
	initialized: boolean;
	source?: 'auto' | 'manual';
	updatedAt?: string;
	entries: NetworkBaselineEntry[];
}

export interface DriftPort {
	protocol: 'tcp' | 'udp';
	port: number;
	scope: NetworkBindScope;
	address: string;
	process?: string;
	sensitiveLabel?: string;
}

export interface NetworkSnapshotPayload {
	schemaVersion: number;
	socketsCapability: NetworkCapabilityState;
	processAttributionAvailable: boolean;
	sockets: ListeningSocket[];
	driftPorts: DriftPort[];
	firewall: FirewallInfo;
}

export interface ServerNetworkResponse {
	collected: boolean;
	serverId: number;
	overallStatus: NetworkOverallStatus;
	socketsCapability: NetworkCapabilityState;
	firewallCapability: NetworkCapabilityState;
	firewallBackend: NetworkFirewallBackend;
	firewallStatus: NetworkFirewallStatus;
	totalListeningCount: number;
	wildcardPortCount: number;
	publicPortCount: number;
	privatePortCount: number;
	loopbackPortCount: number;
	driftPortCount: number;
	sensitiveExposedCount: number;
	errorSummary: string;
	collectedAt: string | null;
	payload: NetworkSnapshotPayload;
	baseline: NetworkBaseline;
}

export interface NetworkSummaryCounts {
	total: number;
	healthy: number;
	drift: number;
	firewallInactive: number;
	permissionDenied: number;
	unsupported: number;
	error: number;
	unknown: number;
}

export interface ServerNetworkSummaryItem {
	serverId: number;
	overallStatus: NetworkOverallStatus;
	firewallBackend: NetworkFirewallBackend;
	firewallStatus: NetworkFirewallStatus;
	wildcardPortCount: number;
	publicPortCount: number;
	driftPortCount: number;
	sensitiveExposedCount: number;
	errorSummary: string;
	collectedAt: string;
}

export interface NetworkSummaryResponse {
	counts: NetworkSummaryCounts;
	items: ServerNetworkSummaryItem[];
}

export interface UpdateNetworkBaselineRequest {
	entries: NetworkBaselineEntry[];
}

export type FetchFn = typeof fetch;

export const UDP_EPHEMERAL_MIN_PORT = 32768;

/** Error raised by network exposure endpoints carrying HTTP status, code, and optional Retry-After seconds. */
export class NetworkApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly retryAfterSeconds: number | null = null
	) {
		super(message);
		this.name = 'NetworkApiError';
	}
}

function parseRetryAfterHeader(header: string | null): number | null {
	if (!header) return null;
	const trimmed = header.trim();
	if (!/^\d+$/.test(trimmed)) return null;
	const n = Number(trimmed);
	return Number.isFinite(n) && n > 0 ? Math.ceil(n) : null;
}

async function parseNetworkError(path: string, res: Response): Promise<NetworkApiError> {
	const body: unknown = await res.json().catch(() => null);
	let code = 'http_error';
	let message = `HTTP ${res.status}`;
	let retryAfter = parseRetryAfterHeader(res.headers.get('Retry-After'));

	if (typeof body === 'object' && body !== null) {
		const rawErr = 'error' in body ? body.error : undefined;
		if (typeof rawErr === 'object' && rawErr !== null) {
			if ('code' in rawErr && typeof rawErr.code === 'string') code = rawErr.code;
			if ('message' in rawErr && typeof rawErr.message === 'string') message = rawErr.message;
			if (
				retryAfter === null &&
				'retryAfterSeconds' in rawErr &&
				typeof rawErr.retryAfterSeconds === 'number' &&
				Number.isFinite(rawErr.retryAfterSeconds) &&
				rawErr.retryAfterSeconds > 0
			) {
				retryAfter = Math.ceil(rawErr.retryAfterSeconds);
			}
		}
	}

	if (res.status === 401) {
		notifyUnauthorizedIfSessionExpired(path, res.status, code);
	}
	return new NetworkApiError(res.status, code, message, retryAfter);
}

async function networkRequest<T>(
	path: string,
	init?: RequestInit,
	fetchFn: FetchFn = fetch
): Promise<T> {
	let res: Response;
	try {
		res = await fetchFn(`${API_BASE}${path}`, {
			credentials: 'same-origin',
			...init,
			headers: { Accept: 'application/json', ...init?.headers }
		});
	} catch (err) {
		const msg = err instanceof Error && err.message ? err.message : 'Unable to reach Suar API.';
		throw new NetworkApiError(0, 'network_error', msg);
	}
	if (!res.ok) {
		throw await parseNetworkError(path, res);
	}
	return (await res.json()) as T;
}

export function formatNetworkApiError(
	err: unknown,
	fallback = 'Network exposure request failed.'
): string {
	if (err instanceof NetworkApiError) {
		if (err.status === 429) {
			return err.retryAfterSeconds
				? `Rate limited. Retry in ${err.retryAfterSeconds}s.`
				: 'Rate limited. Please wait before refreshing network exposure again.';
		}
		if (err.status === 502) {
			return err.message || 'Failed to collect network exposure from server.';
		}
		if (err.status === 503) {
			return err.message || 'Network exposure refresh is temporarily unavailable.';
		}
		if (err.status === 403 || err.code === 'forbidden') {
			return err.message || 'You do not have permission for this server.';
		}
		return err.message || fallback;
	}
	if (err instanceof Error && err.message.trim() !== '') {
		return err.message;
	}
	return fallback;
}

export function formatOverallNetworkStatus(status: NetworkOverallStatus): string {
	switch (status) {
		case 'healthy':
			return 'Healthy';
		case 'drift':
			return 'Port Drift';
		case 'firewall_inactive':
			return 'Firewall Inactive';
		case 'permission_denied':
			return 'Permission Denied';
		case 'unsupported':
			return 'Unsupported';
		case 'error':
			return 'Error';
		default:
			return 'Not Collected';
	}
}

export function formatFirewallBackend(backend: NetworkFirewallBackend): string {
	switch (backend) {
		case 'ufw':
			return 'ufw';
		case 'firewalld':
			return 'firewalld';
		case 'nftables':
			return 'nftables';
		case 'iptables':
			return 'iptables';
		default:
			return 'No local firewall';
	}
}

export function formatFirewallStatus(status: NetworkFirewallStatus): string {
	switch (status) {
		case 'active':
			return 'Active';
		case 'inactive':
			return 'Inactive';
		case 'permission_denied':
			return 'Permission required';
		case 'unsupported':
			return 'No local firewall';
		case 'error':
			return 'Error';
		default:
			return 'Unknown';
	}
}

export function formatBindScope(scope: NetworkBindScope): string {
	switch (scope) {
		case 'wildcard':
			return 'Wildcard';
		case 'public':
			return 'Public';
		case 'private':
			return 'Private';
		default:
			return 'Loopback';
	}
}

/**
 * Builds a normalized baseline entry list from currently exposed (wildcard/public)
 * sockets, excluding ephemeral UDP ports (>= 32768) and preserving existing notes.
 */
export function buildBaselineFromExposedSockets(
	sockets: ListeningSocket[],
	existingEntries: NetworkBaselineEntry[] = []
): NetworkBaselineEntry[] {
	const existingNotes = new Map<string, string>();
	for (const entry of existingEntries) {
		const key = `${entry.protocol.toLowerCase()}:${entry.port}`;
		if (entry.note && entry.note.trim() !== '') {
			existingNotes.set(key, entry.note.trim());
		}
	}

	const seen = new Set<string>();
	const result: NetworkBaselineEntry[] = [];
	for (const sock of sockets) {
		if (sock.scope !== 'wildcard' && sock.scope !== 'public') continue;
		const proto = sock.protocol === 'udp' ? 'udp' : 'tcp';
		if (proto === 'udp' && sock.port >= UDP_EPHEMERAL_MIN_PORT) continue;
		if (sock.port < 1 || sock.port > 65535) continue;
		const key = `${proto}:${sock.port}`;
		if (seen.has(key)) continue;
		seen.add(key);
		const note = existingNotes.get(key);
		result.push(note ? { protocol: proto, port: sock.port, note } : { protocol: proto, port: sock.port });
	}

	result.sort((a, b) => {
		if (a.port !== b.port) return a.port - b.port;
		return a.protocol.localeCompare(b.protocol);
	});
	return result;
}

export function getServerNetwork(
	serverId: number,
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<ServerNetworkResponse> {
	return networkRequest<ServerNetworkResponse>(`/servers/${serverId}/network`, init, fetchFn);
}

export function getNetworkSummary(
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<NetworkSummaryResponse> {
	return networkRequest<NetworkSummaryResponse>('/network/summary', init, fetchFn);
}

export function refreshServerNetwork(
	serverId: number,
	fetchFn: FetchFn = fetch
): Promise<ServerNetworkResponse> {
	return networkRequest<ServerNetworkResponse>(
		`/servers/${serverId}/network/refresh`,
		{ method: 'POST' },
		fetchFn
	);
}

export function updateServerNetworkBaseline(
	serverId: number,
	entries: NetworkBaselineEntry[],
	fetchFn: FetchFn = fetch
): Promise<ServerNetworkResponse> {
	const payload: UpdateNetworkBaselineRequest = { entries };
	return networkRequest<ServerNetworkResponse>(
		`/servers/${serverId}/network/baseline`,
		{
			method: 'PUT',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(payload)
		},
		fetchFn
	);
}
