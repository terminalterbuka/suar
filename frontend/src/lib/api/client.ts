// Thin typed client for the Suar REST API (/api/v1).
// Business rules live in the backend; this module only transports data.

import { isManualSignOutInProgress } from '$lib/auth/session-marker';
import type {
	FleetOverviewResponse,
	FleetQueryParams,
	Group,
	RefreshAccepted,
	ServerMonitoringResponse,
	ServerOverviewResponse,
	Tag
} from '$lib/fleet/types';

export type {
	FleetOverviewResponse,
	FleetQueryParams,
	Group,
	OrgRef,
	RefreshAccepted,
	ServerMonitoringResponse,
	ServerOverviewResponse,
	Tag
} from '$lib/fleet/types';

export const API_BASE = '/api/v1';

export type CheckStatus = 'ok' | 'unavailable';

export interface HealthReport {
	status: CheckStatus;
	checks: Record<string, { status: CheckStatus }>;
	time: string;
}

export interface VersionInfo {
	name: string;
	version: string;
	commit: string;
	buildDate: string;
	goVersion: string;
}

export type AccessScope = 'all' | 'restricted';

export interface ScopeRef {
	id: number;
	name: string;
}

/** The authenticated identity the backend returns; never a password hash. */
export interface CurrentUser {
	id: number;
	username: string;
	role: 'admin' | 'operator' | 'viewer';
	is_owner?: boolean;
	createdAt: string;
	totpEnabled?: boolean;
	accessScope?: AccessScope;
	allowedGroups?: ScopeRef[];
	allowedTags?: ScopeRef[];
}

export type LoginResponse =
	| (CurrentUser & { mfaRequired?: false; user?: CurrentUser })
	| { mfaRequired: true; challengeToken: string; expiresAt: string };

/**
 * Identity plus the effective permissions the backend computes from the
 * current role on every /auth/me request. The list is display state for
 * the session only: it is never written to browser storage and never sent
 * back to the API, which re-derives authorization server-side.
 */
export interface CurrentUserWithPermissions extends CurrentUser {
	permissions: string[];
	session_id?: number;
	session_expires_at?: string;
	last_activity_at?: string;
	idle_timeout_seconds?: number;
}

/** Error raised for non-2xx responses, carrying the backend's stable error code. */
export class ApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly retryAfterSeconds?: number,
		readonly details?: Record<string, unknown>
	) {
		super(message);
		this.name = 'ApiError';
	}
}

type Fetch = typeof fetch;

// Only finite, non-negative numbers are usable retry hints. Anything else is
// dropped without changing the HTTP error itself.
function parseRetryAfter(value: unknown): number | undefined {
	if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return undefined;
	return value;
}

export interface RequestOptions {
	signal?: AbortSignal;
	background?: boolean;
}

export function initForOptions(options?: RequestOptions): RequestInit | undefined {
	if (!options?.signal && !options?.background) return undefined;
	const init: RequestInit = {};
	if (options.signal) init.signal = options.signal;
	if (options.background) init.headers = { 'X-Suar-Background': '1' };
	return init;
}

let unauthorizedHandler: (() => void) | null = null;
let activityHandler: (() => void) | null = null;

/** Registers the shell handler called when an authenticated API request returns 401 unauthorized. */
export function registerUnauthorizedHandler(handler: (() => void) | null): () => void {
	unauthorizedHandler = handler;
	return () => {
		if (unauthorizedHandler === handler) unauthorizedHandler = null;
	};
}

/** Registers a callback invoked whenever an interactive (non-background) API request succeeds. */
export function registerActivityHandler(handler: (() => void) | null): () => void {
	activityHandler = handler;
	return () => {
		if (activityHandler === handler) activityHandler = null;
	};
}

export function notifyUnauthorizedIfSessionExpired(path: string, status: number, code: string): void {
	if (status !== 401 || code !== 'unauthorized') return;
	if (path.startsWith('/auth/login') || path === '/auth/logout') return;
	if (isManualSignOutInProgress()) return;
	if (unauthorizedNotified) return;
	unauthorizedNotified = true;
	unauthorizedHandler?.();
}

function hasBackgroundHeader(headers?: HeadersInit): boolean {
	if (!headers) return false;
	if (headers instanceof Headers) return headers.get('X-Suar-Background') === '1';
	if (Array.isArray(headers)) {
		return headers.some(([k, v]) => k.toLowerCase() === 'x-suar-background' && v === '1');
	}
	return Object.entries(headers).some(
		([k, v]) => k.toLowerCase() === 'x-suar-background' && v === '1'
	);
}

function wasAborted(error: unknown): boolean {
	return typeof error === 'object' && error !== null && 'name' in error && error.name === 'AbortError';
}

function normalizeRequestHeaders(raw?: HeadersInit): Record<string, string> {
	const merged: Record<string, string> = { Accept: 'application/json' };
	if (!raw) return merged;
	if (raw instanceof Headers) {
		const copy = new Headers(raw);
		copy.forEach((value, key) => {
			if (key.toLowerCase() === 'accept') {
				merged.Accept = value;
			} else {
				merged[key] = value;
			}
		});
		return merged;
	}
	if (Array.isArray(raw)) {
		for (const [key, value] of raw) {
			if (key.toLowerCase() === 'accept') {
				merged.Accept = value;
			} else {
				merged[key] = value;
			}
		}
		return merged;
	}
	return { ...merged, ...raw };
}

export async function fetchApi<T>(
	path: string,
	fetchFn: Fetch = fetch,
	opts: { init?: RequestInit; acceptStatus?: number[] } = {}
): Promise<T> {
	const { init, acceptStatus = [] } = opts;
	const isBackground = hasBackgroundHeader(init?.headers);
	const headers = normalizeRequestHeaders(init?.headers);
	let res: Response;
	try {
		res = await fetchFn(API_BASE + path, {
			...init,
			headers
		});
	} catch (err) {
		if (wasAborted(err)) throw new ApiError(0, 'aborted', 'Request cancelled');
		throw new ApiError(0, 'network_error', 'Unable to reach the Suar API');
	}

	const body: unknown = await res.json().catch(() => null);

	if (!res.ok && !acceptStatus.includes(res.status)) {
		const bodyObj =
			typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : undefined;
		const envelope = bodyObj && 'error' in bodyObj ? bodyObj.error : undefined;
		const err =
			typeof envelope === 'object' && envelope !== null
				? (envelope as Record<string, unknown>)
				: undefined;
		const code =
			err && typeof err.code === 'string'
				? err.code
				: bodyObj && typeof bodyObj.code === 'string'
					? bodyObj.code
					: 'http_error';
		const message =
			err && typeof err.message === 'string'
				? err.message
				: typeof envelope === 'string' && envelope.trim() !== ''
					? envelope
					: `HTTP ${res.status}`;
		const retry =
			err && 'retryAfterSeconds' in err ? parseRetryAfter(err.retryAfterSeconds) : undefined;
		if (res.status === 401) {
			cachedCurrentUser = null;
			pendingCurrentUser = null;
		}
		notifyUnauthorizedIfSessionExpired(path, res.status, code);
		throw new ApiError(res.status, code, message, retry, bodyObj);
	}
	if (res.ok && !isBackground && !path.startsWith('/auth/login')) {
		activityHandler?.();
	}
	return body as T;
}

const request = fetchApi;

/** Fetches service health. A 503 carries a valid (unhealthy) report, so it is returned, not thrown. */
export function getHealth(fetchFn: Fetch = fetch): Promise<HealthReport> {
	return request<HealthReport>('/health', fetchFn, { acceptStatus: [503] });
}

export function getVersion(fetchFn: Fetch = fetch): Promise<VersionInfo> {
	return request<VersionInfo>('/version', fetchFn);
}

const CURRENT_USER_CACHE_TTL_MS = 30_000;
let cachedCurrentUser: { value: CurrentUserWithPermissions; expiresAt: number } | null = null;
let pendingCurrentUser: Promise<CurrentUserWithPermissions> | null = null;
let unauthorizedNotified = false;

/** Clears the short-lived in-memory /auth/me cache and resets the 401 dedup guard. */
export function invalidateCurrentUserCache(): void {
	cachedCurrentUser = null;
	pendingCurrentUser = null;
	unauthorizedNotified = false;
}

/** Authenticates and establishes the HttpOnly session cookie, or returns a 2FA challenge. */
export function login(
	username: string,
	password: string,
	fetchFn: Fetch = fetch
): Promise<LoginResponse> {
	invalidateCurrentUserCache();
	return request<LoginResponse>('/auth/login', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ username, password })
		}
	});
}

/** Invalidates the server-side session. */
export function logout(fetchFn: Fetch = fetch): Promise<void> {
	invalidateCurrentUserCache();
	return request<{ ok: boolean }>('/auth/logout', fetchFn, { init: { method: 'POST' } }).then(
		() => undefined
	);
}

/**
 * Returns the current identity with its effective permissions; rejects with
 * ApiError 401 when unauthenticated. Uses a 30s in-memory cache for the
 * default `fetch` so in-app navigation avoids redundant /auth/me waterfalls.
 */
export function getCurrentUser(
	fetchFn: Fetch = fetch,
	options?: { force?: boolean }
): Promise<CurrentUserWithPermissions> {
	const useCache = !options?.force && fetchFn === globalThis.fetch;
	if (useCache) {
		if (cachedCurrentUser && Date.now() < cachedCurrentUser.expiresAt) {
			return Promise.resolve(cachedCurrentUser.value);
		}
		if (pendingCurrentUser !== null) {
			return pendingCurrentUser;
		}
	}
	const req = request<CurrentUserWithPermissions>('/auth/me', fetchFn).then((user) => {
		if (useCache) {
			cachedCurrentUser = { value: user, expiresAt: Date.now() + CURRENT_USER_CACHE_TTL_MS };
		}
		return user;
	});
	if (useCache) {
		pendingCurrentUser = req.finally(() => {
			pendingCurrentUser = null;
		});
		return pendingCurrentUser;
	}
	return req;
}

export type AuthMethod = 'password' | 'ssh_key' | 'vault_key';
export type CredentialStatus = 'unset' | 'ok' | 'unavailable';
export type HostKeyStatus = 'untrusted' | 'trusted' | 'changed';
export type ServerStatus = 'unknown' | 'reachable' | 'unreachable';
export type PowerMode = 'auto' | 'manual_estimate' | 'disabled';
export type PowerSource = 'ipmi' | 'ups' | 'hwmon' | 'rapl' | 'estimated';

export interface ServerResponse {
	id: number;
	name: string;
	hostname: string;
	port: number;
	username: string;
	authMethod: AuthMethod;
	credentialStatus: CredentialStatus;
	sshKeyId?: number | null;
	sshKeyName?: string | null;
	sshKeyFingerprint?: string | null;
	jumpHostId?: number | null;
	jumpHostName?: string | null;
	jumpHostIds?: number[];
	powerMode?: PowerMode;
	idleWatts?: number | null;
	maxWatts?: number | null;
	hiddenFromFleet?: boolean;
	hostKeyStatus: HostKeyStatus;
	hostKeyAddedAt: string | null;
	os: string | null;
	kernel: string | null;
	architecture: string | null;
	remoteHostname: string | null;
	status: ServerStatus;
	lastTestedAt: string | null;
	security_grade?: 'A' | 'B' | 'C' | 'D' | 'F' | null;
	security_score?: number | null;
	security_open_critical?: number;
	security_open_high?: number;
	security_restricted_checks?: number;
	security_updates_pending?: number;
	reboot_required_since?: string | null;
	security_audited_at?: string | null;
	security_drift_detected?: boolean;
	security_persistence_drift?: boolean;
	authorized_keys_count?: number;
	auth_anomaly_detected?: boolean;
	auth_failed_logins_1h?: number;
	auth_guard_engine?: string;
	auth_audited_at?: string | null;
	jit_approval_required?: boolean;
	jit_max_duration_minutes?: number;
	jit_enforce_for_admins?: boolean;
	createdAt: string;
	updatedAt: string;
}

export interface CredentialInput {
	password?: string;
	privateKeyPEM?: string;
	passphrase?: string;
	sshKeyId?: number;
}

export interface CreateServerInput {
	name: string;
	hostname: string;
	port?: number;
	username: string;
	authMethod: AuthMethod;
	jumpHostId?: number | null;
	jumpHostIds?: number[];
	groupIds?: number[];
	tagIds?: number[];
	powerMode?: PowerMode;
	idleWatts?: number | null;
	maxWatts?: number | null;
	hiddenFromFleet?: boolean;
	jit_approval_required?: boolean;
	jit_max_duration_minutes?: number;
	jit_enforce_for_admins?: boolean;
	credential?: CredentialInput;
}

export interface UpdateServerInput {
	name?: string;
	hostname?: string;
	port?: number;
	username?: string;
	authMethod?: AuthMethod;
	jumpHostId?: number | null;
	jumpHostIds?: number[] | null;
	powerMode?: PowerMode;
	idleWatts?: number | null;
	maxWatts?: number | null;
	hiddenFromFleet?: boolean;
	jit_approval_required?: boolean;
	jit_max_duration_minutes?: number;
	jit_enforce_for_admins?: boolean;
	credential?: CredentialInput;
}

export interface HostKeyScanResult {
	reason?: string;
	algorithm?: string;
	sha256Fingerprint?: string;
}

export interface Capability {
	capability: string;
	available: boolean;
	version: string | null;
}

export interface TestResultResponse {
	reachable: boolean;
	reason: string;
	latencyMs: number;
	system?: {
		os: string;
		kernel: string;
		architecture: string;
		hostname: string;
	};
	capabilities?: Capability[];
	storedFingerprint?: string;
	candidateFingerprint?: string;
	detail?: string;
}

/** Lists all servers in the inventory. */
export async function listServers(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ServerResponse[]> {
	const res = await request<{ servers: ServerResponse[] }>('/servers', fetchFn, {
		init: initForOptions(options)
	});
	return res.servers;
}

/** Fetches one server by ID. */
export function getServer(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ServerResponse> {
	return request<ServerResponse>(`/servers/${encodeURIComponent(id)}`, fetchFn, {
		init: initForOptions(options)
	});
}

/** Registers a new server. */
export function createServer(input: CreateServerInput, fetchFn: Fetch = fetch): Promise<ServerResponse> {
	return request<ServerResponse>('/servers', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

/** Updates server metadata or credential. */
export function updateServer(
	id: number,
	input: UpdateServerInput,
	fetchFn: Fetch = fetch
): Promise<ServerResponse> {
	return request<ServerResponse>(`/servers/${id}`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

/** Deletes a server from the inventory. */
export async function deleteServer(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await request<{ ok: boolean }>(`/servers/${id}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

/** Toggles whether a server is hidden from the Fleet overview and Radar. */
export function setServerVisibility(
	id: number,
	hiddenFromFleet: boolean,
	fetchFn: Fetch = fetch
): Promise<ServerResponse> {
	return request<ServerResponse>(`/servers/${id}/visibility`, fetchFn, {
		init: {
			method: 'PATCH',
			body: JSON.stringify({ hiddenFromFleet })
		}
	});
}

/** Scans the host key from the wire without storing it. */
export function scanHostKey(id: number, fetchFn: Fetch = fetch): Promise<HostKeyScanResult> {
	return request<HostKeyScanResult>(`/servers/${id}/scan`, fetchFn, {
		init: { method: 'POST' }
	});
}

/** Approves and trusts a host key with matching fingerprint. */
export function trustHostKey(
	id: number,
	fingerprint: string,
	fetchFn: Fetch = fetch
): Promise<ServerResponse> {
	return request<ServerResponse>(`/servers/${id}/host-key`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ fingerprint })
		}
	});
}

/** Revokes trust in a host key. */
export function revokeHostKey(id: number, fetchFn: Fetch = fetch): Promise<ServerResponse> {
	return request<ServerResponse>(`/servers/${id}/host-key`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

/** Runs a connectivity test and capability detection. */
export function testServer(id: number, fetchFn: Fetch = fetch): Promise<TestResultResponse> {
	return request<TestResultResponse>(`/servers/${id}/test`, fetchFn, {
		init: { method: 'POST' }
	});
}

/** Fetches stored capability detection results for a server. */
export async function getServerCapabilities(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<Capability[]> {
	const res = await request<{ capabilities: Capability[] }>(`/servers/${id}/capabilities`, fetchFn, {
		init: initForOptions(options)
	});
	return res.capabilities ?? [];
}

function buildFleetQuery(params: FleetQueryParams): string {
	const query = new URLSearchParams();
	const values: Array<[string, string | number | undefined]> = [
		['q', params.q],
		['groupId', params.groupId],
		['tagId', params.tagId],
		['health', params.health],
		['freshness', params.freshness],
		['sort', params.sort],
		['dir', params.dir],
		['page', params.page],
		['pageSize', params.pageSize]
	];
	for (const [key, value] of values) {
		if (value === undefined || value === '') continue;
		query.set(key, String(value));
	}
	const encoded = query.toString();
	return encoded ? `?${encoded}` : '';
}

export function getFleetOverview(
	params: FleetQueryParams = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<FleetOverviewResponse> {
	return request<FleetOverviewResponse>(`/fleet/overview${buildFleetQuery(params)}`, fetchFn, {
		init: initForOptions(options)
	});
}

export function getServerOverview(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ServerOverviewResponse> {
	return request<ServerOverviewResponse>(
		`/servers/${encodeURIComponent(id)}/overview`,
		fetchFn,
		{ init: initForOptions(options) }
	);
}

export function getMonitoring(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ServerMonitoringResponse> {
	return request<ServerMonitoringResponse>(
		`/servers/${encodeURIComponent(id)}/monitoring`,
		fetchFn,
		{ init: initForOptions(options) }
	);
}

export interface CreateGroupInput {
	name: string;
	description?: string | null;
}

export interface UpdateGroupInput {
	name?: string;
	description?: string | null;
}

export interface TagInput {
	name: string;
}

export function listGroups(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<Group[]> {
	return request<{ groups: Group[] }>('/server-groups', fetchFn, {
		init: initForOptions(options)
	}).then((res) => res.groups ?? []);
}

export function createGroup(input: CreateGroupInput, fetchFn: Fetch = fetch): Promise<Group> {
	return request<Group>('/server-groups', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function updateGroup(
	id: number,
	input: UpdateGroupInput,
	fetchFn: Fetch = fetch
): Promise<Group> {
	return request<Group>(`/server-groups/${encodeURIComponent(id)}`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export async function deleteGroup(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await request<void>(`/server-groups/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function listTags(fetchFn: Fetch = fetch, options?: RequestOptions): Promise<Tag[]> {
	return request<{ tags: Tag[] }>('/server-tags', fetchFn, {
		init: initForOptions(options)
	}).then((res) => res.tags ?? []);
}

export function createTag(input: TagInput, fetchFn: Fetch = fetch): Promise<Tag> {
	return request<Tag>('/server-tags', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function updateTag(id: number, input: TagInput, fetchFn: Fetch = fetch): Promise<Tag> {
	return request<Tag>(`/server-tags/${encodeURIComponent(id)}`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export async function deleteTag(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await request<void>(`/server-tags/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export async function replaceServerGroups(
	serverId: number,
	groupIds: number[],
	fetchFn: Fetch = fetch
): Promise<number[]> {
	const res = await request<{ serverId: number; groupIds: number[] }>(
		`/servers/${encodeURIComponent(serverId)}/groups`,
		fetchFn,
		{
			init: {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ groupIds })
			}
		}
	);
	return res.groupIds ?? [];
}

export async function replaceServerTags(
	serverId: number,
	tagIds: number[],
	fetchFn: Fetch = fetch
): Promise<number[]> {
	const res = await request<{ serverId: number; tagIds: number[] }>(
		`/servers/${encodeURIComponent(serverId)}/tags`,
		fetchFn,
		{
			init: {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ tagIds })
			}
		}
	);
	return res.tagIds ?? [];
}

export async function refreshMonitoring(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RefreshAccepted> {
	const extraHeaders = options?.background ? { 'X-Suar-Background': '1' } : undefined;
	return request<RefreshAccepted>(`/servers/${encodeURIComponent(id)}/monitoring/refresh`, fetchFn, {
		init: {
			method: 'POST',
			...(options?.signal ? { signal: options.signal } : {}),
			headers: { 'Content-Type': 'application/json', ...extraHeaders },
			body: '{}'
		}
	});
}
