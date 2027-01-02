// Typed client for Suar's Storage Health API (/api/v1/servers/{id}/storage, /api/v1/storage/summary).

import {
	API_BASE,
	initForOptions,
	notifyUnauthorizedIfSessionExpired,
	type RequestOptions
} from '$lib/api/client';

export type CapabilityState = 'available' | 'unsupported' | 'permission_denied' | 'error';

export type OverallStorageStatus =
	| 'unknown'
	| 'healthy'
	| 'degraded'
	| 'failing'
	| 'unsupported'
	| 'permission_denied'
	| 'error';

export type DeviceHealth = 'passed' | 'warning' | 'failed' | 'standby' | 'unknown';

export interface ZFSPool {
	name: string;
	health: string;
	sizeBytes: number;
	allocBytes: number;
	freeBytes: number;
	capacityPct?: number;
	fragPct?: number;
	scan?: string;
	readErrors: number;
	writeErrors: number;
	checksumErrors: number;
	faultedVdevs?: string[];
}

export interface ZFSSection {
	capability: CapabilityState;
	error?: string;
	pools: ZFSPool[];
}

export interface MdadmArray {
	name: string;
	state: string;
	level: string;
	members: string[];
	totalDevices: number;
	activeDevices: number;
	failedDevices: number;
	spareDevices: number;
	bitmap?: string;
	degraded: boolean;
	syncAction?: string;
	syncPct?: number;
}

export interface MdadmSection {
	capability: CapabilityState;
	error?: string;
	arrays: MdadmArray[];
}

export interface SMARTDevice {
	devicePath: string;
	protocol?: string;
	model?: string;
	serial?: string;
	health: DeviceHealth;
	powerMode?: string;
	tempC?: number;
	powerOnHours?: number;
	reallocatedSectors?: number;
	pendingSectors?: number;
	offlineUncorrectable?: number;
	wearPct?: number;
	mediaErrors?: number;
	criticalWarning?: number;
	warnings?: string[];
	source?: string;
}

export interface SMARTSection {
	capability: CapabilityState;
	error?: string;
	devices: SMARTDevice[];
}

export interface StorageSnapshotPayload {
	schemaVersion: number;
	zfs: ZFSSection;
	mdadm: MdadmSection;
	smart: SMARTSection;
}

export interface ServerStorageResponse {
	collected: boolean;
	serverId: number;
	overallStatus: OverallStorageStatus;
	zfsCapability: CapabilityState;
	mdadmCapability: CapabilityState;
	smartCapability: CapabilityState;
	zfsPoolCount: number;
	zfsDegradedCount: number;
	mdadmArrayCount: number;
	mdadmDegradedCount: number;
	smartDeviceCount: number;
	smartFailingCount: number;
	smartStandbyCount: number;
	errorSummary: string;
	collectedAt: string | null;
	payload: StorageSnapshotPayload;
}

export interface StorageSummaryCounts {
	total: number;
	healthy: number;
	degraded: number;
	failing: number;
	permissionDenied: number;
	unsupported: number;
	error: number;
	unknown: number;
}

export interface StorageSummaryItem {
	serverId: number;
	overallStatus: OverallStorageStatus;
	zfsCapability: CapabilityState;
	mdadmCapability: CapabilityState;
	smartCapability: CapabilityState;
	zfsPoolCount: number;
	zfsDegradedCount: number;
	mdadmArrayCount: number;
	mdadmDegradedCount: number;
	smartDeviceCount: number;
	smartFailingCount: number;
	smartStandbyCount: number;
	errorSummary: string;
	collectedAt: string;
}

export interface StorageSummaryResponse {
	counts: StorageSummaryCounts;
	items: StorageSummaryItem[];
}

export type FetchFn = typeof fetch;

/** Error raised by storage health endpoints carrying HTTP status, code, and optional Retry-After seconds. */
export class StorageApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly retryAfterSeconds: number | null = null
	) {
		super(message);
		this.name = 'StorageApiError';
	}
}

function parseRetryAfterHeader(header: string | null): number | null {
	if (!header) return null;
	const trimmed = header.trim();
	if (!/^\d+$/.test(trimmed)) return null;
	const n = Number(trimmed);
	return Number.isFinite(n) && n > 0 ? Math.ceil(n) : null;
}

async function parseStorageError(path: string, res: Response): Promise<StorageApiError> {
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
	return new StorageApiError(res.status, code, message, retryAfter);
}

async function storageRequest<T>(
	path: string,
	init?: RequestInit,
	fetchFn: FetchFn = fetch
): Promise<T> {
	const mergedHeaders: Record<string, string> = { Accept: 'application/json' };
	if (init?.headers) {
		if (init.headers instanceof Headers) {
			new Headers(init.headers).forEach((v, k) => {
				mergedHeaders[k.toLowerCase() === 'accept' ? 'Accept' : k] = v;
			});
		} else if (Array.isArray(init.headers)) {
			for (const [k, v] of init.headers) {
				mergedHeaders[k.toLowerCase() === 'accept' ? 'Accept' : k] = v;
			}
		} else {
			Object.assign(mergedHeaders, init.headers);
		}
	}
	let res: Response;
	try {
		res = await fetchFn(`${API_BASE}${path}`, {
			credentials: 'same-origin',
			...init,
			headers: mergedHeaders
		});
	} catch (err) {
		const msg = err instanceof Error && err.message ? err.message : 'Unable to reach Suar API.';
		throw new StorageApiError(0, 'network_error', msg);
	}
	if (!res.ok) {
		throw await parseStorageError(path, res);
	}
	return (await res.json()) as T;
}

export function formatStorageApiError(err: unknown, fallback = 'Storage health request failed.'): string {
	if (err instanceof StorageApiError) {
		if (err.status === 429) {
			return err.retryAfterSeconds
				? `Rate limited. Retry in ${err.retryAfterSeconds}s.`
				: 'Rate limited. Please wait before refreshing storage health again.';
		}
		if (err.status === 502) {
			return err.message || 'Failed to collect storage health from server.';
		}
		if (err.status === 503) {
			return err.message || 'Storage health refresh is temporarily unavailable.';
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

export function formatOverallStorageStatus(status: OverallStorageStatus): string {
	switch (status) {
		case 'healthy':
			return 'Healthy';
		case 'degraded':
			return 'Degraded';
		case 'failing':
			return 'Failing';
		case 'permission_denied':
			return 'Permission required';
		case 'unsupported':
			return 'Not supported';
		case 'error':
			return 'Error';
		default:
			return 'Pending';
	}
}

export function formatDeviceHealth(health: DeviceHealth): string {
	switch (health) {
		case 'passed':
			return 'Passed';
		case 'warning':
			return 'Warning';
		case 'failed':
			return 'Failed';
		case 'standby':
			return 'Standby';
		default:
			return 'Unknown';
	}
}

function resolveStorageInit(initOrOptions?: RequestInit | RequestOptions): RequestInit | undefined {
	if (!initOrOptions) return undefined;
	if ('background' in initOrOptions) {
		return initForOptions(initOrOptions);
	}
	return initOrOptions;
}

export function getServerStorage(
	serverId: number,
	fetchFn: FetchFn = fetch,
	init?: RequestInit | RequestOptions
): Promise<ServerStorageResponse> {
	return storageRequest<ServerStorageResponse>(
		`/servers/${serverId}/storage`,
		resolveStorageInit(init),
		fetchFn
	);
}

export function getStorageSummary(
	fetchFn: FetchFn = fetch,
	init?: RequestInit | RequestOptions
): Promise<StorageSummaryResponse> {
	return storageRequest<StorageSummaryResponse>(
		'/storage/summary',
		resolveStorageInit(init),
		fetchFn
	);
}

export function refreshServerStorage(
	serverId: number,
	fetchFn: FetchFn = fetch
): Promise<ServerStorageResponse> {
	return storageRequest<ServerStorageResponse>(
		`/servers/${serverId}/storage/refresh`,
		{ method: 'POST' },
		fetchFn
	);
}
