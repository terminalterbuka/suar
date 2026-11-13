// Thin typed client for the Suar REST API (/api/v1).
// Business rules live in the backend; this module only transports data.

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

/** The authenticated identity the backend returns; never a password hash. */
export interface CurrentUser {
	id: number;
	username: string;
	role: 'admin' | 'operator' | 'viewer';
	createdAt: string;
}

/**
 * Identity plus the effective permissions the backend computes from the
 * current role on every /auth/me request. The list is display state for
 * the session only: it is never written to browser storage and never sent
 * back to the API, which re-derives authorization server-side.
 */
export interface CurrentUserWithPermissions extends CurrentUser {
	permissions: string[];
}

/** Error raised for non-2xx responses, carrying the backend's stable error code. */
export class ApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string
	) {
		super(message);
		this.name = 'ApiError';
	}
}

type Fetch = typeof fetch;

async function request<T>(
	path: string,
	fetchFn: Fetch,
	opts: { init?: RequestInit; acceptStatus?: number[] } = {}
): Promise<T> {
	const { init, acceptStatus = [] } = opts;
	let res: Response;
	try {
		res = await fetchFn(API_BASE + path, {
			...init,
			headers: { Accept: 'application/json', ...init?.headers }
		});
	} catch {
		throw new ApiError(0, 'network_error', 'Unable to reach the Suar API');
	}

	const body: unknown = await res.json().catch(() => null);

	if (!res.ok && !acceptStatus.includes(res.status)) {
		const err = (body as { error?: { code?: string; message?: string } } | null)?.error;
		throw new ApiError(res.status, err?.code ?? 'http_error', err?.message ?? `HTTP ${res.status}`);
	}
	return body as T;
}

/** Fetches service health. A 503 carries a valid (unhealthy) report, so it is returned, not thrown. */
export function getHealth(fetchFn: Fetch = fetch): Promise<HealthReport> {
	return request<HealthReport>('/health', fetchFn, { acceptStatus: [503] });
}

export function getVersion(fetchFn: Fetch = fetch): Promise<VersionInfo> {
	return request<VersionInfo>('/version', fetchFn);
}

/** Authenticates and establishes the HttpOnly session cookie. */
export function login(
	username: string,
	password: string,
	fetchFn: Fetch = fetch
): Promise<CurrentUser> {
	return request<CurrentUser>('/auth/login', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ username, password })
		}
	});
}

/** Invalidates the server-side session. */
export function logout(fetchFn: Fetch = fetch): Promise<void> {
	return request<{ ok: boolean }>('/auth/logout', fetchFn, { init: { method: 'POST' } }).then(
		() => undefined
	);
}

/**
 * Returns the current identity with its effective permissions; rejects with
 * ApiError 401 when unauthenticated.
 */
export function getCurrentUser(fetchFn: Fetch = fetch): Promise<CurrentUserWithPermissions> {
	return request<CurrentUserWithPermissions>('/auth/me', fetchFn);
}
