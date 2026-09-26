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
