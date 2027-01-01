import { ApiError, notifyUnauthorizedIfSessionExpired, type RequestOptions } from '$lib/api/client';
import type {
	CreateMCPTokenInput,
	CreateMCPTokenResponse,
	MCPStatusResponse,
	MCPTokenRecord,
	UpdateMCPTokenPolicyInput
} from './types';

type Fetch = typeof fetch;

function wasAborted(error: unknown): boolean {
	return (
		typeof error === 'object' && error !== null && 'name' in error && error.name === 'AbortError'
	);
}

async function fetchMCP<T>(
	path: string,
	fetchFn: Fetch = fetch,
	init?: RequestInit
): Promise<T> {
	let res: Response;
	try {
		res = await fetchFn(path, {
			...init,
			headers: { Accept: 'application/json', ...init?.headers }
		});
	} catch (err) {
		if (wasAborted(err)) throw new ApiError(0, 'aborted', 'Request cancelled');
		throw new ApiError(0, 'network_error', 'Unable to reach the Suar API');
	}

	const body: unknown = await res.json().catch(() => null);
	if (!res.ok) {
		const envelope =
			typeof body === 'object' && body !== null && 'error' in body ? body.error : undefined;
		const err = typeof envelope === 'object' && envelope !== null ? envelope : undefined;
		const code = err && 'code' in err && typeof err.code === 'string' ? err.code : 'http_error';
		const message =
			err && 'message' in err && typeof err.message === 'string'
				? err.message
				: `HTTP ${res.status}`;
		notifyUnauthorizedIfSessionExpired(path, res.status, code);
		throw new ApiError(res.status, code, message);
	}
	return body as T;
}

export function getMCPStatus(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<MCPStatusResponse> {
	return fetchMCP<MCPStatusResponse>(
		'/api/mcp/status',
		fetchFn,
		options?.signal ? { signal: options.signal } : undefined
	);
}

export async function listMCPTokens(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<MCPTokenRecord[]> {
	const res = await fetchMCP<{ tokens: MCPTokenRecord[] }>(
		'/api/mcp/tokens',
		fetchFn,
		options?.signal ? { signal: options.signal } : undefined
	);
	return res.tokens ?? [];
}

export function createMCPToken(
	input: CreateMCPTokenInput,
	fetchFn: Fetch = fetch
): Promise<CreateMCPTokenResponse> {
	return fetchMCP<CreateMCPTokenResponse>('/api/mcp/tokens', fetchFn, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(input)
	});
}

export async function updateMCPTokenPolicy(
	id: number,
	input: UpdateMCPTokenPolicyInput,
	fetchFn: Fetch = fetch
): Promise<MCPTokenRecord> {
	const res = await fetchMCP<{ token: MCPTokenRecord }>(
		`/api/mcp/tokens/${encodeURIComponent(id)}`,
		fetchFn,
		{
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	);
	return res.token;
}

export async function revokeMCPToken(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchMCP<{ ok: boolean }>(`/api/mcp/tokens/${encodeURIComponent(id)}`, fetchFn, {
		method: 'DELETE'
	});
}
