import { fetchApi, type RequestOptions } from '$lib/api/client';
import type { AuditEventsResponse, AuditQueryParams } from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return options?.signal ? { signal: options.signal } : undefined;
}

function buildAuditQuery(params: AuditQueryParams): string {
	const query = new URLSearchParams();
	const entries: Array<[string, string | number | undefined]> = [
		['q', params.q],
		['action', params.action],
		['source', params.source],
		['userId', params.userId],
		['from', params.from],
		['to', params.to],
		['page', params.page],
		['pageSize', params.pageSize]
	];
	for (const [key, value] of entries) {
		if (value === undefined || value === '') continue;
		query.set(key, String(value));
	}
	const encoded = query.toString();
	return encoded ? `?${encoded}` : '';
}

export function listAuditEvents(
	params: AuditQueryParams = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<AuditEventsResponse> {
	return fetchApi<AuditEventsResponse>(`/audit-events${buildAuditQuery(params)}`, fetchFn, {
		init: signalInit(options)
	});
}
