// REST client helpers for remote server log targets and snapshots.

import { fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	LogSnapshotParams,
	LogSnapshotResponse,
	LogSource,
	LogTargetsResponse
} from './types';

type Fetch = typeof fetch;

/** Encodes log query parameters for both snapshot REST and follow WebSocket URLs. */
export function buildLogQuery(params: LogSnapshotParams): string {
	const query = new URLSearchParams();
	query.set('source', params.source);
	if (params.target) {
		query.set('target', params.target);
	}
	if (params.lines !== undefined) {
		query.set('lines', String(params.lines));
	}
	if (params.since) {
		query.set('since', params.since);
	}
	if (params.source === 'journald' && params.priority) {
		query.set('priority', params.priority);
	}
	return query.toString();
}

/** Lists selectable log targets (units or containers) for the given source. */
export function listLogTargets(
	serverId: number,
	source: LogSource,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<LogTargetsResponse> {
	const query = new URLSearchParams({ source }).toString();
	return fetchApi<LogTargetsResponse>(
		`/servers/${encodeURIComponent(serverId)}/logs/targets?${query}`,
		fetchFn,
		{ init: options?.signal ? { signal: options.signal } : undefined }
	);
}

/** Fetches a bounded log snapshot for a server source and optional target. */
export function getLogSnapshot(
	serverId: number,
	params: LogSnapshotParams,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<LogSnapshotResponse> {
	const query = buildLogQuery(params);
	return fetchApi<LogSnapshotResponse>(
		`/servers/${encodeURIComponent(serverId)}/logs?${query}`,
		fetchFn,
		{ init: options?.signal ? { signal: options.signal } : undefined }
	);
}
