// REST client helpers for remote server log targets and snapshots.

import { fetchApi, initForOptions, type RequestOptions } from '$lib/api/client';
import type {
	LogArchivesResponse,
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
	if (params.source === 'journald' && params.until) {
		query.set('until', params.until);
	}
	if (params.source === 'journald' && params.priority) {
		query.set('priority', params.priority);
	}
	if (params.source === 'file' && params.archive) {
		query.set('archive', params.archive);
	}
	if (params.source === 'file' && params.filter) {
		query.set('filter', params.filter);
	}
	return query.toString();
}

/** Lists selectable log targets (units, containers, or files) for the given source. */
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
		{ init: initForOptions(options) }
	);
}

/** Lists rotated archive files available for a selected log file target. */
export function listLogArchives(
	serverId: number,
	target: string,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<LogArchivesResponse> {
	return fetchApi<LogArchivesResponse>(
		`/servers/${encodeURIComponent(serverId)}/logs/archives?target=${encodeURIComponent(target)}`,
		fetchFn,
		{ init: initForOptions(options) }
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
		{ init: initForOptions(options) }
	);
}
