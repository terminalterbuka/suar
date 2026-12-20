// Typed client for the Suar Radar snapshot endpoint (/api/v1/radar/snapshot).

import { fetchApi, initForOptions, type RequestOptions } from '$lib/api/client';

export type RadarNodeStatus = 'online' | 'warning' | 'offline' | 'paused' | 'unknown';
export type RadarAlertSeverity = 'info' | 'warning' | 'critical';
export type RadarVisualState = 'healthy' | 'warning' | 'critical' | 'offline' | 'paused' | 'unknown';
export type RadarRingMode = 'latency' | 'pressure';
export type RadarLabelMode = 'auto' | 'all' | 'off';

export type RadarStatusFilter = 'all' | RadarNodeStatus | 'issues';

export interface RadarPollerStatus {
	enabled: boolean;
	status: string;
	intervalSeconds: number;
	staleAfterSeconds: number;
	inflight: number;
}

export interface RadarSummary {
	total: number;
	online: number;
	warning: number;
	offline: number;
	paused: number;
	unknown: number;
}

export interface RadarGroup {
	id: number;
	name: string;
}

export interface RadarNode {
	id: number;
	name: string;
	hostname: string;
	status: RadarNodeStatus;
	primaryGroup: RadarGroup | null;
	groups: RadarGroup[];
	tags: RadarGroup[];
	sshLatencyMs: number | null;
	cpuPercent: number | null;
	memoryPercent: number | null;
	diskPercent: number | null;
	netRxBps: number | null;
	netTxBps: number | null;
	activeAlertsCount: number;
	maxAlertSeverity: RadarAlertSeverity | null;
	jumpHopCount: number;
	lastSeenAt: string | null;
}

export interface RadarSnapshot {
	generatedAt: string;
	poller: RadarPollerStatus;
	summary: RadarSummary;
	groups: RadarGroup[];
	nodes: RadarNode[];
}

export interface RadarQueryParams {
	groupId?: number;
	tag?: string;
	status?: RadarStatusFilter;
}

export interface RadarFetchOptions extends RequestOptions {
	fetchFn?: typeof fetch;
}

function buildRadarQuery(params?: RadarQueryParams): string {
	if (!params) return '';
	const query = new URLSearchParams();
	if (params.groupId !== undefined && params.groupId > 0) {
		query.set('groupId', String(params.groupId));
	}
	if (params.tag !== undefined && params.tag.trim() !== '') {
		query.set('tag', params.tag.trim());
	}
	if (params.status !== undefined && params.status !== 'all') {
		query.set('status', params.status);
	}
	const encoded = query.toString();
	return encoded ? `?${encoded}` : '';
}

export function fetchRadarSnapshot(
	params?: RadarQueryParams,
	options?: RadarFetchOptions
): Promise<RadarSnapshot> {
	return fetchApi<RadarSnapshot>(`/radar/snapshot${buildRadarQuery(params)}`, options?.fetchFn, {
		init: initForOptions(options)
	});
}
