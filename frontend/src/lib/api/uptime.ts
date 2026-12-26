import { fetchApi } from '$lib/api/client';

export interface UptimeIncident {
	id: number;
	server_id: number;
	status: string;
	started_at: string;
	ended_at: string | null;
	duration_seconds: number | null;
	reason: string;
	created_at: string;
}

export interface ServerUptimeSummary {
	server_id: number;
	sla_24h: number;
	sla_7d: number;
	sla_30d: number;
	maintenance_excluded_seconds?: number;
	mttr_seconds: number | null;
	incident_count: number;
	active_incident: UptimeIncident | null;
	incidents: UptimeIncident[];
}

export async function fetchServerUptime(
	serverId: number,
	options?: { days?: number; limit?: number; signal?: AbortSignal },
	fetchFn: typeof fetch = fetch
): Promise<ServerUptimeSummary> {
	const params = new URLSearchParams();
	if (options?.days !== undefined) {
		params.set('days', String(options.days));
	}
	if (options?.limit !== undefined) {
		params.set('limit', String(options.limit));
	}
	const qs = params.toString();
	const path = `/servers/${encodeURIComponent(String(serverId))}/uptime${qs ? `?${qs}` : ''}`;
	return fetchApi<ServerUptimeSummary>(path, fetchFn, {
		init: options?.signal ? { signal: options.signal } : undefined
	});
}

export function formatDurationSeconds(seconds: number | null | undefined): string {
	if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
		return '—';
	}
	const total = Math.floor(seconds);
	if (total < 60) return `${total}s`;
	const hours = Math.floor(total / 3600);
	const mins = Math.floor((total % 3600) / 60);
	const secs = total % 60;
	if (hours > 0) {
		return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
	}
	return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
}
