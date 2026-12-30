import { API_BASE, ApiError, fetchApi, initForOptions, type RequestOptions } from './client';
import type { AlertTopProcess } from '$lib/alerts/types';

export type { AlertTopProcess };

export type ForensicsStatus = 'pending' | 'captured' | 'partial' | 'failed' | 'skipped';
export type PostmortemStatus = 'draft' | 'final';

export interface AlertEvent {
	id: number;
	rule_id?: number | null;
	rule_name: string;
	condition: string;
	severity: string;
	server_id: number;
	server_name: string;
	server_hostname?: string;
	summary: string;
	fired_at: string;
	resolved_at?: string | null;
	created_at: string;
	top_processes?: AlertTopProcess[];
	top_processes_restricted?: boolean;
	has_forensics: boolean;
	forensics_status?: ForensicsStatus | '';
	has_postmortem: boolean;
	postmortem_status?: PostmortemStatus | '';
}

export interface ForensicSection {
	key: string;
	title: string;
	output: string;
	truncated: boolean;
}

export interface ForensicSnapshot {
	id: number;
	event_id: number;
	server_id: number;
	rule_name: string;
	severity: string;
	status: ForensicsStatus;
	captured_at: string;
	duration_ms: number;
	truncated: boolean;
	byte_size: number;
	summary: string;
	sections: ForensicSection[];
	created_at: string;
}

export interface IncidentPostmortem {
	id: number;
	event_id: number;
	server_id: number;
	status: PostmortemStatus;
	summary: string;
	root_cause: string;
	impact: string;
	remediation: string;
	notes: string;
	updated_by?: number | null;
	created_at: string;
	updated_at: string;
}

export interface PostmortemDetailResponse {
	event: AlertEvent;
	postmortem: IncidentPostmortem | null;
	snapshot: ForensicSnapshot | null;
}

export interface UpsertPostmortemInput {
	status: PostmortemStatus;
	summary: string;
	root_cause: string;
	impact: string;
	remediation: string;
	notes: string;
}

export async function listAlertEvents(
	params: { limit?: number; serverId?: number } = {},
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<AlertEvent[]> {
	const query = new URLSearchParams();
	if (typeof params.limit === 'number' && Number.isFinite(params.limit) && params.limit > 0) {
		query.set('limit', String(Math.floor(params.limit)));
	}
	if (
		typeof params.serverId === 'number' &&
		Number.isFinite(params.serverId) &&
		params.serverId > 0
	) {
		query.set('serverId', String(Math.floor(params.serverId)));
	}
	const qs = query.toString();
	const path = qs ? `/alerts/events?${qs}` : '/alerts/events';
	const res = await fetchApi<{ events: AlertEvent[] }>(path, fetchFn, {
		init: initForOptions(options)
	});
	return res.events ?? [];
}

export async function getEventForensics(
	eventId: number,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<ForensicSnapshot | null> {
	const res = await fetchApi<{ snapshot: ForensicSnapshot | null }>(
		`/alerts/events/${encodeURIComponent(String(eventId))}/forensics`,
		fetchFn,
		{ init: initForOptions(options) }
	);
	return res.snapshot ?? null;
}

export async function getEventPostmortem(
	eventId: number,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<PostmortemDetailResponse> {
	return fetchApi<PostmortemDetailResponse>(
		`/alerts/events/${encodeURIComponent(String(eventId))}/postmortem`,
		fetchFn,
		{ init: initForOptions(options) }
	);
}

export async function upsertEventPostmortem(
	eventId: number,
	input: UpsertPostmortemInput,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<IncidentPostmortem> {
	const baseInit = initForOptions(options) ?? {};
	const res = await fetchApi<{ postmortem: IncidentPostmortem }>(
		`/alerts/events/${encodeURIComponent(String(eventId))}/postmortem`,
		fetchFn,
		{
			init: {
				...baseInit,
				method: 'PUT',
				body: JSON.stringify(input)
			}
		}
	);
	return res.postmortem;
}

export function extractMarkdownFilename(disposition: string | null, eventId: number): string {
	const fallback = `suar-incident-${eventId}-postmortem.md`;
	if (!disposition) return fallback;
	const match = /filename="?([a-zA-Z0-9._-]+)"?/i.exec(disposition);
	return match && match[1] ? match[1] : fallback;
}

export async function exportEventPostmortemMarkdown(
	eventId: number,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<{ markdown: string; filename: string }> {
	const baseInit = initForOptions(options) ?? {};
	const url = `${API_BASE}/alerts/events/${encodeURIComponent(String(eventId))}/postmortem/export`;
	const res = await fetchFn(url, {
		...baseInit,
		method: 'GET',
		credentials: 'same-origin',
		headers: {
			Accept: 'text/markdown',
			...(baseInit.headers instanceof Headers
				? Object.fromEntries(baseInit.headers.entries())
				: (baseInit.headers as Record<string, string> | undefined))
		}
	});
	if (!res.ok) {
		let code = 'request_failed';
		let message = `Export failed (${res.status})`;
		try {
			const data = (await res.json()) as { error?: { code?: string; message?: string } };
			if (data?.error?.code) code = data.error.code;
			if (data?.error?.message) message = data.error.message;
		} catch {
			// Ignore non-JSON error body
		}
		throw new ApiError(res.status, code, message);
	}
	const markdown = await res.text();
	const filename = extractMarkdownFilename(res.headers.get('Content-Disposition'), eventId);
	return { markdown, filename };
}

export function downloadMarkdownFile(markdown: string, filename: string): void {
	const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
	const url = URL.createObjectURL(blob);
	try {
		const a = document.createElement('a');
		a.href = url;
		a.download = filename;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
	} finally {
		URL.revokeObjectURL(url);
	}
}

export function formatByteSize(bytes: number | null | undefined): string {
	if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes <= 0) {
		return '0 B';
	}
	if (bytes < 1024) {
		return `${Math.floor(bytes)} B`;
	}
	return `${(bytes / 1024).toFixed(1)} KiB`;
}

export function formatIncidentDuration(
	firedAt: string,
	resolvedAt: string | null | undefined
): string {
	if (!resolvedAt) return 'Ongoing';
	const start = new Date(firedAt).getTime();
	const end = new Date(resolvedAt).getTime();
	if (Number.isNaN(start) || Number.isNaN(end) || end < start) return '—';
	const totalSec = Math.floor((end - start) / 1000);
	if (totalSec < 60) return `${totalSec}s`;
	const hours = Math.floor(totalSec / 3600);
	const mins = Math.floor((totalSec % 3600) / 60);
	const secs = totalSec % 60;
	if (hours > 0) {
		return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
	}
	return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
}

export function formatForensicsApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		if (err.code === 'audit_unavailable') {
			return 'Audit logging is temporarily unavailable. Please try again shortly.';
		}
		if (err.message && err.message.trim() !== '') {
			return err.message;
		}
	}
	if (err instanceof Error && err.message.trim() !== '') {
		return err.message;
	}
	return fallback;
}
