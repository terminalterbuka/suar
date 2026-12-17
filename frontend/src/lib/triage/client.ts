import { ApiError, fetchApi, initForOptions, type RequestOptions } from '$lib/api/client';
import type {
	RunServerTriageRequest,
	TriageCheckDescriptor,
	TriageDeliveryMode,
	TriageRun,
	TriageRunListPage,
	TriageSchedule,
	TriageScheduleInput,
	TriageScheduleRunSummary
} from './types';

type Fetch = typeof fetch;

export const DEFAULT_TRIAGE_CHECKS: TriageCheckDescriptor[] = [
	{
		id: 'dmesg',
		label: 'Kernel Errors',
		description: 'Inspect kernel ring buffer and dmesg errors, OOM kills, and hardware warnings.'
	},
	{
		id: 'bruteforce',
		label: 'Bruteforce & Connections',
		description: 'Analyze failed SSH authentication attempts and active remote connections.'
	},
	{
		id: 'failed_services',
		label: 'Failed Services',
		description: 'Detect failed systemd units and recent service crash events.'
	}
];

export const TRIAGE_WINDOW_OPTIONS: Array<{ value: number; label: string }> = [
	{ value: 24, label: '24h' },
	{ value: 72, label: '72h' },
	{ value: 168, label: '7d' }
];

export async function listTriageChecks(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<TriageCheckDescriptor[]> {
	const res = await fetchApi<{ checks?: TriageCheckDescriptor[] } | TriageCheckDescriptor[]>(
		'/triage/checks',
		fetchFn,
		{ init: initForOptions(options) }
	);
	if (Array.isArray(res)) return res;
	return res.checks ?? [];
}

export function runServerTriage(
	serverId: number,
	payload: RunServerTriageRequest = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<TriageRun> {
	const baseInit = initForOptions(options) ?? {};
	return fetchApi<TriageRun>(`/servers/${encodeURIComponent(serverId)}/triage/run`, fetchFn, {
		init: {
			...baseInit,
			method: 'POST',
			headers: {
				...(baseInit.headers ?? {}),
				'Content-Type': 'application/json'
			},
			body: JSON.stringify(payload)
		}
	});
}

export function listServerTriageRuns(
	serverId: number,
	params: { limit?: number; offset?: number } = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<TriageRunListPage> {
	const query = new URLSearchParams();
	query.set('limit', String(params.limit ?? 20));
	query.set('offset', String(params.offset ?? 0));
	return fetchApi<TriageRunListPage>(
		`/servers/${encodeURIComponent(serverId)}/triage/runs?${query.toString()}`,
		fetchFn,
		{ init: initForOptions(options) }
	);
}

export function getServerTriageRun(
	serverId: number,
	runId: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<TriageRun> {
	return fetchApi<TriageRun>(
		`/servers/${encodeURIComponent(serverId)}/triage/runs/${encodeURIComponent(runId)}`,
		fetchFn,
		{ init: initForOptions(options) }
	);
}

export async function listTriageSchedules(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<TriageSchedule[]> {
	const res = await fetchApi<
		{ schedules?: TriageSchedule[]; items?: TriageSchedule[] } | TriageSchedule[]
	>('/triage/schedules', fetchFn, { init: initForOptions(options) });
	if (Array.isArray(res)) return res;
	return res.schedules ?? res.items ?? [];
}

export async function createTriageSchedule(
	input: TriageScheduleInput,
	fetchFn: Fetch = fetch
): Promise<TriageSchedule> {
	const res = await fetchApi<{ schedule?: TriageSchedule } | TriageSchedule>(
		'/triage/schedules',
		fetchFn,
		{
			init: {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(input)
			}
		}
	);
	return 'schedule' in res && res.schedule ? res.schedule : (res as TriageSchedule);
}

export async function updateTriageSchedule(
	id: number,
	input: TriageScheduleInput,
	fetchFn: Fetch = fetch
): Promise<TriageSchedule> {
	const res = await fetchApi<{ schedule?: TriageSchedule } | TriageSchedule>(
		`/triage/schedules/${encodeURIComponent(id)}`,
		fetchFn,
		{
			init: {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(input)
			}
		}
	);
	return 'schedule' in res && res.schedule ? res.schedule : (res as TriageSchedule);
}

export async function deleteTriageSchedule(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<void>(`/triage/schedules/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function runTriageScheduleNow(
	id: number,
	fetchFn: Fetch = fetch
): Promise<TriageScheduleRunSummary> {
	return fetchApi<TriageScheduleRunSummary>(
		`/triage/schedules/${encodeURIComponent(id)}/run`,
		fetchFn,
		{ init: { method: 'POST' } }
	);
}

export function formatTriageStatus(status: string | null | undefined): string {
	switch (status) {
		case 'clean':
			return 'Clean';
		case 'warning':
			return 'Warning';
		case 'critical':
			return 'Critical';
		case 'restricted':
			return 'Restricted';
		case 'skipped':
			return 'Skipped';
		case 'failed':
			return 'Failed';
		default:
			return status ? status.charAt(0).toUpperCase() + status.slice(1) : 'Unknown';
	}
}

export function triageStatusBadgeClass(status: string | null | undefined): string {
	switch (status) {
		case 'clean':
			return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
		case 'warning':
			return 'border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
		case 'critical':
		case 'failed':
			return 'border-destructive/30 bg-destructive/10 text-destructive';
		case 'restricted':
			return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
		default:
			return 'border-border bg-muted/60 text-muted-foreground';
	}
}

export function formatTriageWindow(hours: number): string {
	if (hours === 168) return '7d';
	return `${hours}h`;
}

export function formatTriageCheckLabel(checkId: string): string {
	const found = DEFAULT_TRIAGE_CHECKS.find((c) => c.id === checkId);
	if (found) return found.label;
	return checkId.replace(/_/g, ' ');
}

export function formatTriageDeliveryMode(mode: TriageDeliveryMode | string): string {
	switch (mode) {
		case 'always':
			return 'Always';
		case 'only_on_findings':
			return 'Only on findings';
		default:
			return mode;
	}
}

export function formatTriageApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		switch (err.code) {
			case 'already_exists':
				return 'A triage schedule with this name already exists.';
			case 'not_found':
				return 'The requested triage resource was not found.';
			case 'forbidden':
				return 'You do not have permission to perform this triage action.';
			case 'host_key_untrusted':
				return 'Server host key is not trusted; scan and approve it first.';
			case 'credential_missing':
				return 'Server SSH credential is not configured.';
			case 'ssh_timeout':
				return 'SSH triage command timed out.';
			case 'ssh_error':
				return 'SSH triage command failed.';
			default:
				return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
	}
	return err instanceof Error && err.message ? err.message : fallback;
}
