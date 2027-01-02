import { ApiError, fetchApi, initForOptions, type RequestOptions } from '$lib/api/client';
import type {
	ExecuteRunbookInput,
	ExecuteRunbookResult,
	RunDetail,
	Runbook,
	RunbookExecuteScopeType,
	RunbookInput,
	RunbookRunStatus,
	RunbookRunsListResponse,
	RunbookRunsQueryParams,
	RunbookTargetStatus,
	RunbooksListResponse,
	RunbookSchedule,
	RunbookScheduleDetail,
	RunbookScheduleInput,
	RunbookSchedulePreviewResponse,
	RunbookScheduleScopeMode,
	RunbookScheduleType,
	RunbookSchedulesListResponse,
	RunbookTriggerType
} from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return initForOptions(options);
}

function buildRunsQuery(params: RunbookRunsQueryParams): string {
	const query = new URLSearchParams();
	const values: Array<[string, string | number | undefined]> = [
		['page', params.page],
		['pageSize', params.pageSize],
		['status', params.status || undefined],
		['runbookId', params.runbookId],
		['scheduleId', params.scheduleId]
	];
	for (const [key, value] of values) {
		if (value === undefined || value === '') continue;
		query.set(key, String(value));
	}
	const encoded = query.toString();
	return encoded ? `?${encoded}` : '';
}

export function listRunbooks(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RunbooksListResponse> {
	return fetchApi<RunbooksListResponse>('/runbooks', fetchFn, {
		init: signalInit(options)
	});
}

export function getRunbook(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<Runbook> {
	return fetchApi<Runbook>(`/runbooks/${encodeURIComponent(id)}`, fetchFn, {
		init: signalInit(options)
	});
}

export function createRunbook(input: RunbookInput, fetchFn: Fetch = fetch): Promise<Runbook> {
	return fetchApi<Runbook>('/runbooks', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function updateRunbook(
	id: number,
	input: Partial<RunbookInput> | RunbookInput,
	fetchFn: Fetch = fetch
): Promise<Runbook> {
	return fetchApi<Runbook>(`/runbooks/${encodeURIComponent(id)}`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export async function deleteRunbook(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<void>(`/runbooks/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function executeRunbook(
	id: number,
	input: ExecuteRunbookInput,
	fetchFn: Fetch = fetch
): Promise<ExecuteRunbookResult> {
	return fetchApi<ExecuteRunbookResult>(`/runbooks/${encodeURIComponent(id)}/execute`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function listRunbookRuns(
	params: RunbookRunsQueryParams = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RunbookRunsListResponse> {
	return fetchApi<RunbookRunsListResponse>(`/runbooks/runs${buildRunsQuery(params)}`, fetchFn, {
		init: signalInit(options)
	});
}

export function getRunbookRun(
	runId: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RunDetail> {
	return fetchApi<RunDetail>(`/runbooks/runs/${encodeURIComponent(runId)}`, fetchFn, {
		init: signalInit(options)
	});
}

export function cancelRunbookRun(runId: number, fetchFn: Fetch = fetch): Promise<RunDetail> {
	return fetchApi<RunDetail>(`/runbooks/runs/${encodeURIComponent(runId)}/cancel`, fetchFn, {
		init: { method: 'POST' }
	});
}

export function listRunbookSchedules(
	params: { runbookId?: number; enabled?: boolean } = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RunbookSchedulesListResponse> {
	const query = new URLSearchParams();
	if (params.runbookId) query.set('runbookId', String(params.runbookId));
	if (params.enabled !== undefined) query.set('enabled', String(params.enabled));
	const suffix = query.toString() ? `?${query.toString()}` : '';
	return fetchApi<RunbookSchedulesListResponse>(`/runbook-schedules${suffix}`, fetchFn, {
		init: signalInit(options)
	});
}

export function getRunbookSchedule(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RunbookScheduleDetail> {
	return fetchApi<RunbookScheduleDetail>(`/runbook-schedules/${encodeURIComponent(id)}`, fetchFn, {
		init: signalInit(options)
	});
}

export function createRunbookSchedule(
	input: RunbookScheduleInput,
	fetchFn: Fetch = fetch
): Promise<RunbookSchedule> {
	return fetchApi<RunbookSchedule>('/runbook-schedules', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function updateRunbookSchedule(
	id: number,
	input: Partial<RunbookScheduleInput>,
	fetchFn: Fetch = fetch
): Promise<RunbookSchedule> {
	return fetchApi<RunbookSchedule>(`/runbook-schedules/${encodeURIComponent(id)}`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export async function deleteRunbookSchedule(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<void>(`/runbook-schedules/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function previewRunbookSchedule(
	input: {
		scheduleType: RunbookScheduleType;
		cronExpr?: string;
		runAt?: string | null;
		timezone: string;
		count?: number;
		runbookId?: number;
		scopeMode?: RunbookScheduleScopeMode;
		scopeType?: RunbookExecuteScopeType;
		scopeId?: number | null;
		serverIds?: number[];
	},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RunbookSchedulePreviewResponse> {
	return fetchApi<RunbookSchedulePreviewResponse>('/runbook-schedules/preview', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input),
			signal: options?.signal
		}
	});
}

export function runNowRunbookSchedule(
	id: number,
	fetchFn: Fetch = fetch
): Promise<ExecuteRunbookResult> {
	return fetchApi<ExecuteRunbookResult>(
		`/runbook-schedules/${encodeURIComponent(id)}/run-now`,
		fetchFn,
		{
			init: { method: 'POST' }
		}
	);
}

export function formatTriggerType(trigger?: RunbookTriggerType | string): string {
	switch (trigger) {
		case 'scheduled':
			return 'Scheduled';
		case 'schedule_manual_now':
			return 'Run Now';
		case 'manual':
		default:
			return 'Manual';
	}
}

export function isRunTerminal(status: RunbookRunStatus | string): boolean {
	return status !== 'running';
}

export function formatRunbookScope(
	scopeType: RunbookExecuteScopeType,
	scopeId?: number | null,
	scopeName?: string | null
): string {
	if (scopeType === 'all') return 'All servers';
	if (scopeType === 'custom') return 'Custom servers';
	const target = scopeName?.trim() || (scopeId != null ? `#${scopeId}` : 'Unassigned');
	switch (scopeType) {
		case 'group':
			return `Group: ${target}`;
		case 'tag':
			return `Tag: ${target}`;
		case 'server':
			return `Server: ${target}`;
	}
}

export function formatRunStatus(status: RunbookRunStatus | string): string {
	switch (status) {
		case 'running':
			return 'Running';
		case 'completed':
			return 'Completed';
		case 'partial_failed':
			return 'Partial failed';
		case 'failed':
			return 'Failed';
		case 'canceled':
			return 'Canceled';
		case 'timed_out':
			return 'Timed out';
		case 'skipped_overlap':
			return 'Skipped (overlap)';
		case 'skipped_misfire':
			return 'Skipped (misfire)';
		default:
			return status;
	}
}

export function formatTargetStatus(status: RunbookTargetStatus | string): string {
	switch (status) {
		case 'pending':
			return 'Pending';
		case 'running':
			return 'Running';
		case 'succeeded':
			return 'Succeeded';
		case 'failed':
			return 'Failed';
		case 'timed_out':
			return 'Timed out';
		case 'canceled':
			return 'Canceled';
		case 'skipped':
			return 'Skipped';
		default:
			return status;
	}
}

export function formatRunbookApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		switch (err.code) {
			case 'already_exists':
				return 'A runbook with this name already exists.';
			case 'not_found':
				return 'The requested runbook or run no longer exists.';
			case 'forbidden':
				return 'You do not have permission to perform this runbook action.';
			default:
				return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
	}
	return fallback;
}
