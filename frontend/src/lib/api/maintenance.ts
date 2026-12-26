import { ApiError, fetchApi, initForOptions, type RequestOptions } from './client';

export type MaintenanceScheduleType = 'one_time' | 'recurring';
export type MaintenanceStatus = 'disabled' | 'active' | 'scheduled' | 'expired';
export type MaintenanceTargetType = 'all' | 'group' | 'tag' | 'server';

export interface MaintenanceWindow {
	id: number;
	name: string;
	description: string;
	enabled: boolean;
	schedule_type: MaintenanceScheduleType;
	starts_at?: string | null;
	ends_at?: string | null;
	cron_expr?: string | null;
	duration_minutes?: number | null;
	timezone: string;
	target_type: MaintenanceTargetType;
	target_id?: number | null;
	target_name?: string;
	suppress_alerts: boolean;
	exclude_from_sla: boolean;
	created_by?: number | null;
	created_at: string;
	updated_at: string;
	status: MaintenanceStatus;
	active_until?: string | null;
	next_start_at?: string | null;
}

export interface MaintenanceWindowInput {
	name: string;
	description?: string;
	enabled: boolean;
	schedule_type: MaintenanceScheduleType;
	starts_at?: string | null;
	ends_at?: string | null;
	cron_expr?: string | null;
	duration_minutes?: number | null;
	timezone?: string;
	target_type: MaintenanceTargetType;
	target_id?: number | null;
	suppress_alerts: boolean;
	exclude_from_sla: boolean;
}

export interface ActiveMaintenanceSummary {
	windows: MaintenanceWindow[];
	affected_server_ids: number[];
}

export async function listMaintenanceWindows(
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<MaintenanceWindow[]> {
	const res = await fetchApi<{ windows: MaintenanceWindow[] }>('/maintenance-windows', fetchFn, {
		init: initForOptions(options)
	});
	return res.windows ?? [];
}

export async function getActiveMaintenance(
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<ActiveMaintenanceSummary> {
	const res = await fetchApi<ActiveMaintenanceSummary>('/maintenance-windows/active', fetchFn, {
		init: initForOptions(options)
	});
	return {
		windows: res.windows ?? [],
		affected_server_ids: res.affected_server_ids ?? []
	};
}

export async function getMaintenanceWindow(
	id: number,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<MaintenanceWindow> {
	const res = await fetchApi<{ window: MaintenanceWindow }>(
		`/maintenance-windows/${encodeURIComponent(String(id))}`,
		fetchFn,
		{ init: initForOptions(options) }
	);
	return res.window;
}

export async function createMaintenanceWindow(
	input: MaintenanceWindowInput,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<MaintenanceWindow> {
	const baseInit = initForOptions(options) ?? {};
	const res = await fetchApi<{ window: MaintenanceWindow }>('/maintenance-windows', fetchFn, {
		init: {
			...baseInit,
			method: 'POST',
			body: JSON.stringify(input)
		}
	});
	return res.window;
}

export async function updateMaintenanceWindow(
	id: number,
	input: MaintenanceWindowInput,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<MaintenanceWindow> {
	const baseInit = initForOptions(options) ?? {};
	const res = await fetchApi<{ window: MaintenanceWindow }>(
		`/maintenance-windows/${encodeURIComponent(String(id))}`,
		fetchFn,
		{
			init: {
				...baseInit,
				method: 'PUT',
				body: JSON.stringify(input)
			}
		}
	);
	return res.window;
}

export async function deleteMaintenanceWindow(
	id: number,
	options?: RequestOptions,
	fetchFn: typeof fetch = fetch
): Promise<void> {
	const baseInit = initForOptions(options) ?? {};
	await fetchApi<void>(`/maintenance-windows/${encodeURIComponent(String(id))}`, fetchFn, {
		init: {
			...baseInit,
			method: 'DELETE'
		}
	});
}

export function formatMaintenanceDurationSeconds(seconds: number | null | undefined): string {
	if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds <= 0) {
		return '0s';
	}
	const total = Math.floor(seconds);
	if (total < 60) return `${total}s`;
	const days = Math.floor(total / 86400);
	const hours = Math.floor((total % 86400) / 3600);
	const mins = Math.floor((total % 3600) / 60);
	if (days > 0) {
		return hours > 0 ? `${days}d ${hours}h` : `${days}d`;
	}
	if (hours > 0) {
		return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
	}
	return `${mins}m`;
}

export function formatMaintenanceDurationMinutes(minutes: number | null | undefined): string {
	if (minutes === null || minutes === undefined || !Number.isFinite(minutes) || minutes <= 0) {
		return '0m';
	}
	return formatMaintenanceDurationSeconds(Math.floor(minutes) * 60);
}

export function formatMaintenanceTarget(
	win: Pick<MaintenanceWindow, 'target_type' | 'target_id' | 'target_name'>
): string {
	if (win.target_type === 'all') return 'All servers';
	const label =
		win.target_type === 'group' ? 'Group' : win.target_type === 'tag' ? 'Tag' : 'Server';
	if (win.target_name && win.target_name.trim() !== '') {
		return `${label}: ${win.target_name}`;
	}
	return win.target_id ? `${label} #${win.target_id}` : label;
}

export function formatMaintenanceApiError(err: unknown, fallback: string): string {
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

export function toLocalDateTimeInput(iso: string | null | undefined): string {
	if (!iso) return '';
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return '';
	const pad = (n: number) => String(n).padStart(2, '0');
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fromLocalDateTimeInput(value: string): string | null {
	const trimmed = value.trim();
	if (!trimmed) return null;
	const d = new Date(trimmed);
	if (Number.isNaN(d.getTime())) return null;
	return d.toISOString();
}
