import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import {
	createMaintenanceWindow,
	deleteMaintenanceWindow,
	formatMaintenanceApiError,
	formatMaintenanceDurationMinutes,
	formatMaintenanceDurationSeconds,
	formatMaintenanceTarget,
	fromLocalDateTimeInput,
	getActiveMaintenance,
	getMaintenanceWindow,
	listMaintenanceWindows,
	toLocalDateTimeInput,
	updateMaintenanceWindow,
	type MaintenanceWindow,
	type MaintenanceWindowInput
} from './maintenance';

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(status === 204 ? null : JSON.stringify(body), {
		status,
		headers: status === 204 ? {} : { 'Content-Type': 'application/json' }
	});
}

const sampleWindow: MaintenanceWindow = {
	id: 1,
	name: 'Nightly Patch',
	description: 'OS updates',
	enabled: true,
	schedule_type: 'recurring',
	cron_expr: '0 2 * * *',
	duration_minutes: 60,
	timezone: 'UTC',
	target_type: 'all',
	target_id: null,
	suppress_alerts: true,
	exclude_from_sla: true,
	created_at: '2026-12-20T00:00:00Z',
	updated_at: '2026-12-20T00:00:00Z',
	status: 'scheduled',
	next_start_at: '2026-12-27T02:00:00Z'
};

const sampleInput: MaintenanceWindowInput = {
	name: 'Nightly Patch',
	description: 'OS updates',
	enabled: true,
	schedule_type: 'recurring',
	cron_expr: '0 2 * * *',
	duration_minutes: 60,
	timezone: 'UTC',
	target_type: 'all',
	target_id: null,
	suppress_alerts: true,
	exclude_from_sla: true
};

describe('maintenance API client', () => {
	it('covers list, active, get, create, update, and delete calls', async () => {
		const fetchList = vi.fn().mockResolvedValue(jsonResponse({ windows: [sampleWindow] }));
		const list = await listMaintenanceWindows(undefined, fetchList);
		expect(list).toHaveLength(1);
		expect(fetchList).toHaveBeenCalledWith(
			'/api/v1/maintenance-windows',
			expect.objectContaining({ headers: expect.objectContaining({ Accept: 'application/json' }) })
		);

		const fetchActive = vi
			.fn()
			.mockResolvedValue(jsonResponse({ windows: [sampleWindow], affected_server_ids: [1, 2] }));
		const active = await getActiveMaintenance(undefined, fetchActive);
		expect(active.affected_server_ids).toEqual([1, 2]);
		expect(fetchActive).toHaveBeenCalledWith(
			'/api/v1/maintenance-windows/active',
			expect.anything()
		);

		const fetchGet = vi.fn().mockResolvedValue(jsonResponse({ window: sampleWindow }));
		const one = await getMaintenanceWindow(1, undefined, fetchGet);
		expect(one.id).toBe(1);
		expect(fetchGet).toHaveBeenCalledWith('/api/v1/maintenance-windows/1', expect.anything());

		const fetchCreate = vi.fn().mockResolvedValue(jsonResponse({ window: sampleWindow }, 201));
		const created = await createMaintenanceWindow(sampleInput, undefined, fetchCreate);
		expect(created.name).toBe('Nightly Patch');
		expect(fetchCreate).toHaveBeenCalledWith(
			'/api/v1/maintenance-windows',
			expect.objectContaining({ method: 'POST' })
		);

		const fetchUpdate = vi.fn().mockResolvedValue(jsonResponse({ window: sampleWindow }));
		const updated = await updateMaintenanceWindow(1, sampleInput, undefined, fetchUpdate);
		expect(updated.id).toBe(1);
		expect(fetchUpdate).toHaveBeenCalledWith(
			'/api/v1/maintenance-windows/1',
			expect.objectContaining({ method: 'PUT' })
		);

		const fetchDelete = vi.fn().mockResolvedValue(jsonResponse(null, 204));
		await deleteMaintenanceWindow(1, undefined, fetchDelete);
		expect(fetchDelete).toHaveBeenCalledWith(
			'/api/v1/maintenance-windows/1',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('propagates API errors', async () => {
		const fetchErr = vi
			.fn()
			.mockResolvedValue(
				jsonResponse({ error: { code: 'forbidden', message: 'insufficient scope' } }, 403)
			);
		await expect(createMaintenanceWindow(sampleInput, undefined, fetchErr)).rejects.toThrow(
			ApiError
		);
	});
});

describe('maintenance formatting helpers', () => {
	it('formats durations across seconds, minutes, hours, and days', () => {
		expect(formatMaintenanceDurationSeconds(null)).toBe('0s');
		expect(formatMaintenanceDurationSeconds(0)).toBe('0s');
		expect(formatMaintenanceDurationSeconds(-5)).toBe('0s');
		expect(formatMaintenanceDurationSeconds(45)).toBe('45s');
		expect(formatMaintenanceDurationSeconds(2700)).toBe('45m');
		expect(formatMaintenanceDurationSeconds(7200)).toBe('2h');
		expect(formatMaintenanceDurationSeconds(8100)).toBe('2h 15m');
		expect(formatMaintenanceDurationSeconds(86400)).toBe('1d');
		expect(formatMaintenanceDurationSeconds(97200)).toBe('1d 3h');

		expect(formatMaintenanceDurationMinutes(0)).toBe('0m');
		expect(formatMaintenanceDurationMinutes(90)).toBe('1h 30m');
	});

	it('formats target labels and API errors', () => {
		expect(formatMaintenanceTarget({ target_type: 'all' })).toBe('All servers');
		expect(
			formatMaintenanceTarget({ target_type: 'group', target_id: 4, target_name: 'prod' })
		).toBe('Group: prod');
		expect(formatMaintenanceTarget({ target_type: 'tag', target_id: 9 })).toBe('Tag #9');
		expect(
			formatMaintenanceTarget({ target_type: 'server', target_id: 2, target_name: 'web-01' })
		).toBe('Server: web-01');

		expect(
			formatMaintenanceApiError(
				new ApiError(503, 'audit_unavailable', 'audit down'),
				'fallback'
			)
		).toContain('Audit logging is temporarily unavailable');
		expect(
			formatMaintenanceApiError(new ApiError(400, 'invalid_request', 'bad cron'), 'fallback')
		).toBe('bad cron');
		expect(formatMaintenanceApiError(new Error('network fail'), 'fallback')).toBe('network fail');
		expect(formatMaintenanceApiError('unknown', 'fallback')).toBe('fallback');
	});

	it('converts local datetime inputs cleanly', () => {
		expect(toLocalDateTimeInput(null)).toBe('');
		expect(toLocalDateTimeInput('invalid')).toBe('');
		const local = toLocalDateTimeInput('2026-12-26T10:30:00Z');
		expect(local).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
		const back = fromLocalDateTimeInput(local);
		expect(back).toBeTruthy();
		expect(fromLocalDateTimeInput('')).toBeNull();
		expect(fromLocalDateTimeInput('not-a-date')).toBeNull();
	});
});
