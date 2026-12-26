import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import MaintenanceWindowModal from './MaintenanceWindowModal.svelte';
import * as maintenanceApi from '$lib/api/maintenance';
import * as clientApi from '$lib/api/client';

const baseWindow: maintenanceApi.MaintenanceWindow = {
	id: 42,
	name: 'Existing Window',
	description: 'Monthly maintenance',
	enabled: true,
	schedule_type: 'recurring',
	cron_expr: '30 23 * * *',
	duration_minutes: 120,
	timezone: 'Asia/Jakarta',
	target_type: 'group',
	target_id: 7,
	target_name: 'prod',
	suppress_alerts: true,
	exclude_from_sla: false,
	created_at: '2026-12-20T00:00:00Z',
	updated_at: '2026-12-20T00:00:00Z',
	status: 'scheduled'
};

describe('MaintenanceWindowModal', () => {
	beforeEach(() => {
		vi.restoreAllMocks();
		vi.useFakeTimers();
		vi.setSystemTime(new Date('2026-12-26T10:00:00Z'));
		vi.spyOn(clientApi, 'listGroups').mockResolvedValue([
			{
				id: 7,
				name: 'prod',
				description: '',
				createdAt: '2026-01-01T00:00:00Z',
				updatedAt: '2026-01-01T00:00:00Z'
			}
		]);
		vi.spyOn(clientApi, 'listTags').mockResolvedValue([]);
		vi.spyOn(clientApi, 'listServers').mockResolvedValue([]);
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('validates one_time ends_at <= starts_at and submits valid one_time window', async () => {
		const createSpy = vi
			.spyOn(maintenanceApi, 'createMaintenanceWindow')
			.mockResolvedValue({ ...baseWindow, id: 1, schedule_type: 'one_time' });
		const onSuccess = vi.fn();

		render(MaintenanceWindowModal, {
			props: {
				modal: { kind: 'create' },
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess
			}
		});

		await fireEvent.input(screen.getByLabelText(/Name/i), {
			target: { value: 'Emergency Reboot' }
		});
		await fireEvent.input(screen.getByLabelText(/Starts at/i), {
			target: { value: '2026-12-26T14:00' }
		});
		await fireEvent.input(screen.getByLabelText(/Ends at/i), {
			target: { value: '2026-12-26T13:00' }
		});
		await fireEvent.click(screen.getByTestId('maintenance-modal-submit'));

		expect(screen.getByTestId('maintenance-modal-error')).toHaveTextContent(
			'End time must be after start time.'
		);
		expect(createSpy).not.toHaveBeenCalled();

		// Fix end time and submit cleanly
		await fireEvent.input(screen.getByLabelText(/Ends at/i), {
			target: { value: '2026-12-26T15:30' }
		});
		await fireEvent.click(screen.getByTestId('maintenance-modal-submit'));

		await waitFor(() => {
			expect(createSpy).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'Emergency Reboot',
					schedule_type: 'one_time',
					target_type: 'all',
					suppress_alerts: true,
					exclude_from_sla: true
				})
			);
			expect(onSuccess).toHaveBeenCalled();
		});
	});

	it('submits recurring window with cron preset, duration, and timezone', async () => {
		const createSpy = vi
			.spyOn(maintenanceApi, 'createMaintenanceWindow')
			.mockResolvedValue(baseWindow);
		const onSuccess = vi.fn();

		render(MaintenanceWindowModal, {
			props: {
				modal: { kind: 'create' },
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess
			}
		});

		await fireEvent.input(screen.getByLabelText(/Name/i), {
			target: { value: 'Weekly Patch' }
		});
		await fireEvent.click(screen.getByTestId('mw-schedule-recurring'));
		await fireEvent.click(screen.getByRole('button', { name: 'Weekly Sun 03:00' }));
		await fireEvent.input(screen.getByLabelText(/Duration \(minutes\)/i), {
			target: { value: '90' }
		});
		await fireEvent.click(screen.getByTestId('maintenance-modal-submit'));

		await waitFor(() => {
			expect(createSpy).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'Weekly Patch',
					schedule_type: 'recurring',
					cron_expr: '0 3 * * 0',
					duration_minutes: 90,
					timezone: 'UTC'
				})
			);
			expect(onSuccess).toHaveBeenCalled();
		});
	});

	it('prefills edit mode and submits updateMaintenanceWindow', async () => {
		const updateSpy = vi
			.spyOn(maintenanceApi, 'updateMaintenanceWindow')
			.mockResolvedValue(baseWindow);
		const onSuccess = vi.fn();

		render(MaintenanceWindowModal, {
			props: {
				modal: { kind: 'edit', window: baseWindow },
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess
			}
		});

		const nameInput = screen.getByLabelText(/Name/i) as HTMLInputElement;
		expect(nameInput.value).toBe('Existing Window');

		await fireEvent.input(nameInput, { target: { value: 'Updated Window' } });
		await fireEvent.click(screen.getByTestId('maintenance-modal-submit'));

		await waitFor(() => {
			expect(updateSpy).toHaveBeenCalledWith(
				42,
				expect.objectContaining({
					name: 'Updated Window',
					schedule_type: 'recurring',
					cron_expr: '30 23 * * *',
					duration_minutes: 120,
					timezone: 'Asia/Jakarta',
					target_type: 'group',
					target_id: 7,
					exclude_from_sla: false
				})
			);
			expect(onSuccess).toHaveBeenCalled();
		});
	});

	it('renders error banner when API request rejects', async () => {
		vi.spyOn(maintenanceApi, 'createMaintenanceWindow').mockRejectedValue(
			new clientApi.ApiError(503, 'audit_unavailable', 'audit unavailable')
		);

		render(MaintenanceWindowModal, {
			props: {
				modal: { kind: 'create' },
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess: vi.fn()
			}
		});

		await fireEvent.input(screen.getByLabelText(/Name/i), {
			target: { value: 'Fail Window' }
		});
		await fireEvent.click(screen.getByTestId('maintenance-modal-submit'));

		await waitFor(() => {
			expect(screen.getByTestId('maintenance-modal-error')).toHaveTextContent(
				'Audit logging is temporarily unavailable'
			);
		});
	});

	it('restricts all-scope for scoped users and validates recurring duration bounds', async () => {
		const onClose = vi.fn();
		render(MaintenanceWindowModal, {
			props: {
				modal: { kind: 'create' },
				allowAllScope: false,
				onClose,
				onSuccess: vi.fn()
			}
		});

		await waitFor(() => {
			expect(clientApi.listGroups).toHaveBeenCalled();
		});

		await fireEvent.input(screen.getByLabelText(/Name/i), {
			target: { value: 'Scoped Window' }
		});
		await fireEvent.click(screen.getByTestId('mw-schedule-recurring'));
		await fireEvent.input(screen.getByLabelText(/Duration \(minutes\)/i), {
			target: { value: '0' }
		});
		await fireEvent.click(screen.getByTestId('maintenance-modal-submit'));

		expect(screen.getByTestId('maintenance-modal-error')).toHaveTextContent(
			'Duration must be a whole number between 1 and 10080 minutes.'
		);

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(onClose).toHaveBeenCalled();
	});
});
