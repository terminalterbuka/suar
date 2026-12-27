import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import MaintenanceTab from './MaintenanceTab.svelte';
import * as maintenanceApi from '$lib/api/maintenance';

const fixtures: maintenanceApi.MaintenanceWindow[] = [
	{
		id: 1,
		name: 'Active Patch',
		description: 'Kernel update',
		enabled: true,
		schedule_type: 'one_time',
		starts_at: '2026-12-26T08:00:00Z',
		ends_at: '2026-12-26T10:00:00Z',
		timezone: 'UTC',
		target_type: 'all',
		suppress_alerts: true,
		exclude_from_sla: true,
		created_at: '2026-12-25T00:00:00Z',
		updated_at: '2026-12-25T00:00:00Z',
		status: 'active',
		active_until: '2026-12-26T10:00:00Z'
	},
	{
		id: 2,
		name: 'Nightly Backup',
		description: '',
		enabled: true,
		schedule_type: 'recurring',
		cron_expr: '0 2 * * *',
		duration_minutes: 60,
		timezone: 'UTC',
		target_type: 'group',
		target_id: 5,
		target_name: 'db-cluster',
		suppress_alerts: true,
		exclude_from_sla: false,
		created_at: '2026-12-25T00:00:00Z',
		updated_at: '2026-12-25T00:00:00Z',
		status: 'scheduled',
		next_start_at: '2026-12-27T02:00:00Z'
	},
	{
		id: 3,
		name: 'Paused Window',
		description: '',
		enabled: false,
		schedule_type: 'recurring',
		cron_expr: '0 4 * * 0',
		duration_minutes: 30,
		timezone: 'UTC',
		target_type: 'server',
		target_id: 9,
		target_name: 'app-01',
		suppress_alerts: false,
		exclude_from_sla: false,
		created_at: '2026-12-25T00:00:00Z',
		updated_at: '2026-12-25T00:00:00Z',
		status: 'disabled'
	},
	{
		id: 4,
		name: 'Old Window',
		description: '',
		enabled: true,
		schedule_type: 'one_time',
		starts_at: '2026-12-01T01:00:00Z',
		ends_at: '2026-12-01T02:00:00Z',
		timezone: 'UTC',
		target_type: 'tag',
		target_id: 3,
		target_name: 'edge',
		suppress_alerts: true,
		exclude_from_sla: true,
		created_at: '2026-12-01T00:00:00Z',
		updated_at: '2026-12-01T00:00:00Z',
		status: 'expired'
	}
];

describe('MaintenanceTab', () => {
	beforeEach(() => {
		vi.restoreAllMocks();
	});

	it('renders all 4 status badges, active summary strip, toggle and delete flows for managers', async () => {
		vi.spyOn(maintenanceApi, 'listMaintenanceWindows').mockResolvedValue(fixtures);
		vi.spyOn(maintenanceApi, 'getActiveMaintenance').mockResolvedValue({
			windows: [fixtures[0]],
			affected_server_ids: [10, 11]
		});
		const updateSpy = vi
			.spyOn(maintenanceApi, 'updateMaintenanceWindow')
			.mockResolvedValue({ ...fixtures[0], enabled: false, status: 'disabled' });
		const deleteSpy = vi
			.spyOn(maintenanceApi, 'deleteMaintenanceWindow')
			.mockResolvedValue(undefined);
		const onNotice = vi.fn();

		render(MaintenanceTab, {
			props: {
				canManageAlerts: true,
				allowAllScope: true,
				onNotice
			}
		});

		await waitFor(() => {
			expect(screen.getByTestId('maintenance-active-strip')).toHaveTextContent(
				'1 active maintenance window'
			);
			expect(screen.getByTestId('maintenance-status-active')).toHaveTextContent('Active');
			expect(screen.getByTestId('maintenance-status-scheduled')).toHaveTextContent('Scheduled');
			expect(screen.getByTestId('maintenance-status-disabled')).toHaveTextContent('Disabled');
			expect(screen.getByTestId('maintenance-status-expired')).toHaveTextContent('Expired');
		});

		// Toggle enable/disable
		await fireEvent.click(screen.getByTestId('maintenance-toggle-1'));
		await waitFor(() => {
			expect(updateSpy).toHaveBeenCalledWith(
				1,
				expect.objectContaining({ enabled: false })
			);
		});

		// Open delete confirmation ModalShell and confirm
		await fireEvent.click(screen.getByTestId('maintenance-delete-2'));
		expect(screen.getByTestId('maintenance-delete-modal')).toBeTruthy();
		await fireEvent.click(screen.getByTestId('maintenance-delete-confirm'));
		await waitFor(() => {
			expect(deleteSpy).toHaveBeenCalledWith(2);
			expect(onNotice).toHaveBeenCalledWith('Deleted maintenance window "Nightly Backup".');
		});
	});

	it('hides mutation actions for read-only users', async () => {
		vi.spyOn(maintenanceApi, 'listMaintenanceWindows').mockResolvedValue([fixtures[0]]);
		vi.spyOn(maintenanceApi, 'getActiveMaintenance').mockResolvedValue({
			windows: [],
			affected_server_ids: []
		});

		render(MaintenanceTab, {
			props: {
				canManageAlerts: false
			}
		});

		await waitFor(() => {
			expect(screen.getByText('Active Patch')).toBeTruthy();
		});
		expect(screen.queryByTestId('maintenance-new-button')).toBeNull();
		expect(screen.queryByTestId('maintenance-toggle-1')).toBeNull();
		expect(screen.queryByTestId('maintenance-edit-1')).toBeNull();
		expect(screen.queryByTestId('maintenance-delete-1')).toBeNull();
	});

	it('renders empty state and error retry state', async () => {
		vi.spyOn(maintenanceApi, 'listMaintenanceWindows').mockResolvedValue([]);
		vi.spyOn(maintenanceApi, 'getActiveMaintenance').mockResolvedValue({
			windows: [],
			affected_server_ids: []
		});

		const { unmount } = render(MaintenanceTab, {
			props: { canManageAlerts: true }
		});
		await waitFor(() => {
			expect(screen.getByTestId('maintenance-empty-state')).toBeTruthy();
		});
		unmount();

		vi.spyOn(maintenanceApi, 'listMaintenanceWindows').mockRejectedValue(
			new Error('backend offline')
		);
		render(MaintenanceTab, {
			props: { canManageAlerts: true }
		});
		await waitFor(() => {
			expect(screen.getByTestId('maintenance-tab-error')).toHaveTextContent('backend offline');
		});

		const docsLink = screen.getByTestId('maintenance-docs-link');
		expect(docsLink).toHaveAttribute(
			'href',
			'https://suar.terminalterbuka.com/docs/incident-operations/'
		);
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
	});
});
