import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import RuntimeInspectorPanel from './RuntimeInspectorPanel.svelte';
import {
	getContainerLogs,
	getRuntimeOverview,
	runContainerAction,
	runServiceAction
} from '$lib/runtime/client';
import type {
	ContainerLogsResponse,
	RuntimeOverview
} from '$lib/runtime/types';

vi.mock('$lib/runtime/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runtime/client')>();
	return {
		...actual,
		getRuntimeOverview: vi.fn(),
		runServiceAction: vi.fn(),
		runContainerAction: vi.fn(),
		getContainerLogs: vi.fn()
	};
});

function sampleOverview(overrides: Partial<RuntimeOverview> = {}): RuntimeOverview {
	return {
		serverId: 42,
		collectedAt: '2026-12-10T12:00:00Z',
		systemd: {
			available: true,
			truncated: false,
			services: [
				{
					unit: 'nginx.service',
					loadState: 'loaded',
					activeState: 'active',
					subState: 'running',
					description: 'A high performance web server'
				},
				{
					unit: 'postgresql.service',
					loadState: 'loaded',
					activeState: 'failed',
					subState: 'failed',
					description: 'PostgreSQL Cluster 16'
				},
				{
					unit: 'sshd.service',
					loadState: 'loaded',
					activeState: 'active',
					subState: 'running',
					description: 'OpenBSD Secure Shell server'
				},
				{
					unit: 'backup.service',
					loadState: 'loaded',
					activeState: 'inactive',
					subState: 'dead',
					description: 'Nightly backup job'
				}
			]
		},
		containers: {
			runtimes: ['docker', 'podman'],
			truncated: false,
			items: [
				{
					id: 'abc123456789',
					shortId: 'abc123456789',
					name: 'api-gateway',
					image: 'ghcr.io/suar/api:v1.2',
					runtime: 'docker',
					state: 'running',
					status: 'Up 3 hours',
					ports: '0.0.0.0:8080->8080/tcp',
					createdAt: '2026-12-10T09:00:00Z'
				},
				{
					id: 'def987654321',
					shortId: 'def987654321',
					name: 'worker-cron',
					image: 'docker.io/library/alpine:3.20',
					runtime: 'podman',
					state: 'exited',
					status: 'Exited (0) 20 minutes ago',
					ports: '',
					createdAt: '2026-12-10T08:00:00Z'
				}
			]
		},
		...overrides
	};
}

function sampleLogs(overrides: Partial<ContainerLogsResponse> = {}): ContainerLogsResponse {
	return {
		runtime: 'docker',
		container: 'abc123456789',
		tail: 200,
		lines: ['2026-12-10T12:00:01Z listening on :8080', '2026-12-10T12:00:02Z ready'],
		truncated: false,
		...overrides
	};
}

beforeEach(() => {
	vi.mocked(getRuntimeOverview).mockReset().mockResolvedValue(sampleOverview());
	vi.mocked(runServiceAction).mockReset().mockResolvedValue({
		unit: 'nginx.service',
		action: 'restart',
		ok: true,
		output: 'Reloaded nginx'
	});
	vi.mocked(runContainerAction).mockReset().mockResolvedValue({
		runtime: 'docker',
		container: 'abc123456789',
		action: 'restart',
		ok: true,
		output: 'abc123456789'
	});
	vi.mocked(getContainerLogs).mockReset().mockResolvedValue(sampleLogs());
});

describe('RuntimeInspectorPanel', () => {
	it('renders systemd services and docker/podman containers and filters via search and ui/select', async () => {
		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: true, canReadLogs: true }
		});

		const scrollContainer = await screen.findByTestId('systemd-services-scroll');
		expect(scrollContainer).toBeTruthy();
		expect(screen.getByTestId('containers-scroll')).toBeTruthy();

		const servicesTable = screen.getByTestId('systemd-services-table');
		expect(within(servicesTable).getByText('nginx.service')).toBeTruthy();
		expect(within(servicesTable).getByText('postgresql.service')).toBeTruthy();
		expect(within(servicesTable).getByText('sshd.service')).toBeTruthy();

		const containersTable = screen.getByTestId('containers-table');
		expect(within(containersTable).getByText('api-gateway')).toBeTruthy();
		expect(within(containersTable).getByText('Docker')).toBeTruthy();
		expect(within(containersTable).getByText('worker-cron')).toBeTruthy();
		expect(within(containersTable).getByText('Podman')).toBeTruthy();

		// Filter services by status select -> Failed
		await fireEvent.click(screen.getByLabelText('Service status'));
		await fireEvent.click(screen.getByRole('option', { name: 'Failed' }));
		expect(within(servicesTable).getByText('postgresql.service')).toBeTruthy();
		expect(within(servicesTable).queryByText('nginx.service')).toBeNull();

		// Reset service status to All and search by description
		await fireEvent.click(screen.getByLabelText('Service status'));
		await fireEvent.click(screen.getByRole('option', { name: 'All' }));
		await fireEvent.input(screen.getByLabelText('Search services'), {
			target: { value: 'web server' }
		});
		expect(within(servicesTable).getByText('nginx.service')).toBeTruthy();
		expect(within(servicesTable).queryByText('postgresql.service')).toBeNull();

		// Filter containers by status select -> Stopped
		await fireEvent.click(screen.getByLabelText('Container status'));
		await fireEvent.click(screen.getByRole('option', { name: 'Stopped' }));
		expect(within(containersTable).getByText('worker-cron')).toBeTruthy();
		expect(within(containersTable).queryByText('api-gateway')).toBeNull();

		// Search containers by image
		await fireEvent.click(screen.getByLabelText('Container status'));
		await fireEvent.click(screen.getByRole('option', { name: 'All' }));
		await fireEvent.input(screen.getByLabelText('Search containers'), {
			target: { value: 'ghcr.io/suar' }
		});
		expect(within(containersTable).getByText('api-gateway')).toBeTruthy();
		expect(within(containersTable).queryByText('worker-cron')).toBeNull();
	});

	it('gates control buttons on canManageRuntime while preserving Logs links and buttons', async () => {
		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: false, canReadLogs: true }
		});

		const servicesTable = await screen.findByTestId('systemd-services-table');
		const nginxRow = servicesTable.querySelector('tr[data-unit="nginx.service"]') as HTMLElement;
		const logsLink = within(nginxRow).getByRole('link', { name: 'Logs' });
		expect(logsLink.getAttribute('href')).toBe('/servers/42/logs?unit=nginx.service');

		expect(within(nginxRow).queryByRole('button', { name: 'Restart' })).toBeNull();
		expect(within(nginxRow).queryByRole('button', { name: 'More actions for nginx.service' })).toBeNull();

		const containersTable = screen.getByTestId('containers-table');
		const containerRow = containersTable.querySelector('tr[data-container="api-gateway"]') as HTMLElement;
		expect(within(containerRow).getByRole('button', { name: 'Logs' })).toBeTruthy();
		expect(within(containerRow).queryByRole('button', { name: 'Restart' })).toBeNull();
		expect(within(containerRow).queryByRole('button', { name: 'More actions for api-gateway' })).toBeNull();
	});

	it('hides the systemd Actions column completely when neither logs nor runtime management is permitted', async () => {
		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: false, canReadLogs: false }
		});

		const servicesTable = await screen.findByTestId('systemd-services-table');
		expect(within(servicesTable).queryByRole('columnheader', { name: 'Actions' })).toBeNull();
		const nginxRow = servicesTable.querySelector('tr[data-unit="nginx.service"]') as HTMLElement;
		expect(nginxRow.querySelectorAll('td')).toHaveLength(3);
		expect(within(nginxRow).queryByRole('link', { name: 'Logs' })).toBeNull();
		expect(within(nginxRow).queryByRole('button')).toBeNull();
	});

	it('requires confirmation dialog for Stop and any action on sshd.service with SSH disconnect warning', async () => {
		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: true, canReadLogs: true }
		});

		const servicesTable = await screen.findByTestId('systemd-services-table');
		const sshRow = servicesTable.querySelector('tr[data-unit="sshd.service"]') as HTMLElement;

		// Any action on sshd.service (e.g., Restart) must show confirmation with SSH disconnect risk
		await fireEvent.click(within(sshRow).getByRole('button', { name: 'Restart' }));
		const dialog = await screen.findByTestId('runtime-confirm-dialog');
		expect(dialog.textContent).toContain('sshd.service');
		expect(dialog.textContent).toContain('restart');
		expect(dialog.textContent).toMatch(/SSH disconnect risk/i);
		expect(runServiceAction).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
		expect(screen.queryByTestId('runtime-confirm-dialog')).toBeNull();

		// Stop on non-SSH service (inside ActionMenu) also prompts confirmation and runs on confirm
		const nginxRow = servicesTable.querySelector('tr[data-unit="nginx.service"]') as HTMLElement;
		await fireEvent.click(within(nginxRow).getByRole('button', { name: 'More actions for nginx.service' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Stop' }));
		const stopDialog = await screen.findByTestId('runtime-confirm-dialog');
		expect(stopDialog.textContent).toContain('nginx.service');
		expect(stopDialog.textContent).toContain('stop');

		vi.mocked(runServiceAction).mockResolvedValueOnce({
			unit: 'nginx.service',
			action: 'stop',
			ok: true,
			output: ''
		});
		await fireEvent.click(within(stopDialog).getByRole('button', { name: 'Confirm' }));
		await waitFor(() =>
			expect(runServiceAction).toHaveBeenCalledWith(42, {
				unit: 'nginx.service',
				action: 'stop'
			})
		);
		await waitFor(() => expect(getRuntimeOverview).toHaveBeenCalledTimes(2));
	});

	it('executes non-destructive service and container actions immediately and reloads overview', async () => {
		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: true, canReadLogs: true }
		});

		const servicesTable = await screen.findByTestId('systemd-services-table');
		const nginxRow = servicesTable.querySelector('tr[data-unit="nginx.service"]') as HTMLElement;
		await fireEvent.click(within(nginxRow).getByRole('button', { name: 'Restart' }));

		await waitFor(() =>
			expect(runServiceAction).toHaveBeenCalledWith(42, {
				unit: 'nginx.service',
				action: 'restart'
			})
		);
		expect(await screen.findByTestId('runtime-action-feedback')).toHaveTextContent(
			'Service nginx.service: restart succeeded.'
		);
		await waitFor(() => expect(getRuntimeOverview).toHaveBeenCalledTimes(2));

		const containersTable = screen.getByTestId('containers-table');
		const containerRow = containersTable.querySelector('tr[data-container="api-gateway"]') as HTMLElement;
		await fireEvent.click(within(containerRow).getByRole('button', { name: 'More actions for api-gateway' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Stop' }));
		const dialog = await screen.findByTestId('runtime-confirm-dialog');
		expect(dialog.textContent).toContain('api-gateway');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm' }));

		await waitFor(() =>
			expect(runContainerAction).toHaveBeenCalledWith(42, {
				runtime: 'docker',
				container: 'abc123456789',
				action: 'stop'
			})
		);
		await waitFor(() => expect(getRuntimeOverview).toHaveBeenCalledTimes(3));
	});

	it('opens ContainerLogsModal, changes tail, shows truncation warning, and copies/refreshes', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		Object.defineProperty(navigator, 'clipboard', {
			configurable: true,
			value: { writeText }
		});

		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: true, canReadLogs: true }
		});

		const containersTable = await screen.findByTestId('containers-table');
		const containerRow = containersTable.querySelector('tr[data-container="api-gateway"]') as HTMLElement;
		await fireEvent.click(within(containerRow).getByRole('button', { name: 'Logs' }));

		const modal = await screen.findByTestId('container-logs-modal');
		await waitFor(() =>
			expect(getContainerLogs).toHaveBeenCalledWith(
				42,
				'docker',
				'abc123456789',
				200,
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);
		expect(within(modal).getByText('2026-12-10T12:00:01Z listening on :8080')).toBeTruthy();

		// Switch tail to 500 and verify truncated warning
		vi.mocked(getContainerLogs).mockResolvedValueOnce(
			sampleLogs({
				tail: 500,
				lines: ['line-1', 'line-2', 'line-3'],
				truncated: true
			})
		);
		await fireEvent.click(within(modal).getByLabelText('Tail'));
		await fireEvent.click(screen.getByRole('option', { name: '500 lines' }));

		await waitFor(() =>
			expect(getContainerLogs).toHaveBeenLastCalledWith(
				42,
				'docker',
				'abc123456789',
				500,
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);
		expect(await within(modal).findByTestId('container-logs-truncated-badge')).toBeTruthy();
		expect(within(modal).getByTestId('container-logs-truncated-banner')).toBeTruthy();

		// Copy and Refresh
		await fireEvent.click(within(modal).getByRole('button', { name: 'Copy' }));
		await waitFor(() => expect(writeText).toHaveBeenCalledWith('line-1\nline-2\nline-3'));
		expect(within(modal).getByText('Copied')).toBeTruthy();

		await fireEvent.click(within(modal).getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(getContainerLogs).toHaveBeenCalledTimes(3));

		await fireEvent.click(within(modal).getByRole('button', { name: 'Close' }));
		expect(screen.queryByTestId('container-logs-modal')).toBeNull();
	});

	it('renders calm unavailable states when systemd and container runtimes are absent', async () => {
		vi.mocked(getRuntimeOverview).mockResolvedValueOnce(
			sampleOverview({
				systemd: {
					available: false,
					services: [],
					truncated: false,
					error: 'systemctl binary not found'
				},
				containers: {
					runtimes: [],
					items: [],
					truncated: false,
					error: 'docker socket permission denied'
				}
			})
		);

		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: false, canReadLogs: false }
		});

		const systemdUnavail = await screen.findByTestId('runtime-systemd-unavailable');
		expect(systemdUnavail.textContent).toContain('Systemd is not available on this host.');
		expect(systemdUnavail.textContent).toContain('systemctl binary not found');

		expect(screen.getByTestId('runtime-containers-unavailable').textContent).toContain(
			'No container runtime (Docker or Podman) detected on this host.'
		);
		expect(screen.getByTestId('runtime-containers-error').textContent).toContain(
			'docker socket permission denied'
		);
	});

	it('hides container Logs button and Actions column when canReadLogs and canManageRuntime are false', async () => {
		render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: false, canReadLogs: false }
		});

		const containersTable = await screen.findByTestId('containers-table');
		expect(within(containersTable).queryByRole('columnheader', { name: 'Actions' })).toBeNull();
		expect(within(containersTable).queryByRole('button', { name: 'Logs' })).toBeNull();
	});

	it('marks refreshSignal-triggered runtime reloads as background requests (X-Suar-Background: 1)', async () => {
		const view = render(RuntimeInspectorPanel, {
			props: { serverId: 42, canManageRuntime: false, canReadLogs: true, refreshSignal: 0 }
		});
		await waitFor(() => expect(getRuntimeOverview).toHaveBeenCalledTimes(1));
		expect(getRuntimeOverview).toHaveBeenLastCalledWith(
			42,
			expect.any(Function),
			expect.objectContaining({ background: false })
		);

		await view.rerender({ serverId: 42, canManageRuntime: false, canReadLogs: true, refreshSignal: 1 });
		await waitFor(() => expect(getRuntimeOverview).toHaveBeenCalledTimes(2));
		expect(getRuntimeOverview).toHaveBeenLastCalledWith(
			42,
			expect.any(Function),
			expect.objectContaining({ background: true })
		);
	});
});
