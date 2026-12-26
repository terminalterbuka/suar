import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import ServerUptimePanel from './ServerUptimePanel.svelte';
import * as uptimeApi from '$lib/api/uptime';

describe('ServerUptimePanel', () => {
	beforeEach(() => {
		vi.restoreAllMocks();
	});

	it('renders SLA metrics, active incident banner, and incident table', async () => {
		vi.spyOn(uptimeApi, 'fetchServerUptime').mockResolvedValue({
			server_id: 7,
			sla_24h: 95.83,
			sla_7d: 99.4,
			sla_30d: 99.92,
			mttr_seconds: 185,
			incident_count: 1,
			active_incident: {
				id: 1,
				server_id: 7,
				status: 'offline',
				started_at: '2026-12-21T10:00:00Z',
				ended_at: null,
				duration_seconds: null,
				reason: 'ssh_timeout',
				created_at: '2026-12-21T10:00:00Z'
			},
			incidents: [
				{
					id: 1,
					server_id: 7,
					status: 'offline',
					started_at: '2026-12-21T10:00:00Z',
					ended_at: null,
					duration_seconds: null,
					reason: 'ssh_timeout',
					created_at: '2026-12-21T10:00:00Z'
				}
			]
		});

		render(ServerUptimePanel, { props: { serverId: 7 } });

		await waitFor(() => {
			expect(screen.getByText('95.83%')).toBeTruthy();
			expect(screen.getByText('99.40%')).toBeTruthy();
			expect(screen.getByText('99.92%')).toBeTruthy();
			expect(screen.getByText('3m 5s')).toBeTruthy();
			expect(screen.getByText('Currently offline')).toBeTruthy();
			expect(screen.getByText('Ongoing')).toBeTruthy();
		});
	});

	it('renders empty state when there are no incidents', async () => {
		vi.spyOn(uptimeApi, 'fetchServerUptime').mockResolvedValue({
			server_id: 8,
			sla_24h: 100,
			sla_7d: 100,
			sla_30d: 100,
			mttr_seconds: null,
			incident_count: 0,
			active_incident: null,
			incidents: []
		});

		render(ServerUptimePanel, { props: { serverId: 8 } });

		await waitFor(() => {
			expect(
				screen.getByText('No downtime incidents recorded in the last 30 days.')
			).toBeTruthy();
		});
	});

	it('renders error state with retry button on failure', async () => {
		vi.spyOn(uptimeApi, 'fetchServerUptime').mockRejectedValue(new Error('network down'));

		render(ServerUptimePanel, { props: { serverId: 9 } });

		await waitFor(() => {
			expect(screen.getByText('network down')).toBeTruthy();
			expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy();
		});
	});

	it('renders planned maintenance exclusion note only when maintenance_excluded_seconds > 0', async () => {
		vi.spyOn(uptimeApi, 'fetchServerUptime').mockResolvedValue({
			server_id: 10,
			sla_24h: 100,
			sla_7d: 100,
			sla_30d: 100,
			maintenance_excluded_seconds: 2700,
			mttr_seconds: null,
			incident_count: 0,
			active_incident: null,
			incidents: []
		});

		const { unmount } = render(ServerUptimePanel, { props: { serverId: 10 } });
		await waitFor(() => {
			expect(screen.getByTestId('uptime-maintenance-excluded')).toHaveTextContent(
				'Excludes 45m planned maintenance (30d)'
			);
		});
		unmount();

		vi.spyOn(uptimeApi, 'fetchServerUptime').mockResolvedValue({
			server_id: 11,
			sla_24h: 100,
			sla_7d: 100,
			sla_30d: 100,
			maintenance_excluded_seconds: 0,
			mttr_seconds: null,
			incident_count: 0,
			active_incident: null,
			incidents: []
		});
		render(ServerUptimePanel, { props: { serverId: 11 } });
		await waitFor(() => {
			expect(screen.getByText('No downtime incidents recorded in the last 30 days.')).toBeTruthy();
		});
		expect(screen.queryByTestId('uptime-maintenance-excluded')).toBeNull();
	});
});
