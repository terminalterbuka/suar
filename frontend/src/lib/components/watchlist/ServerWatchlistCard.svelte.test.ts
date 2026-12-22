import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { ServerWatchlistResponse } from '$lib/api/watchlist';
import ServerWatchlistCard from './ServerWatchlistCard.svelte';

describe('ServerWatchlistCard', () => {
	it('renders empty state with Add service button for editors', () => {
		render(ServerWatchlistCard, {
			props: {
				watchlist: {
					serverId: 1,
					watchlistMode: 'inherit',
					serverItems: [],
					effectiveItems: [],
					statuses: []
				},
				canEdit: true,
				onSave: vi.fn()
			}
		});

		expect(screen.getByTestId('watchlist-empty-state')).toBeInTheDocument();
		expect(screen.getByTestId('watchlist-empty-add-btn')).toBeInTheDocument();
	});

	it('renders status rows with semantic pills and opens Configure editor', async () => {
		const wl: ServerWatchlistResponse = {
			serverId: 1,
			watchlistMode: 'inherit',
			serverItems: [
				{ runtime: 'systemd', unitName: 'nginx.service', displayName: 'Nginx', enabled: true, source: 'server' }
			],
			effectiveItems: [
				{ runtime: 'systemd', unitName: 'nginx.service', displayName: 'Nginx', enabled: true, source: 'server' },
				{ runtime: 'docker', unitName: 'redis', displayName: 'Redis', enabled: true, source: 'group' },
				{ runtime: 'podman', unitName: 'cache', displayName: 'Cache', enabled: true, source: 'group' }
			],
			statuses: [
				{
					serverId: 1,
					runtime: 'systemd',
					unitName: 'nginx.service',
					status: 'active',
					detail: 'active/running',
					checkedAt: '2026-12-23T00:00:00Z',
					changedAt: '2026-12-23T00:00:00Z'
				},
				{
					serverId: 1,
					runtime: 'docker',
					unitName: 'redis',
					status: 'failed',
					detail: 'restarting',
					checkedAt: '2026-12-23T00:00:00Z',
					changedAt: '2026-12-23T00:00:00Z'
				}
			]
		};

		render(ServerWatchlistCard, {
			props: { watchlist: wl, canEdit: true, onSave: vi.fn() }
		});

		expect(screen.getByTestId('watchlist-summary-text')).toHaveTextContent('1 down · 1/3 active');
		expect(screen.getByTestId('watchlist-status-row-systemd-nginx.service')).toHaveTextContent('active');
		expect(screen.getByTestId('watchlist-status-row-docker-redis')).toHaveTextContent('failed');
		expect(screen.getByTestId('watchlist-status-row-podman-cache')).toHaveTextContent('Pending first check');

		await fireEvent.click(screen.getByTestId('watchlist-configure-btn'));
		expect(screen.getByTestId('watchlist-editor')).toBeInTheDocument();
	});
});
