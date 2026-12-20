import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import type { RadarSnapshot } from '$lib/api/radar';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'servers.connect']
	} as { id: number; username: string; role: string; permissions: string[] } | null,
	fetchSnapshot: vi.fn(),
	fetchTelemetry: vi.fn(),
	getAlerts: vi.fn()
}));

vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		},
		url: new URL('http://localhost/radar')
	}
}));

vi.mock('$lib/api/radar', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/radar')>();
	return {
		...actual,
		fetchRadarSnapshot: mocks.fetchSnapshot
	};
});

vi.mock('$lib/monitoring/telemetry', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/monitoring/telemetry')>();
	return {
		...actual,
		fetchServerTelemetryHistory: mocks.fetchTelemetry
	};
});

vi.mock('$lib/alerts/client', () => ({
	getAlertOverview: mocks.getAlerts
}));

import { ApiError } from '$lib/api/client';
import RadarPage from './+page.svelte';

const baseSnapshot: RadarSnapshot = {
	generatedAt: '2026-12-20T12:00:00Z',
	poller: {
		enabled: true,
		status: 'running',
		intervalSeconds: 20,
		staleAfterSeconds: 120,
		inflight: 0
	},
	summary: { total: 2, online: 1, warning: 1, offline: 0, paused: 0, unknown: 0 },
	groups: [{ id: 1, name: 'Core' }],
	nodes: [
		{
			id: 1,
			name: 'core-1',
			hostname: '10.0.0.1',
			status: 'online',
			primaryGroup: { id: 1, name: 'Core' },
			groups: [{ id: 1, name: 'Core' }],
			tags: [],
			sshLatencyMs: 18,
			cpuPercent: 25,
			memoryPercent: 50,
			diskPercent: 40,
			netRxBps: 1000,
			netTxBps: 500,
			activeAlertsCount: 0,
			maxAlertSeverity: null,
			jumpHopCount: 0,
			lastSeenAt: '2026-12-20T12:00:00Z'
		},
		{
			id: 2,
			name: 'core-2',
			hostname: '10.0.0.2',
			status: 'warning',
			primaryGroup: { id: 1, name: 'Core' },
			groups: [{ id: 1, name: 'Core' }],
			tags: [],
			sshLatencyMs: 85,
			cpuPercent: 78,
			memoryPercent: 80,
			diskPercent: 50,
			netRxBps: 2000,
			netTxBps: 1000,
			activeAlertsCount: 0,
			maxAlertSeverity: null,
			jumpHopCount: 1,
			lastSeenAt: '2026-12-20T12:00:00Z'
		}
	]
};

describe('Radar Page (/radar)', () => {
	beforeEach(() => {
		window.localStorage.clear();
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			permissions: ['servers.read', 'servers.connect']
		};
		mocks.fetchSnapshot.mockReset();
		mocks.fetchTelemetry.mockReset();
		mocks.getAlerts.mockReset();
		mocks.fetchTelemetry.mockResolvedValue({ points: [{ latencyMsAvg: 18 }] });
		mocks.getAlerts.mockResolvedValue({ firing: [] });
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('loads snapshot, opens inspector on blip click, and closes on Escape', async () => {
		mocks.fetchSnapshot.mockResolvedValue(baseSnapshot);
		render(RadarPage);

		await waitFor(() => {
			expect(screen.getByTestId('radar-node-1')).toBeInTheDocument();
		});

		await fireEvent.click(screen.getByTestId('radar-node-1'));
		expect(screen.getByTestId('radar-inspector')).toBeInTheDocument();
		expect(screen.getByTestId('inspector-name')).toHaveTextContent('core-1');

		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(screen.queryByTestId('radar-inspector')).not.toBeInTheDocument();
	});

	it('persists ringMode and labelMode preferences to localStorage and refetches on filter change', async () => {
		mocks.fetchSnapshot.mockResolvedValue(baseSnapshot);
		render(RadarPage);

		await waitFor(() => {
			expect(mocks.fetchSnapshot).toHaveBeenCalledTimes(1);
		});

		await fireEvent.change(screen.getByTestId('radar-ring-select'), {
			target: { value: 'pressure' }
		});
		await fireEvent.change(screen.getByTestId('radar-label-select'), {
			target: { value: 'all' }
		});

		const prefs = JSON.parse(window.localStorage.getItem('suar.radar.prefs.v1') ?? '{}');
		expect(prefs).toEqual({ ringMode: 'pressure', labelMode: 'all' });

		await fireEvent.change(screen.getByTestId('radar-group-select'), {
			target: { value: '1' }
		});
		await waitFor(() => {
			expect(mocks.fetchSnapshot).toHaveBeenLastCalledWith(
				{ groupId: 1, status: 'all' },
				expect.anything()
			);
		});
	});

	it('keeps existing blips visible and shows retry banner when background refresh fails', async () => {
		mocks.fetchSnapshot
			.mockResolvedValueOnce(baseSnapshot)
			.mockRejectedValueOnce(new ApiError(500, 'server_error', 'Temporary failure'));

		render(RadarPage);
		await waitFor(() => {
			expect(screen.getByTestId('radar-node-1')).toBeInTheDocument();
		});

		// Trigger retry banner directly via group filter change after initial snapshot exists
		await fireEvent.change(screen.getByTestId('radar-status-select'), {
			target: { value: 'warning' }
		});

		await waitFor(() => {
			expect(screen.getByTestId('radar-refresh-error')).toBeInTheDocument();
		});
		// Blips remain intact
		expect(screen.getByTestId('radar-node-1')).toBeInTheDocument();
	});

	it('shows access denied without fetching when servers.read is missing', () => {
		mocks.user = { id: 2, username: 'noperm', role: 'viewer', permissions: [] };
		render(RadarPage);
		expect(screen.getByTestId('radar-access-denied')).toBeInTheDocument();
		expect(mocks.fetchSnapshot).not.toHaveBeenCalled();
	});
});
