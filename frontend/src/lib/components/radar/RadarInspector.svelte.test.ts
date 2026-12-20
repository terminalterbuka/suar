import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import type { RadarNode } from '$lib/api/radar';
import RadarInspector from './RadarInspector.svelte';

const mocks = vi.hoisted(() => ({
	fetchTelemetry: vi.fn(),
	getAlerts: vi.fn()
}));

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

function makeNode(overrides: Partial<RadarNode> = {}): RadarNode {
	return {
		id: overrides.id ?? 10,
		name: overrides.name ?? 'app-core-1',
		hostname: overrides.hostname ?? '10.0.1.10',
		status: overrides.status ?? 'online',
		primaryGroup: overrides.primaryGroup ?? { id: 1, name: 'Core' },
		groups: overrides.groups ?? [{ id: 1, name: 'Core' }],
		tags: overrides.tags ?? [{ id: 2, name: 'prod' }],
		sshLatencyMs: overrides.sshLatencyMs !== undefined ? overrides.sshLatencyMs : 22,
		cpuPercent: overrides.cpuPercent !== undefined ? overrides.cpuPercent : 35,
		memoryPercent: overrides.memoryPercent !== undefined ? overrides.memoryPercent : 62,
		diskPercent: overrides.diskPercent !== undefined ? overrides.diskPercent : 48,
		netRxBps: overrides.netRxBps !== undefined ? overrides.netRxBps : 1500,
		netTxBps: overrides.netTxBps !== undefined ? overrides.netTxBps : 2_500_000,
		activeAlertsCount: overrides.activeAlertsCount ?? 0,
		maxAlertSeverity: overrides.maxAlertSeverity ?? null,
		jumpHopCount: overrides.jumpHopCount ?? 0,
		lastSeenAt: overrides.lastSeenAt ?? '2026-12-20T12:00:00Z'
	};
}

describe('RadarInspector', () => {
	beforeEach(() => {
		mocks.fetchTelemetry.mockReset();
		mocks.getAlerts.mockReset();
	});

	it('renders instant metrics, route badge, network B/s formatting, and action links with RBAC', async () => {
		mocks.fetchTelemetry.mockResolvedValue({
			points: [{ latencyMsAvg: 18 }, { latencyMsAvg: 24 }, { latencyMsAvg: 21 }]
		});

		render(RadarInspector, {
			props: {
				node: makeNode({ jumpHopCount: 2 }),
				canConnect: true
			}
		});

		expect(screen.getByTestId('inspector-name')).toHaveTextContent('app-core-1');
		expect(screen.getByTestId('inspector-route')).toHaveTextContent('via 2 hops');
		expect(screen.getByTestId('inspector-metric-cpu')).toHaveTextContent('35%');
		expect(screen.getByTestId('inspector-net-rx')).toHaveTextContent('1.5 KB/s');
		expect(screen.getByTestId('inspector-net-tx')).toHaveTextContent('2.5 MB/s');
		expect(screen.getByTestId('inspector-open-server')).toHaveAttribute('href', '/servers/10');
		expect(screen.getByTestId('inspector-ssh-terminal')).toHaveAttribute(
			'href',
			'/servers/10/terminal'
		);

		// No active alerts -> should NOT fetch alerts overview
		expect(mocks.getAlerts).not.toHaveBeenCalled();
		expect(screen.getByTestId('inspector-alerts-none')).toBeInTheDocument();

		await waitFor(() => {
			expect(screen.getByTestId('inspector-sparkline')).toBeInTheDocument();
		});
	});

	it('renders null metric fallbacks, Direct route, and hides SSH Terminal without permission', async () => {
		mocks.fetchTelemetry.mockResolvedValue({ points: [] });

		render(RadarInspector, {
			props: {
				node: makeNode({
					jumpHopCount: 0,
					cpuPercent: null,
					memoryPercent: null,
					diskPercent: null,
					netRxBps: null,
					netTxBps: null
				}),
				canConnect: false
			}
		});

		expect(screen.getByTestId('inspector-route')).toHaveTextContent('Direct');
		expect(screen.getByTestId('inspector-metric-cpu')).toHaveTextContent('—');
		expect(screen.getByTestId('inspector-net-rx')).toHaveTextContent('—');
		expect(screen.queryByTestId('inspector-ssh-terminal')).not.toBeInTheDocument();

		await waitFor(() => {
			expect(screen.getByTestId('inspector-sparkline-empty')).toBeInTheDocument();
		});
	});

	it('fetches active alerts only when activeAlertsCount > 0 and filters by serverId', async () => {
		mocks.fetchTelemetry.mockResolvedValue({ points: [{ latencyMsAvg: 12 }] });
		mocks.getAlerts.mockResolvedValue({
			firing: [
				{
					ruleId: 1,
					serverId: 10,
					ruleName: 'CPU High',
					severity: 'critical',
					firedAt: '2026-12-20T11:55:00Z'
				},
				{
					ruleId: 2,
					serverId: 99,
					ruleName: 'Other Server Alert',
					severity: 'warning',
					firedAt: '2026-12-20T11:55:00Z'
				}
			]
		});

		render(RadarInspector, {
			props: {
				node: makeNode({ id: 10, activeAlertsCount: 1, maxAlertSeverity: 'critical' })
			}
		});

		await waitFor(() => {
			const list = screen.getByTestId('inspector-alerts-list');
			expect(list).toHaveTextContent('CPU High');
			expect(list).not.toHaveTextContent('Other Server Alert');
		});
	});

	it('aborts prior telemetry request on rapid node switch and handles errors gracefully', async () => {
		const signals: AbortSignal[] = [];
		mocks.fetchTelemetry.mockImplementation((id: number, _range: string, _f: unknown, opts?: { signal?: AbortSignal }) => {
			if (opts?.signal) signals.push(opts.signal);
			if (id === 1) {
				return new Promise(() => {
					// intentionally unresolved
				});
			}
			return Promise.reject(new Error('boom'));
		});

		const { rerender } = render(RadarInspector, {
			props: { node: makeNode({ id: 1 }) }
		});
		await rerender({ node: makeNode({ id: 2 }) });

		expect(signals[0]?.aborted).toBe(true);
		await waitFor(() => {
			expect(screen.getByTestId('inspector-sparkline-error')).toBeInTheDocument();
		});
	});
});
