import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { ApiError } from '$lib/api/client';
import {
	fetchServerTelemetryHistory,
	type TelemetryHistoryResponse,
	type TelemetryPoint,
	type TelemetryRange
} from '$lib/monitoring/telemetry';
import TelemetryHistoryPanel from './TelemetryHistoryPanel.svelte';

vi.mock('$lib/monitoring/telemetry', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/monitoring/telemetry')>();
	return {
		...actual,
		fetchServerTelemetryHistory: vi.fn()
	};
});

function makePoint(overrides: Partial<TelemetryPoint> = {}): TelemetryPoint {
	return {
		timestamp: '2026-11-20T11:00:00Z',
		sampleCount: 4,
		status: 'online',
		cpuPercentAvg: 24.5,
		cpuPercentMax: 42.0,
		memoryPercentAvg: 58.2,
		memoryPercentMax: 64.0,
		diskPercentAvg: 40.0,
		diskPercentMax: 40.5,
		load1Avg: 0.45,
		load1Max: 0.85,
		latencyMsAvg: 18,
		latencyMsMax: 32,
		...overrides
	};
}

function makeHistory(
	overrides: Partial<TelemetryHistoryResponse> = {},
	range: TelemetryRange = '24h'
): TelemetryHistoryResponse {
	return {
		serverId: 42,
		range,
		bucketSeconds: 300,
		from: '2026-11-20T08:00:00Z',
		to: '2026-11-20T12:00:00Z',
		summary: {
			totalSamples: 144,
			uptimePercent: 99.4,
			cpuPercent: { min: 10.1, avg: 28.4, max: 76.2, latest: 31.5 },
			memoryPercent: { min: 45.0, avg: 58.2, max: 71.0, latest: 60.4 },
			diskPercent: { min: 39.0, avg: 40.0, max: 41.2, latest: 40.5 },
			load1: { min: 0.12, avg: 0.48, max: 1.92, latest: 0.55 },
			latencyMs: { min: 11, avg: 22, max: 89, latest: 19 }
		},
		points: [
			makePoint({ timestamp: '2026-11-20T08:30:00Z', cpuPercentAvg: 20.0, cpuPercentMax: 30.0 }),
			makePoint({ timestamp: '2026-11-20T09:00:00Z', cpuPercentAvg: 26.0, cpuPercentMax: 44.0 }),
			makePoint({
				timestamp: '2026-11-20T09:30:00Z',
				status: 'offline',
				sampleCount: 1,
				cpuPercentAvg: null,
				cpuPercentMax: null,
				memoryPercentAvg: null,
				memoryPercentMax: null,
				diskPercentAvg: null,
				diskPercentMax: null,
				load1Avg: null,
				load1Max: null,
				latencyMsAvg: null,
				latencyMsMax: null
			}),
			makePoint({ timestamp: '2026-11-20T10:30:00Z', cpuPercentAvg: 34.0, cpuPercentMax: 76.2 }),
			makePoint({ timestamp: '2026-11-20T11:30:00Z', cpuPercentAvg: 31.5, cpuPercentMax: 48.0 })
		],
		alerts: [
			{
				id: 101,
				ruleId: 7,
				ruleName: 'Host Offline Critical',
				eventType: 'firing',
				severity: 'critical',
				summary: 'Server unreachable during poll',
				timestamp: '2026-11-20T09:30:00Z'
			},
			{
				id: 102,
				ruleId: 7,
				ruleName: 'Host Offline Critical',
				eventType: 'resolved',
				severity: 'critical',
				summary: 'Server recovered',
				timestamp: '2026-11-20T10:25:00Z'
			}
		],
		...overrides
	};
}

beforeEach(() => {
	vi.mocked(fetchServerTelemetryHistory).mockReset();
});

describe('TelemetryHistoryPanel', () => {
	it('loads 24h range by default and renders KPI stats, uptime, sample count, and 5 charts', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(makeHistory());

		render(TelemetryHistoryPanel, { serverId: 42 });

		await waitFor(() =>
			expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledWith(
				42,
				'24h',
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);

		await waitFor(() => expect(screen.getByText('Uptime 99.4%')).toBeTruthy());
		expect(screen.getByTestId('telemetry-sample-count').textContent).toContain('144 samples');

		const charts = screen.getAllByTestId('metric-trend-chart');
		expect(charts).toHaveLength(5);
		expect(screen.getByRole('heading', { name: 'CPU Usage' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Memory Usage' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Disk Usage' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Load Average (1m)' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'SSH Latency' })).toBeTruthy();

		// Check Latest / Avg / Peak values on CPU chart
		const cpuChart = charts[0];
		expect(cpuChart.textContent).toContain('Latest');
		expect(cpuChart.textContent).toContain('31.5%');
		expect(cpuChart.textContent).toContain('Avg');
		expect(cpuChart.textContent).toContain('28.4%');
		expect(cpuChart.textContent).toContain('Peak');
		expect(cpuChart.textContent).toContain('76.2%');
	});

	it('switches ranges (1H, 24H, 7D) and aborts in-flight requests on rapid switches', async () => {
		let capturedSignals: AbortSignal[] = [];
		let resolve1h!: (v: TelemetryHistoryResponse) => void;

		vi.mocked(fetchServerTelemetryHistory)
			.mockImplementationOnce(async (_id, range, _f, opts) => {
				if (opts?.signal) capturedSignals.push(opts.signal);
				return makeHistory({}, range);
			})
			.mockImplementationOnce((_id, _range, _f, opts) => {
				if (opts?.signal) capturedSignals.push(opts.signal);
				return new Promise((r) => {
					resolve1h = r;
				});
			})
			.mockImplementationOnce(async (_id, range, _f, opts) => {
				if (opts?.signal) capturedSignals.push(opts.signal);
				return makeHistory(
					{
						range: '7d',
						summary: {
							...makeHistory().summary,
							uptimePercent: 98.1,
							totalSamples: 2016
						}
					},
					range
				);
			});

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByText('Uptime 99.4%')).toBeTruthy());

		const btn24h = screen.getByRole('button', { name: '24H' });
		const btn1h = screen.getByRole('button', { name: '1H' });
		const btn7d = screen.getByRole('button', { name: '7D' });
		expect(btn24h.getAttribute('aria-pressed')).toBe('true');

		// Rapid switch: 1H (stays pending) -> 7D (aborts 1H)
		await fireEvent.click(btn1h);
		expect(btn1h.getAttribute('aria-pressed')).toBe('true');
		await fireEvent.click(btn7d);
		expect(btn7d.getAttribute('aria-pressed')).toBe('true');

		expect(capturedSignals[1]?.aborted).toBe(true);
		await waitFor(() => expect(screen.getByText('Uptime 98.1%')).toBeTruthy());
		expect(screen.getByTestId('telemetry-sample-count').textContent).toContain('2016 samples');

		// Resolving the aborted 1H request later must not overwrite 7D data
		resolve1h(
			makeHistory({
				range: '1h',
				summary: { ...makeHistory().summary, uptimePercent: 50.0 }
			})
		);
		await waitFor(() => expect(screen.queryByText('Uptime 50.0%')).toBeNull());
		expect(screen.getByText('Uptime 98.1%')).toBeTruthy();
	});

	it('renders alert markers in both the SVG timeline and legend row', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(makeHistory());

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByTestId('telemetry-alert-legend')).toBeTruthy());

		const legend = screen.getByTestId('telemetry-alert-legend');
		expect(legend.textContent).toContain('Incidents in range (2):');
		expect(legend.textContent).toContain('1 firing');
		expect(legend.textContent).toContain('1 resolved');
		expect(legend.textContent).toContain('Host Offline Critical');

		const firingMarkers = document.querySelectorAll('[data-alert-marker="firing"]');
		const resolvedMarkers = document.querySelectorAll('[data-alert-marker="resolved"]');
		expect(firingMarkers.length).toBe(5);
		expect(resolvedMarkers.length).toBe(5);
	});

	it('splits SVG paths across offline/null gaps and renders single-point circles', async () => {
		const gappedHistory = makeHistory({
			points: [
				makePoint({ timestamp: '2026-11-20T08:15:00Z', cpuPercentAvg: 20.0, cpuPercentMax: 25.0 }),
				makePoint({ timestamp: '2026-11-20T08:45:00Z', cpuPercentAvg: 30.0, cpuPercentMax: 35.0 }),
				makePoint({
					timestamp: '2026-11-20T09:15:00Z',
					status: 'offline',
					cpuPercentAvg: null,
					cpuPercentMax: null
				}),
				makePoint({ timestamp: '2026-11-20T10:00:00Z', cpuPercentAvg: 55.0, cpuPercentMax: 60.0 }),
				makePoint({
					timestamp: '2026-11-20T10:30:00Z',
					status: 'unknown',
					cpuPercentAvg: 15.0,
					cpuPercentMax: 15.0
				}),
				makePoint({ timestamp: '2026-11-20T11:00:00Z', cpuPercentAvg: 40.0, cpuPercentMax: 50.0 }),
				makePoint({ timestamp: '2026-11-20T11:30:00Z', cpuPercentAvg: 42.0, cpuPercentMax: 52.0 })
			]
		});
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(gappedHistory);

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(5));

		const cpuChart = screen.getAllByTestId('metric-trend-chart')[0];
		const avgPath = cpuChart.querySelector('path[data-series="avg"]');
		expect(avgPath).toBeTruthy();

		const d = avgPath?.getAttribute('d') ?? '';
		const moveCount = (d.match(/\bM\b/g) ?? []).length;
		// Segment 1 (2 points) + Segment 2 (2 points) => 2 separate 'M' subpaths
		expect(moveCount).toBe(2);

		// Area fills are also split into 2 separate paths across the gaps
		const areaPaths = cpuChart.querySelectorAll('path[data-series="avg-area"]');
		expect(areaPaths).toHaveLength(2);

		// Middle isolated valid point (10:00Z) renders as a visible dot
		const loneDots = cpuChart.querySelectorAll('circle[data-single-point="true"]');
		expect(loneDots).toHaveLength(1);
	});

	it('displays interactive hover and keyboard crosshair tooltips with nearby alert info', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(makeHistory());

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(5));

		const cpuChart = screen.getAllByTestId('metric-trend-chart')[0];
		const interactiveRegion = cpuChart.querySelector('[role="region"]') as HTMLElement;
		const svg = cpuChart.querySelector('svg') as SVGSVGElement;
		vi.spyOn(svg, 'getBoundingClientRect').mockReturnValue({
			x: 0,
			y: 0,
			left: 0,
			top: 0,
			right: 600,
			bottom: 180,
			width: 600,
			height: 180,
			toJSON: () => ({})
		});

		// Point index 2 (09:30Z, offline, with firing alert at 09:30Z) sits at x = 48 + (1.5/4)*540 = 250.5
		await fireEvent.mouseMove(interactiveRegion, { clientX: 250 });

		expect(cpuChart.querySelector('[data-testid="chart-crosshair"]')).toBeTruthy();
		const tooltip = cpuChart.querySelector('[data-testid="chart-tooltip"]') as HTMLElement;
		expect(tooltip).toBeTruthy();
		expect(tooltip.textContent).toContain('Offline');
		expect(tooltip.textContent).toContain('Host Offline Critical');
		expect(tooltip.textContent).toContain('firing');

		// ArrowRight moves to next point (10:30Z, online, avg 34.0%)
		await fireEvent.keyDown(interactiveRegion, { key: 'ArrowRight' });
		expect(tooltip.textContent).toContain('Online');
		expect(tooltip.textContent).toContain('34.0%');
		expect(tooltip.textContent).toContain('76.2%');

		// Escape dismisses crosshair & tooltip
		await fireEvent.keyDown(interactiveRegion, { key: 'Escape' });
		expect(cpuChart.querySelector('[data-testid="chart-tooltip"]')).toBeNull();
	});

	it('renders calm empty state when no samples are recorded and single-point note for 1 point', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(
			makeHistory({
				summary: {
					...makeHistory().summary,
					totalSamples: 0,
					uptimePercent: null
				},
				points: [],
				alerts: []
			})
		);

		const view = render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByTestId('telemetry-empty-state')).toBeTruthy());
		expect(screen.getByText(/No telemetry samples recorded in this time range yet/)).toBeTruthy();

		// Now test single-point state
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(
			makeHistory({
				summary: {
					...makeHistory().summary,
					totalSamples: 1
				},
				points: [makePoint({ timestamp: '2026-11-20T11:30:00Z' })],
				alerts: []
			})
		);

		await fireEvent.click(screen.getByRole('button', { name: 'Refresh telemetry history' }));
		await waitFor(() => expect(screen.getByTestId('telemetry-single-point-note')).toBeTruthy());
		expect(screen.getByTestId('telemetry-sample-count').textContent).toContain('1 sample');
		expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(5);
		view.unmount();
	});

	it('renders error banner on API failure and recovers on Retry', async () => {
		vi.mocked(fetchServerTelemetryHistory)
			.mockRejectedValueOnce(new ApiError(503, 'unavailable', 'Telemetry store unavailable'))
			.mockResolvedValueOnce(makeHistory());

		render(TelemetryHistoryPanel, { serverId: 42 });

		await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
		expect(screen.getByRole('alert').textContent).toContain('Telemetry store unavailable');

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(5));
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('supports 15M and 30M quick ranges and dynamic single-bucket labels', async () => {
		vi.mocked(fetchServerTelemetryHistory)
			.mockResolvedValueOnce(makeHistory())
			.mockResolvedValueOnce(
				makeHistory(
					{
						range: '15m',
						bucketSeconds: 15,
						summary: { ...makeHistory().summary, totalSamples: 6 },
						points: [makePoint({ sampleCount: 6 })]
					},
					'15m'
				)
			)
			.mockResolvedValueOnce(makeHistory({ range: '30m', bucketSeconds: 30 }, '30m'));

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(5));

		await fireEvent.click(screen.getByRole('button', { name: '15M' }));
		await waitFor(() =>
			expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledWith(
				42,
				'15m',
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);
		expect(screen.getByTestId('telemetry-single-point-note').textContent).toContain('6 samples fall within a single 15-second bucket');

		await fireEvent.click(screen.getByRole('button', { name: '30M' }));
		await waitFor(() =>
			expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledWith(
				42,
				'30m',
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);
	});

	it('renders Power Draw chart when power samples exist and empty hint when absent', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(
			makeHistory({
				summary: {
					totalSamples: 12,
					uptimePercent: 100,
					cpuPercent: { min: 10, avg: 20, max: 30, latest: 22 },
					memoryPercent: { min: 40, avg: 45, max: 50, latest: 46 },
					diskPercent: { min: 30, avg: 30, max: 30, latest: 30 },
					load1: { min: 0.1, avg: 0.2, max: 0.4, latest: 0.2 },
					latencyMs: { min: 10, avg: 12, max: 15, latest: 12 },
					powerWatts: { min: 60, avg: 68, max: 75, latest: 70 }
				},
				points: [makePoint({ powerWattsAvg: 68, powerWattsMax: 75 })]
			})
		);

		render(TelemetryHistoryPanel, { props: { serverId: 42 } });
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(6));
		expect(screen.getByText('Power Draw')).toBeTruthy();

		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(makeHistory({ points: [makePoint()] }));
		await fireEvent.click(screen.getByRole('button', { name: '1H' }));
		await waitFor(() => expect(screen.getByTestId('telemetry-power-empty')).toBeTruthy());
		expect(screen.getByRole('link', { name: 'Configure power settings' }).getAttribute('href')).toBe(
			'/servers/42/edit'
		);
	});
});
