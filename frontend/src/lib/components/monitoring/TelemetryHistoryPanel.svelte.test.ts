import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { ApiError } from '$lib/api/client';
import {
	computeSarQAverage,
	computeSarQRows,
	fetchServerTelemetryHistory,
	formatBytesPerSec,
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
	it('loads 24h range by default and renders KPI stats, uptime, sample count, and telemetry cards', async () => {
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
		expect(screen.queryByTestId('telemetry-sample-count')).toBeNull();

		const trendCharts = screen.getAllByTestId('metric-trend-chart');
		expect(trendCharts).toHaveLength(3);
		const cpuChart = screen.getByTestId('cpu-breakdown-chart');
		expect(cpuChart).toBeTruthy();
		expect(screen.getByTestId('load-average-card')).toBeTruthy();
		expect(screen.getByTestId('network-throughput-card')).toBeTruthy();

		expect(screen.getByRole('heading', { name: 'CPU Usage' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Memory Usage' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Disk Usage' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Load Average' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'Network Throughput' })).toBeTruthy();
		expect(screen.getByRole('heading', { name: 'SSH Latency' })).toBeTruthy();

		// Check Now / Avg / Max values on CPU chart
		expect(cpuChart.textContent).toContain('Now');
		expect(cpuChart.textContent).toContain('31.5%');
		expect(cpuChart.textContent).toContain('Avg');
		expect(cpuChart.textContent).toContain('28.4%');
		expect(cpuChart.textContent).toContain('Max');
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
		expect(screen.queryByTestId('telemetry-sample-count')).toBeNull();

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
		await waitFor(() => expect(screen.getByTestId('cpu-breakdown-chart')).toBeTruthy());

		const cpuChart = screen.getByTestId('cpu-breakdown-chart');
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
		await waitFor(() => expect(screen.getByTestId('cpu-breakdown-chart')).toBeTruthy());

		const cpuChart = screen.getByTestId('cpu-breakdown-chart');
		const interactiveRegion = cpuChart.querySelector('[role="region"]') as HTMLElement;
		const svg = cpuChart.querySelector('svg[role="img"]') as SVGSVGElement;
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
		expect(screen.queryByTestId('telemetry-sample-count')).toBeNull();
		expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(3);
		expect(screen.getByTestId('cpu-breakdown-chart')).toBeTruthy();
		expect(screen.getByTestId('load-average-card')).toBeTruthy();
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
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(3));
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
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(3));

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
		await waitFor(() => expect(screen.getAllByTestId('metric-trend-chart')).toHaveLength(4));
		expect(screen.getByText('Power Draw')).toBeTruthy();

		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(makeHistory({ points: [makePoint()] }));
		await fireEvent.click(screen.getByRole('button', { name: '1H' }));
		await waitFor(() => expect(screen.getByTestId('telemetry-power-empty')).toBeTruthy());
		expect(screen.getByRole('link', { name: 'Configure power settings' }).getAttribute('href')).toBe(
			'/servers/42/edit'
		);
	});

	it('renders stacked CPU breakdown when breakdown fields exist and falls back cleanly for legacy points', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(
			makeHistory({
				points: [
					makePoint({
						timestamp: '2026-11-20T09:00:00Z',
						cpuPercentAvg: 45,
						cpuUserPctAvg: 25,
						cpuSystemPctAvg: 12,
						cpuIowaitPctAvg: 5,
						cpuIrqPctAvg: 1,
						cpuOtherPctAvg: 2
					}),
					makePoint({
						timestamp: '2026-11-20T10:00:00Z',
						cpuPercentAvg: 50,
						cpuUserPctAvg: 30,
						cpuSystemPctAvg: 10,
						cpuIowaitPctAvg: 7,
						cpuIrqPctAvg: 1,
						cpuOtherPctAvg: 2
					})
				]
			})
		);

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByTestId('cpu-breakdown-chart')).toBeTruthy());

		const cpuCard = screen.getByTestId('cpu-breakdown-chart');
		const svg = cpuCard.querySelector('svg[role="img"]') as SVGSVGElement;
		expect(svg.getAttribute('data-mode')).toBe('breakdown');
		expect(cpuCard.querySelector('path[data-stack-area="user"]')).toBeTruthy();
		expect(cpuCard.querySelector('path[data-stack-area="system"]')).toBeTruthy();
		expect(cpuCard.querySelector('path[data-stack-area="iowait"]')).toBeTruthy();
		expect(cpuCard.querySelector('path[data-stack-area="irq"]')).toBeTruthy();
		expect(cpuCard.querySelector('path[data-stack-area="other"]')).toBeTruthy();
		expect(screen.getByTestId('cpu-breakdown-legend').textContent).toContain('Iowait');

		// Hover to inspect tooltip with breakdown components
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
		const region = cpuCard.querySelector('[role="region"]') as HTMLElement;
		await fireEvent.mouseMove(region, { clientX: 50 });
		const tooltip = cpuCard.querySelector('[data-testid="chart-tooltip"]') as HTMLElement;
		expect(tooltip.textContent).toContain('CPU %');
		expect(tooltip.textContent).toContain('25.0%');
		expect(tooltip.textContent).toContain('12.0%');

		// Switch to 1H with legacy CPU-only data (no breakdown fields)
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(makeHistory({}, '1h'));
		await fireEvent.click(screen.getByRole('button', { name: '1H' }));
		await waitFor(() => {
			const updatedSvg = screen.getByTestId('cpu-breakdown-chart').querySelector('svg[role="img"]');
			expect(updatedSvg?.getAttribute('data-mode')).toBe('fallback');
		});
		expect(screen.getByTestId('cpu-breakdown-chart').querySelector('path[data-series="avg"]')).toBeTruthy();
	});

	it('renders LoadAverageCard with vCPU reference line and switches to sar -q table with Average row', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(
			makeHistory({
				summary: {
					...makeHistory().summary,
					cpuCores: 4
				},
				points: [
					makePoint({
						timestamp: '2026-11-20T09:00:00Z',
						load1Avg: 1.0,
						load5Avg: 0.8,
						load15Avg: 0.6,
						runqSizeAvg: 2,
						procsTotalAvg: 120,
						procsBlockedAvg: 0
					}),
					makePoint({
						timestamp: '2026-11-20T10:00:00Z',
						load1Avg: 2.0,
						load5Avg: 1.2,
						load15Avg: 0.9,
						runqSizeAvg: 4,
						procsTotalAvg: 130,
						procsBlockedAvg: 2
					})
				]
			})
		);

		render(TelemetryHistoryPanel, { serverId: 42, cpuCores: 4 });
		await waitFor(() => expect(screen.getByTestId('load-average-card')).toBeTruthy());

		const loadCard = screen.getByTestId('load-average-card');
		expect(within(loadCard).getByTestId('load-vcpu-badge').textContent).toContain('4 vCPU');
		expect(loadCard.querySelector('[data-testid="load-vcpu-refline"]')).toBeTruthy();
		expect(loadCard.querySelector('path[data-series="load1"]')).toBeTruthy();
		expect(loadCard.querySelector('path[data-series="load5"]')).toBeTruthy();
		expect(loadCard.querySelector('path[data-series="load15"]')).toBeTruthy();

		// Switch to Table (sar -q)
		const tableBtn = within(loadCard).getByRole('button', { name: /Table/i });
		await fireEvent.click(tableBtn);
		expect(tableBtn.getAttribute('aria-pressed')).toBe('true');

		const table = within(loadCard).getByRole('table');
		expect(table.textContent).toContain('runq-sz');
		expect(table.textContent).toContain('plist-sz');
		expect(table.textContent).toContain('ldavg-1');
		expect(table.textContent).toContain('ldavg-5');
		expect(table.textContent).toContain('ldavg-15');
		expect(table.textContent).toContain('blocked');

		const avgRow = within(loadCard).getByTestId('sarq-average-row');
		expect(avgRow.textContent).toContain('Average:');
		expect(avgRow.textContent).toContain('3'); // avg(2,4)
		expect(avgRow.textContent).toContain('125'); // avg(120,130)
		expect(avgRow.textContent).toContain('1.50'); // avg(1.0,2.0)
		expect(avgRow.textContent).toContain('1.00'); // avg(0.8,1.2)
		expect(avgRow.textContent).toContain('0.75'); // avg(0.6,0.9)
		expect(avgRow.textContent).toContain('1'); // avg(0,2)
	});

	it('renders NetworkThroughputCard interface badge, scaled units, and error badge only when errors > 0', async () => {
		vi.mocked(fetchServerTelemetryHistory)
			.mockResolvedValueOnce(
				makeHistory({
					summary: {
						...makeHistory().summary,
						netInterface: 'ens3',
						netRxBps: { min: 1500, avg: 2_500_000, max: 5_000_000, latest: 2_500_000 },
						netTxBps: { min: 500, avg: 15_000, max: 30_000, latest: 15_000 }
					},
					points: [
						makePoint({
							timestamp: '2026-11-20T09:00:00Z',
							netRxBpsAvg: 2_000_000,
							netTxBpsAvg: 12_000,
							netRxErrorsSum: 0,
							netTxErrorsSum: 0
						}),
						makePoint({
							timestamp: '2026-11-20T10:00:00Z',
							netRxBpsAvg: 3_000_000,
							netTxBpsAvg: 18_000,
							netRxErrorsSum: 2,
							netTxErrorsSum: 1
						})
					]
				})
			)
			.mockResolvedValueOnce(
				makeHistory({
					summary: {
						...makeHistory().summary,
						netInterface: 'eth0',
						netRxBps: { min: 1000, avg: 2000, max: 3000, latest: 2000 },
						netTxBps: { min: 500, avg: 1000, max: 1500, latest: 1000 }
					},
					points: [
						makePoint({
							timestamp: '2026-11-20T09:00:00Z',
							netRxBpsAvg: 1500,
							netTxBpsAvg: 1000,
							netRxErrorsSum: 0,
							netTxErrorsSum: 0
						}),
						makePoint({
							timestamp: '2026-11-20T10:00:00Z',
							netRxBpsAvg: 2500,
							netTxBpsAvg: 1000,
							netRxErrorsSum: 0,
							netTxErrorsSum: 0
						})
					]
				}, '1h')
			);

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByTestId('network-iface-badge')).toBeTruthy());

		const netCard = screen.getByTestId('network-throughput-card');
		expect(within(netCard).getByTestId('network-iface-badge').textContent).toContain('ens3');
		expect(within(netCard).getByTestId('network-errors-badge').textContent).toContain('3 errors');
		expect(netCard.textContent).toContain('2.5 MB/s');
		expect(netCard.textContent).toContain('15.0 KB/s');
		expect(netCard.querySelector('path[data-series="rx"]')).toBeTruthy();
		expect(netCard.querySelector('path[data-series="tx"]')).toBeTruthy();

		// Switch to 1H with 0 errors -> error badge must disappear
		await fireEvent.click(screen.getByRole('button', { name: '1H' }));
		await waitFor(() => expect(within(netCard).getByTestId('network-iface-badge').textContent).toContain('eth0'));
		expect(within(netCard).queryByTestId('network-errors-badge')).toBeNull();
	});

	it('opens ChartExpandModal on Expand click, switches range inside modal, and toggles series chips', async () => {
		vi.mocked(fetchServerTelemetryHistory)
			.mockResolvedValueOnce(
				makeHistory({
					points: [
						makePoint({
							timestamp: '2026-11-20T09:00:00Z',
							cpuPercentAvg: 40,
							cpuUserPctAvg: 25,
							cpuSystemPctAvg: 10,
							cpuIowaitPctAvg: 5,
							cpuIrqPctAvg: 0,
							cpuOtherPctAvg: 0
						}),
						makePoint({
							timestamp: '2026-11-20T10:00:00Z',
							cpuPercentAvg: 50,
							cpuUserPctAvg: 30,
							cpuSystemPctAvg: 12,
							cpuIowaitPctAvg: 8,
							cpuIrqPctAvg: 0,
							cpuOtherPctAvg: 0
						})
					]
				})
			)
			.mockResolvedValueOnce(
				makeHistory(
					{
						range: '7d',
						points: [
							makePoint({
								timestamp: '2026-11-18T09:00:00Z',
								cpuPercentAvg: 35,
								cpuUserPctAvg: 20,
								cpuSystemPctAvg: 10,
								cpuIowaitPctAvg: 5,
								cpuIrqPctAvg: 0,
								cpuOtherPctAvg: 0
							}),
							makePoint({
								timestamp: '2026-11-20T09:00:00Z',
								cpuPercentAvg: 45,
								cpuUserPctAvg: 25,
								cpuSystemPctAvg: 12,
								cpuIowaitPctAvg: 8,
								cpuIrqPctAvg: 0,
								cpuOtherPctAvg: 0
							})
						]
					},
					'7d'
				)
			);

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByRole('button', { name: 'Expand CPU Usage chart' })).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Expand CPU Usage chart' }));

		const dialog = screen.getByRole('dialog', { name: 'CPU Usage' });
		expect(dialog).toBeTruthy();

		// Switch range inside modal
		const rangeGroup = within(dialog).getByRole('group', { name: 'Time range' });
		await fireEvent.click(within(rangeGroup).getByRole('button', { name: '7D' }));
		await waitFor(() =>
			expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledWith(
				42,
				'7d',
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);

		// Toggle 'User' series chip inside modal
		const seriesGroup = within(dialog).getByRole('group', { name: 'Chart series' });
		const userChip = within(seriesGroup).getByRole('button', { name: 'User' });
		expect(userChip.getAttribute('aria-pressed')).toBe('true');
		expect(dialog.querySelector('path[data-stack-area="user"]')).toBeTruthy();

		await fireEvent.click(userChip);
		expect(userChip.getAttribute('aria-pressed')).toBe('false');
		expect(dialog.querySelector('path[data-stack-area="user"]')).toBeNull();
		expect(dialog.querySelector('path[data-stack-area="system"]')).toBeTruthy();

		// Close modal
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close expanded chart' }));
		expect(screen.queryByRole('dialog')).toBeNull();
	});
});

describe('telemetry helpers', () => {
	it('formatBytesPerSec auto-scales bytes and bits cleanly', () => {
		expect(formatBytesPerSec(null)).toBe('—');
		expect(formatBytesPerSec(Number.NaN)).toBe('—');
		expect(formatBytesPerSec(512)).toBe('512 B/s');
		expect(formatBytesPerSec(1500)).toBe('1.5 KB/s');
		expect(formatBytesPerSec(2_500_000)).toBe('2.5 MB/s');
		expect(formatBytesPerSec(3_000_000_000)).toBe('3.0 GB/s');
		expect(formatBytesPerSec(125_000, true)).toBe('1.0 Mbps');
	});

	it('computeSarQRows and computeSarQAverage handle sparse/null columns', () => {
		const rows = computeSarQRows([
			makePoint({ timestamp: '2026-11-20T09:00:00Z', load1Avg: 1.0, runqSizeAvg: 2 }),
			makePoint({ timestamp: '2026-11-20T10:00:00Z', load1Avg: 3.0, runqSizeAvg: null })
		]);
		expect(rows).toHaveLength(2);
		const avg = computeSarQAverage(rows);
		expect(avg.ldavg1).toBe(2.0);
		expect(avg.runqSz).toBe(2);
		expect(avg.blocked).toBeNull();
	});

	it('scales SSH Latency Y-axis for >400ms spikes even when mixed bucket status is offline', async () => {
		const history = makeHistory({
			summary: {
				...makeHistory().summary,
				latencyMs: { min: 7, avg: 166, max: 473, latest: 447 }
			},
			points: [
				makePoint({
					timestamp: '2026-11-20T09:00:00Z',
					status: 'online',
					latencyMsAvg: 7.5,
					latencyMsMax: 9
				}),
				makePoint({
					timestamp: '2026-11-20T10:00:00Z',
					status: 'online',
					latencyMsAvg: 8.2,
					latencyMsMax: 10
				}),
				makePoint({
					timestamp: '2026-11-20T11:00:00Z',
					status: 'offline',
					latencyMsAvg: 447,
					latencyMsMax: 473
				})
			]
		});
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(history);

		render(TelemetryHistoryPanel, { serverId: 42 });
		await waitFor(() => expect(screen.getByRole('heading', { name: 'SSH Latency' })).toBeTruthy());

		const latencyCard = screen
			.getAllByTestId('metric-trend-chart')
			.find((el) => el.textContent?.includes('SSH Latency'));
		expect(latencyCard).toBeTruthy();
		const tickValues = Array.from(latencyCard!.querySelectorAll('svg text'))
			.map((el) => el.textContent ?? '')
			.filter((txt) => txt.endsWith('ms'))
			.map((txt) => Number.parseFloat(txt.replace(/[^\d.]/g, '')));
		expect(Math.max(...tickValues)).toBeGreaterThanOrEqual(473);
	});
});

describe('TelemetryHistoryPanel temperature integration', () => {
	it('renders TemperatureCard and expand modal when thermal data exists (bare metal) and hides it for VPS', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(
			makeHistory({
				summary: {
					...makeHistory().summary,
					tempCpuC: { min: 48, avg: 52, max: 58, latest: 54 },
					tempMaxC: { min: 55, avg: 61, max: 69, latest: 63 }
				},
				points: [
					makePoint({
						timestamp: '2026-11-20T09:00:00Z',
						tempCpuCAvg: 50,
						tempCpuCMax: 53,
						tempMaxCAvg: 58,
						tempMaxCMax: 61
					}),
					makePoint({
						timestamp: '2026-11-20T10:00:00Z',
						tempCpuCAvg: 54,
						tempCpuCMax: 58,
						tempMaxCAvg: 63,
						tempMaxCMax: 69
					})
				]
			})
		);

		const bareMetal = render(TelemetryHistoryPanel, {
			props: {
				serverId: 42,
				temperature: {
					cpuC: 54,
					maxC: 63,
					sensors: [
						{
							id: 'core-0',
							name: 'coretemp-isa-0000',
							label: 'Package id 0',
							source: 'hwmon',
							tempC: 54,
							maxC: 80,
							critC: 95
						}
					]
				}
			}
		});

		await waitFor(() => expect(screen.getByTestId('temperature-card')).toBeTruthy());
		const tempCard = screen.getByTestId('temperature-card');
		expect(tempCard.parentElement?.className).not.toContain('lg:col-span-2');
		await fireEvent.click(within(tempCard).getByRole('button', { name: 'Sensors' }));
		expect(screen.getByText('Package id 0')).toBeTruthy();

		// Expand Temperature chart modal and toggle series
		await fireEvent.click(screen.getByRole('button', { name: 'Expand Temperature chart' }));
		const dialog = screen.getByRole('dialog', { name: 'Temperature' });
		expect(dialog).toBeTruthy();
		const seriesGroup = within(dialog).getByRole('group', { name: 'Chart series' });
		expect(within(seriesGroup).getByRole('button', { name: 'CPU' })).toBeTruthy();
		expect(within(seriesGroup).getByRole('button', { name: 'Max' })).toBeTruthy();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Close expanded chart' }));
		bareMetal.unmount();

		// VPS with no sensors and no temp points -> TemperatureCard omitted
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValueOnce(makeHistory());
		render(TelemetryHistoryPanel, { props: { serverId: 43, temperature: null } });
		await waitFor(() => expect(screen.getByTestId('cpu-breakdown-chart')).toBeTruthy());
		expect(screen.queryByTestId('temperature-card')).toBeNull();
	});

	it('marks refreshSignal-triggered reloads as background requests', async () => {
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(makeHistory());

		const view = render(TelemetryHistoryPanel, { props: { serverId: 42, refreshSignal: 0 } });
		await waitFor(() => expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledTimes(1));
		expect(vi.mocked(fetchServerTelemetryHistory).mock.calls[0]?.[3]).toEqual(
			expect.objectContaining({ signal: expect.any(AbortSignal), background: false })
		);

		await view.rerender({ serverId: 42, refreshSignal: 1 });
		await waitFor(() => expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledTimes(2));
		expect(vi.mocked(fetchServerTelemetryHistory).mock.calls[1]?.[3]).toEqual(
			expect.objectContaining({ signal: expect.any(AbortSignal), background: true })
		);
	});

	it('pins bottom cards to top of grid with lg:col-span-2, isolates state per serverId, and restores on unpin', async () => {
		window.localStorage.removeItem('suar:telemetry:pinned-charts:42');
		window.localStorage.removeItem('suar:telemetry:pinned-charts:99');
		vi.mocked(fetchServerTelemetryHistory).mockResolvedValue(
			makeHistory({
				summary: {
					...makeHistory().summary,
					tempCpuC: { min: 48, avg: 54, max: 58, latest: 54 },
					tempMaxC: { min: 55, avg: 63, max: 69, latest: 63 }
				},
				points: [
					makePoint({
						timestamp: '2026-11-20T09:00:00Z',
						tempCpuCAvg: 50,
						tempCpuCMax: 52,
						tempMaxCAvg: 56,
						tempMaxCMax: 58
					}),
					makePoint({
						timestamp: '2026-11-20T10:00:00Z',
						tempCpuCAvg: 54,
						tempCpuCMax: 58,
						tempMaxCAvg: 63,
						tempMaxCMax: 69
					})
				]
			})
		);

		const getKeys = () =>
			Array.from(screen.getByTestId('telemetry-charts-grid').querySelectorAll('[data-chart-key]')).map((el) =>
				el.getAttribute('data-chart-key')
			);

		const view = render(TelemetryHistoryPanel, {
			props: {
				serverId: 42,
				temperature: {
					cpuC: 54,
					maxC: 63,
					sensors: [{ id: 'core-0', name: 'coretemp', label: 'Package id 0', source: 'hwmon', tempC: 54 }]
				}
			}
		});
		await waitFor(() => expect(screen.getByTestId('temperature-card')).toBeTruthy());

		expect(getKeys()[0]).toBe('cpu');
		expect(getKeys().indexOf('temperature')).toBeGreaterThan(0);
		expect(screen.getByTestId('temperature-card').parentElement?.className).not.toContain('lg:col-span-2');

		// Pin Temperature on server 42 -> moves to position 0 above CPU Usage with lg:col-span-2
		await fireEvent.click(screen.getByRole('button', { name: 'Pin Temperature chart' }));
		expect(getKeys()[0]).toBe('temperature');
		expect(getKeys()[1]).toBe('cpu');
		expect(screen.getByTestId('temperature-card').parentElement?.className).toContain('lg:col-span-2');
		expect(window.localStorage.getItem('suar:telemetry:pinned-charts:42')).toBe('["temperature"]');

		// Switch to server 99 -> isolated (nothing pinned on server 99)
		await view.rerender({
			serverId: 99,
			temperature: {
				cpuC: 48,
				maxC: 55,
				sensors: [{ id: 'core-0', name: 'coretemp', label: 'Package id 0', source: 'hwmon', tempC: 48 }]
			}
		});
		await waitFor(() => expect(screen.getByTestId('temperature-card')).toBeTruthy());
		expect(getKeys()[0]).toBe('cpu');
		expect(screen.getByTestId('temperature-card').parentElement?.className).not.toContain('lg:col-span-2');

		// Switch back to server 42 -> loads server 42 pinned order
		await view.rerender({
			serverId: 42,
			temperature: {
				cpuC: 54,
				maxC: 63,
				sensors: [{ id: 'core-0', name: 'coretemp', label: 'Package id 0', source: 'hwmon', tempC: 54 }]
			}
		});
		await waitFor(() => expect(screen.getByTestId('temperature-card')).toBeTruthy());
		expect(getKeys()[0]).toBe('temperature');
		expect(screen.getByTestId('temperature-card').parentElement?.className).toContain('lg:col-span-2');

		// Unpin Temperature on server 42 -> returns to default position & 1-col
		await fireEvent.click(screen.getByRole('button', { name: 'Unpin Temperature chart' }));
		expect(getKeys()[0]).toBe('cpu');
		expect(getKeys().indexOf('temperature')).toBe(6);
		expect(screen.getByTestId('temperature-card').parentElement?.className).not.toContain('lg:col-span-2');
		view.unmount();
		window.localStorage.removeItem('suar:telemetry:pinned-charts:42');
		window.localStorage.removeItem('suar:telemetry:pinned-charts:99');
	});
});
