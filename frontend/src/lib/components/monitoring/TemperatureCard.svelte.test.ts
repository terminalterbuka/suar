import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte';
import type { MonitoringTemperature } from '$lib/fleet/types';
import type { MetricSummaryStats, TelemetryPoint } from '$lib/monitoring/telemetry';
import { formatLocalTime } from '$lib/utils/datetime';
import TemperatureCard from './TemperatureCard.svelte';

const FROM_MS = Date.parse('2026-11-20T10:00:00Z');
const TO_MS = Date.parse('2026-11-20T12:00:00Z');

const SAMPLE_POINTS: TelemetryPoint[] = [
	{
		timestamp: '2026-11-20T10:00:00Z',
		sampleCount: 4,
		status: 'online',
		cpuPercentAvg: 20,
		cpuPercentMax: 30,
		memoryPercentAvg: 40,
		memoryPercentMax: 45,
		diskPercentAvg: 50,
		diskPercentMax: 50,
		load1Avg: 0.4,
		load1Max: 0.6,
		latencyMsAvg: 12,
		latencyMsMax: 18,
		tempCpuCAvg: 48.5,
		tempCpuCMax: 50.0,
		tempMaxCAvg: 55.0,
		tempMaxCMax: 57.0
	},
	{
		timestamp: '2026-11-20T11:00:00Z',
		sampleCount: 4,
		status: 'online',
		cpuPercentAvg: 35,
		cpuPercentMax: 50,
		memoryPercentAvg: 45,
		memoryPercentMax: 50,
		diskPercentAvg: 50,
		diskPercentMax: 50,
		load1Avg: 0.8,
		load1Max: 1.2,
		latencyMsAvg: 15,
		latencyMsMax: 22,
		tempCpuCAvg: 56.2,
		tempCpuCMax: 59.0,
		tempMaxCAvg: 64.5,
		tempMaxCMax: 68.0
	},
	{
		timestamp: '2026-11-20T12:00:00Z',
		sampleCount: 4,
		status: 'online',
		cpuPercentAvg: 30,
		cpuPercentMax: 40,
		memoryPercentAvg: 44,
		memoryPercentMax: 48,
		diskPercentAvg: 50,
		diskPercentMax: 50,
		load1Avg: 0.6,
		load1Max: 0.9,
		latencyMsAvg: 14,
		latencyMsMax: 19,
		tempCpuCAvg: 54.0,
		tempCpuCMax: 55.5,
		tempMaxCAvg: 61.0,
		tempMaxCMax: 62.0
	}
];

const CPU_STATS: MetricSummaryStats = { min: 48.5, avg: 52.9, max: 59.0, latest: 54.0 };
const MAX_STATS: MetricSummaryStats = { min: 55.0, avg: 60.2, max: 68.0, latest: 61.0 };

const SAMPLE_TEMPERATURE: MonitoringTemperature = {
	cpuC: 54.0,
	maxC: 96.0,
	sensors: [
		{
			id: 'core-0',
			name: 'coretemp-isa-0000',
			label: 'Package id 0',
			source: 'hwmon',
			tempC: 54.0,
			maxC: 80.0,
			critC: 95.0
		},
		{
			id: 'nvme-0',
			name: 'nvme-pci-0100',
			label: 'Composite',
			source: 'hwmon',
			tempC: 77.5,
			maxC: 80.0,
			critC: 95.0
		},
		{
			id: 'acpi-0',
			name: 'acpitz',
			label: 'ACPI Zone 0',
			source: 'thermal_zone',
			tempC: 96.0,
			maxC: 85.0,
			critC: 95.0
		}
	]
};

describe('TemperatureCard', () => {
	it('renders stats summary, dual-line SVG paths, and sensor breakdown', () => {
		render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				cpuStats: CPU_STATS,
				maxStats: MAX_STATS,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS
			}
		});

		expect(screen.getByTestId('temperature-card')).toBeInTheDocument();
		expect(screen.getByTestId('temp-stat-cpu-now')).toHaveTextContent('54.0°C');
		expect(screen.getByTestId('temp-stat-cpu-avg')).toHaveTextContent('52.9°C');
		expect(screen.getByTestId('temp-stat-max-peak')).toHaveTextContent('68.0°C');

		const svg = screen.getByRole('img', { name: 'Temperature telemetry trend' });
		expect(svg.querySelector('path[data-series="cpu"]')).not.toBeNull();
		expect(svg.querySelector('path[data-series="max"]')).not.toBeNull();
	});

	it('renders empty state when no temperature telemetry samples exist', () => {
		render(TemperatureCard, {
			props: {
				temperature: null,
				points: [],
				from: FROM_MS,
				to: TO_MS
			}
		});

		expect(screen.getByTestId('temperature-empty-state')).toBeInTheDocument();
		expect(screen.queryByRole('img', { name: 'Temperature telemetry trend' })).toBeNull();
	});

	it('calls onExpand when the expand button is clicked and hides it when expanded', async () => {
		const onExpand = vi.fn();
		const { unmount } = render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				cpuStats: CPU_STATS,
				maxStats: MAX_STATS,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS,
				onExpand
			}
		});

		const btn = screen.getByRole('button', { name: 'Expand Temperature chart' });
		await fireEvent.click(btn);
		expect(onExpand).toHaveBeenCalledTimes(1);
		unmount();

		render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				cpuStats: CPU_STATS,
				maxStats: MAX_STATS,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS,
				onExpand,
				expanded: true
			}
		});
		expect(screen.queryByRole('button', { name: 'Expand Temperature chart' })).toBeNull();
	});

	it('shows critC horizontal reference line when any sensor reports critC and omits it otherwise', () => {
		const { unmount } = render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS
			}
		});

		expect(screen.getByTestId('temp-crit-refline')).toBeInTheDocument();
		unmount();

		render(TemperatureCard, {
			props: {
				temperature: {
					cpuC: 54.0,
					maxC: 54.0,
					sensors: [
						{
							id: 'no-crit',
							name: 'sensor-1',
							label: 'Board',
							source: 'hwmon',
							tempC: 42.0,
							maxC: 70.0,
							critC: null
						}
					]
				},
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS
			}
		});

		expect(screen.queryByTestId('temp-crit-refline')).toBeNull();
	});

	it('renders normal, near-max warning, and >=crit critical badges in Sensors tab', async () => {
		render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS
			}
		});

		expect(screen.queryByTestId('temp-sensor-list')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Sensors' }));

		const list = screen.getByTestId('temp-sensor-list');
		expect(within(list).getByText('Package id 0')).toBeInTheDocument();
		expect(within(list).getByText('coretemp-isa-0000')).toBeInTheDocument();
		expect(within(list).getByTestId('temp-sensor-source-core-0')).toHaveTextContent('hwmon');
		expect(within(list).getByTestId('temp-sensor-source-acpi-0')).toHaveTextContent('thermal_zone');

		const normalBadge = within(list).getByTestId('temp-sensor-badge-core-0');
		expect(normalBadge).toHaveTextContent('Normal');
		expect(normalBadge.className).toContain('text-emerald-700');

		const warningBadge = within(list).getByTestId('temp-sensor-badge-nvme-0');
		expect(warningBadge).toHaveTextContent('Warning');
		expect(warningBadge.className).toContain('bg-amber-100');

		const criticalBadge = within(list).getByTestId('temp-sensor-badge-acpi-0');
		expect(criticalBadge).toHaveTextContent('Critical');
		expect(criticalBadge.className).toContain('text-destructive');
	});

	it('respects hiddenSeries toggling for cpu and max series', () => {
		render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS,
				hiddenSeries: new Set(['max'])
			}
		});

		const svg = screen.getByRole('img', { name: 'Temperature telemetry trend' });
		expect(svg.querySelector('path[data-series="cpu"]')).not.toBeNull();
		expect(svg.querySelector('path[data-series="max"]')).toBeNull();
	});

	it('supports keyboard and pointer crosshair tooltip with local time header', async () => {
		render(TemperatureCard, {
			props: {
				temperature: SAMPLE_TEMPERATURE,
				points: SAMPLE_POINTS,
				from: FROM_MS,
				to: TO_MS
			}
		});

		const region = screen.getByRole('region', {
			name: 'Temperature trend chart. Use left and right arrow keys to inspect samples.'
		});

		await fireEvent.keyDown(region, { key: 'ArrowRight' });
		const tooltip = screen.getByTestId('chart-tooltip');
		expect(screen.getByTestId('chart-crosshair')).toBeInTheDocument();
		expect(tooltip).toHaveTextContent(formatLocalTime('2026-11-20T10:00:00Z') ?? '');
		expect(tooltip).toHaveTextContent('48.5°C');
		expect(tooltip).toHaveTextContent('55.0°C');

		await fireEvent.keyDown(region, { key: 'ArrowRight' });
		expect(screen.getByTestId('chart-tooltip')).toHaveTextContent('56.2°C');

		await fireEvent.keyDown(region, { key: 'Escape' });
		expect(screen.queryByTestId('chart-tooltip')).toBeNull();

		await fireEvent.pointerMove(region, { clientX: 300 });
		expect(screen.getByTestId('chart-tooltip')).toBeInTheDocument();

		await fireEvent.pointerLeave(region);
		expect(screen.queryByTestId('chart-tooltip')).toBeNull();
	});

	it('uses tight dynamic Y-axis scale above peak/critC and supports Pin', async () => {
		const onTogglePin = vi.fn();
		const { rerender } = render(TemperatureCard, {
			props: {
				temperature: {
					cpuC: 72.0,
					maxC: 81.8,
					sensors: [
						{ id: 's1', name: 'coretemp', label: 'CPU', source: 'hwmon', tempC: 72.0, critC: 88.0 }
					]
				},
				points: [
					{
						...SAMPLE_POINTS[0],
						tempCpuCAvg: 70.0,
						tempCpuCMax: 74.0,
						tempMaxCAvg: 81.8,
						tempMaxCMax: 81.8
					}
				],
				from: FROM_MS,
				to: TO_MS,
				onTogglePin
			}
		});

		const svg = screen.getByRole('img', { name: 'Temperature telemetry trend' });
		expect(svg.getAttribute('viewBox')).toBe('0 0 600 180');
		expect(svg.textContent).toContain('100°C');
		expect(svg.textContent).not.toContain('200°C');

		const pinBtn = screen.getByRole('button', { name: 'Pin Temperature chart' });
		await fireEvent.click(pinBtn);
		expect(onTogglePin).toHaveBeenCalledTimes(1);

		await rerender({
			temperature: {
				cpuC: 72.0,
				maxC: 81.8,
				sensors: [{ id: 's1', name: 'coretemp', label: 'CPU', source: 'hwmon', tempC: 72.0, critC: 88.0 }]
			},
			points: [
				{
					...SAMPLE_POINTS[0],
					tempCpuCAvg: 70.0,
					tempCpuCMax: 74.0,
					tempMaxCAvg: 81.8,
					tempMaxCMax: 81.8
				}
			],
			from: FROM_MS,
			to: TO_MS,
			pinned: true,
			onTogglePin
		});
		expect(screen.getByRole('img', { name: 'Temperature telemetry trend' }).getAttribute('viewBox')).toBe(
			'0 0 1200 210'
		);
	});
});
