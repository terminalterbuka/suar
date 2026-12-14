import { fetchApi, type RequestOptions } from '$lib/api/client';
import { formatAbsoluteTime, parseTimestamp } from '$lib/fleet/format';

export type TelemetryRange = '15m' | '30m' | '1h' | '6h' | '24h' | '7d' | '30d';

export interface MetricSummaryStats {
	min: number | null;
	avg: number | null;
	max: number | null;
	latest: number | null;
}

export interface TelemetrySummary {
	totalSamples: number;
	uptimePercent: number | null;
	cpuPercent: MetricSummaryStats;
	memoryPercent: MetricSummaryStats;
	diskPercent: MetricSummaryStats;
	load1: MetricSummaryStats;
	latencyMs: MetricSummaryStats;
	powerWatts?: MetricSummaryStats;
	energyKwh24h?: number | null;
	energyKwh7d?: number | null;
	energyKwh30d?: number | null;
}

export interface TelemetryPoint {
	timestamp: string;
	sampleCount: number;
	status: 'online' | 'degraded' | 'offline' | 'unknown';
	cpuPercentAvg: number | null;
	cpuPercentMax: number | null;
	memoryPercentAvg: number | null;
	memoryPercentMax: number | null;
	diskPercentAvg: number | null;
	diskPercentMax: number | null;
	load1Avg: number | null;
	load1Max: number | null;
	latencyMsAvg: number | null;
	latencyMsMax: number | null;
	powerWattsAvg?: number | null;
	powerWattsMax?: number | null;
}

export interface TelemetryAlertMarker {
	id: number;
	ruleId: number | null;
	ruleName: string;
	eventType: 'firing' | 'resolved';
	severity: 'info' | 'warning' | 'critical' | string;
	summary: string;
	timestamp: string;
}

export interface TelemetryHistoryResponse {
	serverId: number;
	range: TelemetryRange;
	bucketSeconds: number;
	from: string;
	to: string;
	summary: TelemetrySummary;
	points: TelemetryPoint[];
	alerts: TelemetryAlertMarker[];
}

export function fetchServerTelemetryHistory(
	serverId: number,
	range: TelemetryRange = '24h',
	fetchFn: typeof fetch = fetch,
	options?: RequestOptions
): Promise<TelemetryHistoryResponse> {
	const query = new URLSearchParams({ range }).toString();
	return fetchApi<TelemetryHistoryResponse>(
		`/servers/${encodeURIComponent(serverId)}/telemetry/history?${query}`,
		fetchFn,
		{ init: options?.signal ? { signal: options.signal } : undefined }
	);
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function pad2(value: number): string {
	return String(value).padStart(2, '0');
}

export function parseTelemetryTimeMs(value: string | null | undefined): number | null {
	if (!value) return null;
	const parsed = parseTimestamp(value);
	if (parsed) return parsed.getTime();
	const fallback = Date.parse(value);
	return Number.isFinite(fallback) ? fallback : null;
}

export function formatTelemetryTimestamp(value: string | null | undefined): string {
	const formatted = formatAbsoluteTime(value);
	if (formatted) return formatted;
	const ms = parseTelemetryTimeMs(value);
	if (ms === null) return '—';
	const d = new Date(ms);
	return (
		`${pad2(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ` +
		`${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} UTC`
	);
}

export function formatTelemetryAxisTime(ms: number, spanMs: number): string {
	const d = new Date(ms);
	if (spanMs > 48 * 3600 * 1000) {
		return `${pad2(d.getUTCDate())} ${MONTHS[d.getUTCMonth()]}`;
	}
	return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`;
}

export function formatMetricValue(
	value: number | null | undefined,
	unit: string,
	decimals = 1
): string {
	if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
	const formatted = value.toFixed(decimals);
	if (unit === '%') return `${formatted}%`;
	if (unit === 'ms') return `${formatted} ms`;
	return unit ? `${formatted} ${unit}` : formatted;
}

export function formatAxisTick(value: number, unit: string, decimals = 1): string {
	if (!Number.isFinite(value)) return '';
	const tickDecimals = Number.isInteger(value) ? 0 : Math.min(decimals, 2);
	const formatted = Number(value.toFixed(tickDecimals)).toString();
	if (unit === '%') return `${formatted}%`;
	if (unit === 'ms') return `${formatted}ms`;
	return formatted;
}

function niceStep(rawStep: number): number {
	if (rawStep <= 0 || !Number.isFinite(rawStep)) return 1;
	const exponent = Math.floor(Math.log10(rawStep));
	const magnitude = Math.pow(10, exponent);
	const normalized = rawStep / magnitude;
	const candidates = [1, 1.5, 2, 2.5, 5, 10];
	const chosen = candidates.find((c) => c >= normalized) ?? 10;
	return chosen * magnitude;
}

export function computeYAxis(
	values: number[],
	fixedMin?: number,
	fixedMax?: number
): { min: number; max: number; ticks: number[] } {
	const intervals = 4;
	const finiteValues = values.filter((v) => Number.isFinite(v));
	const dataMin = finiteValues.length > 0 ? Math.min(...finiteValues) : 0;
	const dataMax = finiteValues.length > 0 ? Math.max(...finiteValues) : 1;

	const min = fixedMin !== undefined ? fixedMin : Math.min(0, dataMin);
	let max: number;

	if (fixedMax !== undefined) {
		max = dataMax > fixedMax ? min + niceStep((dataMax - min) / intervals) * intervals : fixedMax;
	} else {
		const rawMax = dataMax <= min ? min + 1 : min + (dataMax - min) * 1.15;
		const step = niceStep((rawMax - min) / intervals);
		max = min + step * intervals;
	}

	if (max <= min) {
		max = min + 1;
	}

	const step = (max - min) / intervals;
	const ticks = Array.from({ length: intervals + 1 }, (_, i) => min + step * i);
	return { min, max, ticks };
}
