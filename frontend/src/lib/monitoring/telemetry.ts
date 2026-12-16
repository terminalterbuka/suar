import { fetchApi, initForOptions, type RequestOptions } from '$lib/api/client';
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
	cpuCores?: number | null;
	netInterface?: string | null;
	netRxBps?: MetricSummaryStats;
	netTxBps?: MetricSummaryStats;
}

export interface TelemetryPoint {
	timestamp: string;
	sampleCount: number;
	status: 'online' | 'degraded' | 'offline' | 'unknown';
	cpuPercentAvg: number | null;
	cpuPercentMax: number | null;
	cpuUserPctAvg?: number | null;
	cpuSystemPctAvg?: number | null;
	cpuIowaitPctAvg?: number | null;
	cpuIrqPctAvg?: number | null;
	cpuOtherPctAvg?: number | null;
	cpuIdlePctAvg?: number | null;
	memoryPercentAvg: number | null;
	memoryPercentMax: number | null;
	diskPercentAvg: number | null;
	diskPercentMax: number | null;
	load1Avg: number | null;
	load1Max: number | null;
	load5Avg?: number | null;
	load15Avg?: number | null;
	runqSizeAvg?: number | null;
	runqSizeMax?: number | null;
	procsTotalAvg?: number | null;
	procsBlockedAvg?: number | null;
	procsBlockedMax?: number | null;
	cpuCores?: number | null;
	latencyMsAvg: number | null;
	latencyMsMax: number | null;
	powerWattsAvg?: number | null;
	powerWattsMax?: number | null;
	netRxBpsAvg?: number | null;
	netRxBpsMax?: number | null;
	netTxBpsAvg?: number | null;
	netTxBpsMax?: number | null;
	netRxErrorsSum?: number | null;
	netTxErrorsSum?: number | null;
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
		{ init: initForOptions(options) }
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

export function formatBytesPerSec(bps: number | null | undefined, asBits = false): string {
	if (typeof bps !== 'number' || !Number.isFinite(bps) || bps < 0) return '—';
	const units = asBits
		? ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps']
		: ['B/s', 'KB/s', 'MB/s', 'GB/s', 'TB/s'];
	let value = asBits ? bps * 8 : bps;
	let unitIdx = 0;
	while (value >= 1000 && unitIdx < units.length - 1) {
		value /= 1000;
		unitIdx++;
	}
	if (unitIdx === 0) {
		const rounded = Number.isInteger(value) ? String(value) : value.toFixed(1);
		return `${rounded} ${units[0]}`;
	}
	return `${value.toFixed(1)} ${units[unitIdx]}`;
}

export interface SarQRow {
	timestamp: string;
	runqSz: number | null;
	plistSz: number | null;
	ldavg1: number | null;
	ldavg5: number | null;
	ldavg15: number | null;
	blocked: number | null;
}

export interface SarQAverage {
	runqSz: number | null;
	plistSz: number | null;
	ldavg1: number | null;
	ldavg5: number | null;
	ldavg15: number | null;
	blocked: number | null;
}

function finiteOrNull(value: number | null | undefined): number | null {
	return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

export function computeSarQRows(points: TelemetryPoint[]): SarQRow[] {
	return sortTelemetryPoints(points).map((p) => {
		const isGap = p.status === 'offline' || p.status === 'unknown';
		return {
			timestamp: p.timestamp,
			runqSz: isGap ? null : finiteOrNull(p.runqSizeAvg),
			plistSz: isGap ? null : finiteOrNull(p.procsTotalAvg),
			ldavg1: isGap ? null : finiteOrNull(p.load1Avg),
			ldavg5: isGap ? null : finiteOrNull(p.load5Avg),
			ldavg15: isGap ? null : finiteOrNull(p.load15Avg),
			blocked: isGap ? null : finiteOrNull(p.procsBlockedAvg)
		};
	});
}

function averageColumn(values: Array<number | null>): number | null {
	let sum = 0;
	let count = 0;
	for (const v of values) {
		if (typeof v === 'number' && Number.isFinite(v)) {
			sum += v;
			count++;
		}
	}
	return count > 0 ? sum / count : null;
}

export function computeSarQAverage(rows: SarQRow[]): SarQAverage {
	return {
		runqSz: averageColumn(rows.map((r) => r.runqSz)),
		plistSz: averageColumn(rows.map((r) => r.plistSz)),
		ldavg1: averageColumn(rows.map((r) => r.ldavg1)),
		ldavg5: averageColumn(rows.map((r) => r.ldavg5)),
		ldavg15: averageColumn(rows.map((r) => r.ldavg15)),
		blocked: averageColumn(rows.map((r) => r.blocked))
	};
}

export const TELEMETRY_STATUS_LABELS: Record<TelemetryPoint['status'], string> = {
	online: 'Online',
	degraded: 'Degraded',
	offline: 'Offline',
	unknown: 'Unknown'
};

export function clampValue(val: number, min: number, max: number): number {
	return Math.min(max, Math.max(min, val));
}

export function sortTelemetryPoints(points: TelemetryPoint[]): TelemetryPoint[] {
	return [...points].sort((a, b) => {
		const ta = parseTelemetryTimeMs(a.timestamp);
		const tb = parseTelemetryTimeMs(b.timestamp);
		if (ta === null && tb === null) return 0;
		if (ta === null) return -1;
		if (tb === null) return 1;
		return ta - tb;
	});
}

export function computeTimeBounds(
	sortedPoints: TelemetryPoint[],
	from: string,
	to: string
): { fromMs: number; toMs: number } {
	const parsedFrom = parseTelemetryTimeMs(from);
	const parsedTo = parseTelemetryTimeMs(to);
	if (parsedFrom !== null && parsedTo !== null && parsedTo > parsedFrom) {
		return { fromMs: parsedFrom, toMs: parsedTo };
	}
	const times = sortedPoints
		.map((p) => parseTelemetryTimeMs(p.timestamp))
		.filter((t): t is number => t !== null);
	if (times.length >= 2) {
		const minT = Math.min(...times);
		const maxT = Math.max(...times);
		if (maxT > minT) return { fromMs: minT, toMs: maxT };
	}
	if (times.length === 1) {
		return { fromMs: times[0] - 3600_000, toMs: times[0] };
	}
	const now = Date.now();
	return { fromMs: now - 3600_000, toMs: now };
}

export function pointXPosition(
	timestamp: string,
	idx: number,
	total: number,
	fromMs: number,
	toMs: number,
	padLeft: number,
	plotWidth: number
): { tMs: number | null; x: number } {
	const tMs = parseTelemetryTimeMs(timestamp);
	const span = toMs - fromMs;
	const ratio =
		tMs !== null && span > 0
			? clampValue((tMs - fromMs) / span, 0, 1)
			: total > 1
				? idx / (total - 1)
				: 0.5;
	return { tMs, x: padLeft + ratio * plotWidth };
}

export function computeXTicks(
	fromMs: number,
	toMs: number,
	padLeft: number,
	plotWidth: number
): Array<{ x: number; label: string; anchor: 'start' | 'middle' | 'end' }> {
	const span = toMs - fromMs;
	return [0, 0.5, 1].map((ratio) => ({
		x: padLeft + ratio * plotWidth,
		label: formatTelemetryAxisTime(fromMs + ratio * span, span),
		anchor: ratio === 0 ? 'start' : ratio === 1 ? 'end' : 'middle'
	}));
}

export interface MappedAlertMarker {
	alert: TelemetryAlertMarker;
	ms: number;
	x: number;
}

export function mapAlertMarkers(
	alerts: TelemetryAlertMarker[],
	fromMs: number,
	toMs: number,
	padLeft: number,
	plotWidth: number
): MappedAlertMarker[] {
	const span = toMs - fromMs;
	if (span <= 0) return [];
	const out: MappedAlertMarker[] = [];
	for (const alert of alerts) {
		const ms = parseTelemetryTimeMs(alert.timestamp);
		if (ms === null || ms < fromMs || ms > toMs) continue;
		const x = padLeft + ((ms - fromMs) / span) * plotWidth;
		out.push({ alert, ms, x });
	}
	return out;
}

export function findNearbyAlerts(
	mappedAlerts: MappedAlertMarker[],
	activeX: number,
	activeMs: number | null,
	fromMs: number,
	toMs: number,
	pointCount: number
): TelemetryAlertMarker[] {
	const span = toMs - fromMs;
	const approxBucketMs = pointCount > 1 ? span / pointCount : span / 2;
	const halfWindowMs = Math.max(approxBucketMs * 0.6, 60_000);
	return mappedAlerts
		.filter((item) => {
			if (Math.abs(item.x - activeX) <= 18) return true;
			return activeMs !== null && Math.abs(item.ms - activeMs) <= halfWindowMs;
		})
		.map((item) => item.alert);
}

export function buildLineSegments<T>(
	list: T[],
	pickY: (item: T) => number | null,
	getX: (item: T) => number
): Array<Array<{ x: number; y: number }>> {
	const segments: Array<Array<{ x: number; y: number }>> = [];
	let current: Array<{ x: number; y: number }> = [];
	for (const pt of list) {
		const y = pickY(pt);
		if (y === null) {
			if (current.length > 0) {
				segments.push(current);
				current = [];
			}
		} else {
			current.push({ x: getX(pt), y });
		}
	}
	if (current.length > 0) segments.push(current);
	return segments;
}

export function segmentsToLinePath(segments: Array<Array<{ x: number; y: number }>>): string {
	const parts: string[] = [];
	for (const seg of segments) {
		if (seg.length < 2) continue;
		const commands = seg.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`);
		parts.push(commands.join(' '));
	}
	return parts.join(' ');
}

export function segmentsToAreaPaths(
	segments: Array<Array<{ x: number; y: number }>>,
	plotBottom: number
): string[] {
	const areas: string[] = [];
	for (const seg of segments) {
		if (seg.length < 2) continue;
		const first = seg[0];
		const last = seg[seg.length - 1];
		const line = seg.map((pt) => `L ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`).join(' ');
		areas.push(
			`M ${first.x.toFixed(2)} ${plotBottom.toFixed(2)} ${line} L ${last.x.toFixed(2)} ${plotBottom.toFixed(2)} Z`
		);
	}
	return areas;
}

export function findClosestPointIndex(
	points: Array<{ x: number }>,
	clientX: number,
	svgEl: SVGSVGElement | null,
	svgWidth: number,
	padLeft: number,
	padRight: number
): number | null {
	if (points.length === 0) return null;
	let svgX = clampValue(clientX, padLeft, svgWidth - padRight);
	if (svgEl) {
		const rect = svgEl.getBoundingClientRect();
		if (rect.width > 0) {
			svgX = ((clientX - rect.left) / rect.width) * svgWidth;
		}
	}

	let closestIdx = 0;
	let closestDist = Infinity;
	for (let i = 0; i < points.length; i++) {
		const dist = Math.abs(points[i].x - svgX);
		if (dist < closestDist) {
			closestDist = dist;
			closestIdx = i;
		}
	}
	return closestIdx;
}

export function computeTooltipAlignment(
	x: number,
	svgWidth: number
): { side: 'left' | 'right'; offsetPercent: number } {
	const ratio = (x / svgWidth) * 100;
	if (x > svgWidth * 0.58) {
		return { side: 'right', offsetPercent: Math.max(2, 100 - ratio) };
	}
	return { side: 'left', offsetPercent: Math.max(2, ratio) };
}

export function nextActiveIndexForKey(
	key: string,
	currentIndex: number | null,
	length: number
): number | null | undefined {
	if (length === 0) return undefined;
	switch (key) {
		case 'ArrowRight':
			return currentIndex === null ? 0 : Math.min(length - 1, currentIndex + 1);
		case 'ArrowLeft':
			return currentIndex === null ? length - 1 : Math.max(0, currentIndex - 1);
		case 'Home':
			return 0;
		case 'End':
			return length - 1;
		case 'Escape':
			return null;
		default:
			return undefined;
	}
}
