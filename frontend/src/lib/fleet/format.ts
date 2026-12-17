// Pure presentation helpers for fleet and monitoring views. No browser APIs,
// timers, network calls or global clock: callers pass a reference time.

import { formatLocalTime, formatUtcTime, parseIsoTimestamp } from '$lib/utils/datetime';

export { formatUtcTime };

export function parseTimestamp(value: string | null | undefined): Date | null {
	return parseIsoTimestamp(value);
}

/** Formats an RFC3339 timestamp in the browser's automatic local timezone. */
export function formatAbsoluteTime(value: string | null | undefined): string | null {
	return formatLocalTime(value);
}

function relativeUnit(seconds: number): { count: number; unit: string } {
	const abs = Math.abs(seconds);
	if (abs < 60) return { count: Math.floor(abs), unit: 's' };
	if (abs < 3600) return { count: Math.floor(abs / 60), unit: 'm' };
	if (abs < 86400) return { count: Math.floor(abs / 3600), unit: 'h' };
	if (abs < 2592000) return { count: Math.floor(abs / 86400), unit: 'd' };
	if (abs < 31536000) return { count: Math.floor(abs / 2592000), unit: 'mo' };
	return { count: Math.floor(abs / 31536000), unit: 'y' };
}

/** Returns null for unusable timestamps; `now` is supplied by the caller. */
export function formatRelativeTime(
	value: string | null | undefined,
	now: Date | number
): string | null {
	const date = parseTimestamp(value);
	if (!date) return null;
	const nowMs = now instanceof Date ? now.getTime() : now;
	if (!Number.isFinite(nowMs)) return null;
	const seconds = (date.getTime() - nowMs) / 1000;
	if (Math.abs(seconds) < 1) return 'just now';
	const { count, unit } = relativeUnit(seconds);
	return seconds > 0 ? `in ${count}${unit}` : `${count}${unit} ago`;
}

function finite(value: number | null | undefined): value is number {
	return typeof value === 'number' && Number.isFinite(value);
}

function decimal(value: number): string {
	return Number.isInteger(value) ? String(value) : value.toFixed(1).replace(/\.0$/, '');
}

function roundTenth(value: number): number | null {
	const rounded = Math.round(value * 10) / 10;
	return Number.isFinite(rounded) ? rounded : null;
}

export function formatDurationMs(value: number | null | undefined): string | null {
	if (!finite(value) || value < 0) return null;
	if (value < 1000) return `${Math.round(value)} ms`;
	return `${decimal(Math.round(value / 100) / 10)} s`;
}

export function formatDurationSeconds(value: number | null | undefined): string | null {
	if (!finite(value) || value < 0) return null;
	if (value < 60) return `${Math.floor(value)}s`;
	if (value < 3600) return `${Math.floor(value / 60)}m ${Math.floor(value % 60)}s`;
	if (value < 86400) return `${Math.floor(value / 3600)}h ${Math.floor((value % 3600) / 60)}m`;
	return `${Math.floor(value / 86400)}d ${Math.floor((value % 86400) / 3600)}h ${Math.floor((value % 3600) / 60)}m`;
}

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];

/** Binary units (1024). Negative and non-finite values are rejected. */
export function formatBytes(value: number | null | undefined): string | null {
	if (!finite(value) || value < 0) return null;
	if (value === 0) return '0 B';
	let amount = value;
	let unit = 0;
	while (amount >= 1024 && unit < BYTE_UNITS.length - 1) {
		amount /= 1024;
		unit++;
	}
	const rounded = roundTenth(amount);
	return rounded === null ? null : `${decimal(rounded)} ${BYTE_UNITS[unit]}`;
}

/** Never clamps: out-of-range values are shown as-is so bad data stays visible. */
export function formatPercent(value: number | null | undefined): string | null {
	if (!finite(value)) return null;
	const rounded = roundTenth(value);
	return rounded === null ? null : `${decimal(rounded)}%`;
}

function label(value: string | null | undefined, mapping: Record<string, string>): string {
	return value && Object.prototype.hasOwnProperty.call(mapping, value) ? mapping[value] : 'Unknown';
}

export function formatHealth(value: string | null | undefined): string {
	return label(value, {
		online: 'Online',
		degraded: 'Degraded',
		offline: 'Offline',
		unknown: 'Unknown'
	});
}

export function formatConnectivity(value: string | null | undefined): string {
	return label(value, {
		reachable: 'Reachable',
		unreachable: 'Unreachable',
		unknown: 'Unknown'
	});
}

export function formatFreshness(value: string | null | undefined): string {
	return label(value, {
		fresh: 'Fresh',
		stale: 'Stale',
		unknown: 'Unknown'
	});
}

export function formatCollectorState(value: string | null | undefined): string {
	return label(value, {
		not_run: 'Not run',
		ok: 'OK',
		unavailable: 'Unavailable',
		unsupported: 'Unsupported',
		failed: 'Failed',
		timeout: 'Timeout'
	});
}


export interface PowerSourceMeta {
	label: string;
	title: string;
	estimated: boolean;
}

export function formatWatts(value: number | null | undefined): string | null {
	if (!finite(value) || value < 0) return null;
	const rounded = roundTenth(value);
	return rounded === null ? null : `${decimal(rounded)} W`;
}

export function formatKWh(value: number | null | undefined): string | null {
	if (!finite(value) || value < 0) return null;
	if (value === 0) return '0 kWh';
	if (value < 0.01) {
		return `${Number(value.toFixed(4))} kWh`;
	}
	if (value < 10) {
		return `${Number(value.toFixed(2))} kWh`;
	}
	return `${Number(value.toFixed(1))} kWh`;
}

export function powerSourceBadge(
	source: string | null | undefined,
	compact = false
): PowerSourceMeta | null {
	switch (source) {
		case 'ipmi':
			return { label: 'IPMI', title: 'IPMI / BMC hardware sensor', estimated: false };
		case 'ups':
			return { label: 'UPS', title: 'UPS daemon (NUT / apcupsd)', estimated: false };
		case 'hwmon':
			return { label: 'HWMON', title: 'Linux sysfs hwmon sensor', estimated: false };
		case 'rapl':
			return { label: 'RAPL', title: 'Intel/AMD RAPL powercap', estimated: false };
		case 'estimated':
			return {
				label: compact ? 'Est.' : 'Estimated TDP',
				title: 'Estimated from CPU utilization and configured TDP bounds',
				estimated: true
			};
		default:
			return null;
	}
}
