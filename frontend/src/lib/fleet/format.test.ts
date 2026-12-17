import { describe, expect, it } from 'vitest';
import { formatLocalTime } from '$lib/utils/datetime';
import {
	formatAbsoluteTime,
	formatBytes,
	formatCollectorState,
	formatConnectivity,
	formatDurationMs,
	formatDurationSeconds,
	formatFreshness,
	formatHealth,
	formatPercent,
	formatRelativeTime,
	formatUtcTime,
	parseTimestamp
} from './format';

const NOW = new Date('2026-11-20T12:00:00Z');

describe('timestamp parsing', () => {
	it('parses RFC3339 UTC', () => {
		expect(parseTimestamp('2026-11-20T11:59:00Z')?.toISOString()).toBe('2026-11-20T11:59:00.000Z');
	});

	it('normalizes an explicit offset to UTC', () => {
		expect(parseTimestamp('2026-11-20T12:00:00+01:00')?.toISOString()).toBe('2026-11-20T11:00:00.000Z');
	});

	it('rejects null, empty, date-only and malformed values', () => {
		for (const value of [null, undefined, '', '2026-11-20', 'not-a-date', '2026-13-45T99:99:99Z']) {
			expect(parseTimestamp(value)).toBeNull();
		}
	});

	it('rejects trailing line terminators', () => {
		for (const value of [
			'2026-11-20T12:00:00Z\n',
			'2026-11-20T12:00:00Z\r',
			'2026-11-20T12:00:00Z\r\n',
			'2026-11-20T12:00:00+01:00\n'
		]) {
			expect(parseTimestamp(value)).toBeNull();
		}
	});

	it('validates calendar days including leap years', () => {
		expect(parseTimestamp('2024-02-29T12:00:00Z')?.toISOString()).toBe('2024-02-29T12:00:00.000Z');
		for (const value of [
			'2026-02-29T12:00:00Z',
			'2026-02-30T12:00:00Z',
			'2026-04-31T12:00:00Z',
			'2026-13-01T12:00:00Z',
			'2026-00-01T12:00:00Z',
			'2026-01-00T12:00:00Z'
		]) {
			expect(parseTimestamp(value)).toBeNull();
		}
	});

	it('validates time fields and accepts fractional seconds', () => {
		expect(parseTimestamp('2026-01-01T12:00:00.123Z')?.toISOString()).toBe('2026-01-01T12:00:00.123Z');
		for (const value of [
			'2026-01-01T24:00:00Z',
			'2026-01-01T12:60:00Z',
			'2026-01-01T12:00:60Z'
		]) {
			expect(parseTimestamp(value)).toBeNull();
		}
	});

	it('validates RFC3339 offsets', () => {
		expect(parseTimestamp('2026-01-01T12:00:00-05:30')?.toISOString()).toBe('2026-01-01T17:30:00.000Z');
		for (const value of [
			'2026-01-01T12:00:00+24:00',
			'2026-01-01T12:00:00+00:60',
			'2026-01-01T12:00:00+0100',
			'2026-01-01T12:00:00UTC'
		]) {
			expect(parseTimestamp(value)).toBeNull();
		}
	});
});

describe('absolute time', () => {
	it('delegates to browser-local formatting and re-exports UTC formatter', () => {
		expect(formatAbsoluteTime('2026-11-20T11:59:00Z')).toBe(
			formatLocalTime('2026-11-20T11:59:00Z')
		);
		expect(formatUtcTime('2026-11-20T11:59:00Z')).toBe('20 Nov 2026, 11:59:00 UTC');
	});

	it('normalizes explicit offsets to the same instant before formatting', () => {
		expect(formatAbsoluteTime('2026-11-20T12:00:00+01:00')).toBe(
			formatLocalTime('2026-11-20T11:00:00Z')
		);
		expect(formatUtcTime('2026-11-20T12:00:00+01:00')).toBe('20 Nov 2026, 11:00:00 UTC');
	});

	it('returns null for unusable input', () => {
		expect(formatAbsoluteTime(null)).toBeNull();
		expect(formatAbsoluteTime('bad')).toBeNull();
	});
});

describe('relative time', () => {
	const cases: Array<{ value: string; expected: string }> = [
		{ value: '2026-11-20T11:59:59.500Z', expected: 'just now' },
		{ value: '2026-11-20T11:59:59Z', expected: '1s ago' },
		{ value: '2026-11-20T11:59:01Z', expected: '59s ago' },
		{ value: '2026-11-20T11:59:00Z', expected: '1m ago' },
		{ value: '2026-11-20T11:01:00Z', expected: '59m ago' },
		{ value: '2026-11-20T11:00:00Z', expected: '1h ago' },
		{ value: '2026-11-19T12:00:00Z', expected: '1d ago' },
		{ value: '2026-10-21T12:00:00Z', expected: '1mo ago' },
		{ value: '2026-09-20T12:00:00Z', expected: '2mo ago' },
		{ value: '2025-11-20T12:00:00Z', expected: '1y ago' },
		{ value: '2026-11-20T12:00:03Z', expected: 'in 3s' },
		{ value: '2026-11-20T12:02:00Z', expected: 'in 2m' }
	];

	for (const tc of cases) {
		it(`${tc.value} -> ${tc.expected}`, () => {
			expect(formatRelativeTime(tc.value, NOW)).toBe(tc.expected);
		});
	}

	it('is deterministic with a numeric now and rejects invalid input', () => {
		expect(formatRelativeTime('2026-11-20T11:59:00Z', NOW.getTime())).toBe('1m ago');
		expect(formatRelativeTime(null, NOW)).toBeNull();
		expect(formatRelativeTime('2026-11-20T11:59:00Z', NaN)).toBeNull();
	});
});

describe('duration formatting', () => {
	it('formats milliseconds with unit boundaries', () => {
		expect(formatDurationMs(0)).toBe('0 ms');
		expect(formatDurationMs(999)).toBe('999 ms');
		expect(formatDurationMs(1000)).toBe('1 s');
		expect(formatDurationMs(1500)).toBe('1.5 s');
	});

	it('formats seconds with unit boundaries', () => {
		expect(formatDurationSeconds(0)).toBe('0s');
		expect(formatDurationSeconds(59)).toBe('59s');
		expect(formatDurationSeconds(60)).toBe('1m 0s');
		expect(formatDurationSeconds(3661)).toBe('1h 1m');
		expect(formatDurationSeconds(134206)).toBe('1d 13h 16m');
	});

	it('rejects negative and non-finite durations', () => {
		for (const value of [null, undefined, -1, NaN, Infinity, -Infinity]) {
			expect(formatDurationMs(value)).toBeNull();
			expect(formatDurationSeconds(value)).toBeNull();
		}
	});
});

describe('byte formatting', () => {
	it('uses binary units at each boundary', () => {
		expect(formatBytes(0)).toBe('0 B');
		expect(formatBytes(1023)).toBe('1023 B');
		expect(formatBytes(1024)).toBe('1 KiB');
		expect(formatBytes(1536)).toBe('1.5 KiB');
		expect(formatBytes(1048576)).toBe('1 MiB');
		expect(formatBytes(1073741824)).toBe('1 GiB');
		expect(formatBytes(1125899906842624)).toBe('1 PiB');
	});

	it('rejects negative and non-finite values', () => {
		for (const value of [null, undefined, -1, NaN, Infinity, -Infinity]) {
			expect(formatBytes(value)).toBeNull();
		}
	});
});

describe('percentage formatting', () => {
	it('does not clamp out-of-range values', () => {
		expect(formatPercent(0)).toBe('0%');
		expect(formatPercent(55.1)).toBe('55.1%');
		expect(formatPercent(100.5)).toBe('100.5%');
		expect(formatPercent(-5)).toBe('-5%');
		expect(formatPercent(150)).toBe('150%');
	});

	it('returns null for invalid values', () => {
		expect(formatPercent(null)).toBeNull();
		expect(formatPercent(NaN)).toBeNull();
		expect(formatPercent(Infinity)).toBeNull();
	});

	it('does not emit Infinity or NaN on overflow', () => {
		expect(formatPercent(Number.MAX_VALUE)).toBeNull();
		const bytes = formatBytes(Number.MAX_VALUE);
		expect(bytes).not.toBeNull();
		expect(bytes).not.toContain('Infinity');
		expect(bytes).not.toContain('NaN');
	});
});

describe('status labels', () => {
	it('maps every backend health enum', () => {
		expect(formatHealth('online')).toBe('Online');
		expect(formatHealth('degraded')).toBe('Degraded');
		expect(formatHealth('offline')).toBe('Offline');
		expect(formatHealth('unknown')).toBe('Unknown');
	});

	it('maps connectivity separately from health', () => {
		expect(formatConnectivity('reachable')).toBe('Reachable');
		expect(formatConnectivity('unreachable')).toBe('Unreachable');
		expect(formatConnectivity('unknown')).toBe('Unknown');
	});

	it('maps freshness and collector states', () => {
		expect(formatFreshness('fresh')).toBe('Fresh');
		expect(formatFreshness('stale')).toBe('Stale');
		expect(formatFreshness('unknown')).toBe('Unknown');
		expect(formatCollectorState('not_run')).toBe('Not run');
		expect(formatCollectorState('ok')).toBe('OK');
		expect(formatCollectorState('unavailable')).toBe('Unavailable');
		expect(formatCollectorState('unsupported')).toBe('Unsupported');
		expect(formatCollectorState('failed')).toBe('Failed');
		expect(formatCollectorState('timeout')).toBe('Timeout');
	});

	it('falls back safely for unknown values', () => {
		expect(formatHealth(null)).toBe('Unknown');
		expect(formatHealth('healthy')).toBe('Unknown');
		expect(formatConnectivity('')).toBe('Unknown');
		expect(formatFreshness('old')).toBe('Unknown');
		expect(formatCollectorState('weird')).toBe('Unknown');
	});

	it('rejects inherited object keys as enum values', () => {
		for (const inherited of ['toString', 'constructor', '__proto__']) {
			expect(formatHealth(inherited)).toBe('Unknown');
			expect(formatConnectivity(inherited)).toBe('Unknown');
			expect(formatFreshness(inherited)).toBe('Unknown');
			expect(formatCollectorState(inherited)).toBe('Unknown');
		}
	});
});
