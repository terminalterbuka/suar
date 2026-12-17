import { describe, expect, it, vi } from 'vitest';
import {
	formatLocalAxisTime,
	formatLocalTime,
	formatUtcTime,
	getBrowserTimeZone,
	parseIsoTimestamp
} from './datetime';

describe('parseIsoTimestamp', () => {
	it('parses valid RFC3339 UTC and offset strings', () => {
		expect(parseIsoTimestamp('2026-11-20T11:59:00Z')?.toISOString()).toBe('2026-11-20T11:59:00.000Z');
		expect(parseIsoTimestamp('2026-11-20T12:00:00+01:00')?.toISOString()).toBe('2026-11-20T11:00:00.000Z');
		expect(parseIsoTimestamp('2026-01-01T12:00:00.123Z')?.toISOString()).toBe('2026-01-01T12:00:00.123Z');
	});

	it('rejects null, empty, invalid dates, and trailing newlines', () => {
		for (const value of [
			null,
			undefined,
			'',
			'2026-11-20',
			'not-a-date',
			'2026-02-29T12:00:00Z',
			'2026-11-20T12:00:00Z\n',
			'2026-01-01T24:00:00Z',
			'2026-01-01T12:00:00+24:00'
		]) {
			expect(parseIsoTimestamp(value)).toBeNull();
		}
	});
});

describe('formatUtcTime', () => {
	it('formats RFC3339 strings as fixed UTC', () => {
		expect(formatUtcTime('2026-11-20T11:59:00Z')).toBe('20 Nov 2026, 11:59:00 UTC');
		expect(formatUtcTime('2026-11-20T12:00:00+01:00')).toBe('20 Nov 2026, 11:00:00 UTC');
	});

	it('returns null for invalid inputs', () => {
		expect(formatUtcTime(null)).toBeNull();
		expect(formatUtcTime(undefined)).toBeNull();
		expect(formatUtcTime('bad')).toBeNull();
	});
});

describe('formatLocalTime', () => {
	it('formats in the runtime local timezone using Intl.DateTimeFormat', () => {
		const iso = '2026-11-20T11:59:00Z';
		const formatted = formatLocalTime(iso);
		expect(formatted).not.toBeNull();
		expect(formatted).toMatch(/^\d{2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2}:\d{2} \S+$/);

		// Verify it matches Intl.DateTimeFormat in the active environment
		const expectedParts = new Intl.DateTimeFormat('en-GB', {
			day: '2-digit',
			month: 'short',
			year: 'numeric',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hour12: false,
			timeZoneName: 'short'
		}).formatToParts(new Date(iso));
		const tzPart = expectedParts.find((p) => p.type === 'timeZoneName')?.value;
		if (tzPart) {
			expect(formatted).toContain(tzPart);
		}
	});

	it('normalizes 24:xx midnight hour edge case to 00:xx', () => {
		const originalDtf = Intl.DateTimeFormat;
		const spy = vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function (
			this: unknown,
			locale?: string | string[],
			options?: Intl.DateTimeFormatOptions
		) {
			const real = new originalDtf(locale, options);
			return {
				...real,
				resolvedOptions: () => real.resolvedOptions(),
				formatToParts: () => [
					{ type: 'day', value: '20' },
					{ type: 'literal', value: ' ' },
					{ type: 'month', value: 'Nov' },
					{ type: 'literal', value: ' ' },
					{ type: 'year', value: '2026' },
					{ type: 'literal', value: ', ' },
					{ type: 'hour', value: '24' },
					{ type: 'literal', value: ':' },
					{ type: 'minute', value: '00' },
					{ type: 'literal', value: ':' },
					{ type: 'second', value: '00' },
					{ type: 'literal', value: ' ' },
					{ type: 'timeZoneName', value: 'WIB' }
				]
			} as unknown as Intl.DateTimeFormat;
		} as unknown as typeof Intl.DateTimeFormat);

		try {
			expect(formatLocalTime('2026-11-20T17:00:00Z')).toBe('20 Nov 2026, 00:00:00 WIB');
		} finally {
			spy.mockRestore();
		}
	});

	it('formats differently under non-UTC TZ', () => {
		const prevTz = process.env.TZ;
		process.env.TZ = 'Asia/Jakarta';
		try {
			const formatted = formatLocalTime('2026-11-20T11:59:00Z');
			expect(formatted).toBe('20 Nov 2026, 18:59:00 GMT+7');
		} finally {
			if (prevTz === undefined) {
				delete process.env.TZ;
			} else {
				process.env.TZ = prevTz;
			}
		}
	});

	it('returns null for unusable inputs', () => {
		expect(formatLocalTime(null)).toBeNull();
		expect(formatLocalTime('')).toBeNull();
		expect(formatLocalTime('not-a-timestamp')).toBeNull();
	});
});

describe('formatLocalAxisTime', () => {
	it('formats HH:MM for spans <= 48h and DD Mon for spans > 48h in local timezone', () => {
		const prevTz = process.env.TZ;
		process.env.TZ = 'Asia/Jakarta';
		try {
			const ms = Date.parse('2026-11-20T18:30:00Z');
			// 18:30 UTC in Asia/Jakarta (UTC+7) is 01:30 on 21 Nov
			expect(formatLocalAxisTime(ms, 24 * 3600 * 1000)).toBe('01:30');
			expect(formatLocalAxisTime(ms, 7 * 24 * 3600 * 1000)).toBe('21 Nov');
		} finally {
			if (prevTz === undefined) {
				delete process.env.TZ;
			} else {
				process.env.TZ = prevTz;
			}
		}
	});

	it('returns empty string for non-finite timestamps', () => {
		expect(formatLocalAxisTime(NaN, 3600_000)).toBe('');
		expect(formatLocalAxisTime(Infinity, 3600_000)).toBe('');
	});
});

describe('getBrowserTimeZone', () => {
	it('returns resolved IANA timezone or falls back to Asia/Jakarta', () => {
		expect(typeof getBrowserTimeZone()).toBe('string');
		expect(getBrowserTimeZone().length).toBeGreaterThan(0);

		const originalDtf = Intl.DateTimeFormat;
		const spy = vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function () {
			return {
				resolvedOptions: () => ({ timeZone: '' })
			} as unknown as Intl.DateTimeFormat;
		} as unknown as typeof Intl.DateTimeFormat);

		try {
			expect(getBrowserTimeZone()).toBe('Asia/Jakarta');
		} finally {
			spy.mockRestore();
			void originalDtf;
		}
	});
});
