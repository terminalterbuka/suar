// Browser-local timezone and UTC timestamp parsing/formatting helpers.

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// (?![\s\S]) asserts the true end of input: `$` would also match before a
// trailing line terminator, which Date would then happily parse.
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})(?![\s\S])/;

function isLeapYear(year: number): boolean {
	return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function daysInMonth(year: number, month: number): number {
	if (month === 2) return isLeapYear(year) ? 29 : 28;
	return [31, 0, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
}

function pad2(value: number): string {
	return String(value).padStart(2, '0');
}

/** Strict RFC3339 parser returning null for invalid dates, malformed strings, or trailing newlines. */
export function parseIsoTimestamp(value: string | null | undefined): Date | null {
	if (!value) return null;
	const parts = RFC3339.exec(value);
	if (!parts) return null;

	const year = Number(parts[1]);
	const month = Number(parts[2]);
	const day = Number(parts[3]);
	if (month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null;

	if (Number(parts[4]) > 23 || Number(parts[5]) > 59 || Number(parts[6]) > 59) return null;

	const zone = parts[7];
	if (zone !== 'Z') {
		if (!/^[+-]\d{2}:\d{2}$/.test(zone)) return null;
		if (Number(zone.slice(1, 3)) > 23 || Number(zone.slice(4, 6)) > 59) return null;
	}

	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? null : date;
}

/** Returns the browser's resolved IANA timezone, falling back to 'Asia/Jakarta' if unavailable. */
export function getBrowserTimeZone(): string {
	try {
		return Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Jakarta';
	} catch {
		return 'Asia/Jakarta';
	}
}

/** Formats an RFC3339 timestamp in fixed English UTC (`DD Mon YYYY, HH:MM:SS UTC`), e.g. for hover tooltips. */
export function formatUtcTime(value: string | null | undefined): string | null {
	const date = parseIsoTimestamp(value);
	if (!date) return null;
	return (
		`${pad2(date.getUTCDate())} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}, ` +
		`${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())} UTC`
	);
}

function partsMap(parts: Intl.DateTimeFormatPart[]): Record<string, string> {
	const out: Record<string, string> = {};
	for (const part of parts) {
		if (part.type !== 'literal') {
			out[part.type] = part.value;
		}
	}
	return out;
}

/** Formats a Date instance in the browser's automatic local timezone (`DD Mon YYYY, HH:MM:SS <TZ>`). */
export function formatLocalDate(date: Date): string {
	const fmt = new Intl.DateTimeFormat('en-GB', {
		day: '2-digit',
		month: 'short',
		year: 'numeric',
		hour: '2-digit',
		minute: '2-digit',
		second: '2-digit',
		hour12: false,
		timeZoneName: 'short'
	});
	const parts = partsMap(fmt.formatToParts(date));
	const day = (parts.day ?? pad2(date.getDate())).padStart(2, '0');
	const month = parts.month ?? MONTHS[date.getMonth()];
	const year = parts.year ?? String(date.getFullYear());
	const rawHour = parts.hour ?? pad2(date.getHours());
	const hour = rawHour === '24' ? '00' : rawHour.padStart(2, '0');
	const minute = (parts.minute ?? pad2(date.getMinutes())).padStart(2, '0');
	const second = (parts.second ?? pad2(date.getSeconds())).padStart(2, '0');
	const tz = parts.timeZoneName ? ` ${parts.timeZoneName}` : '';
	return `${day} ${month} ${year}, ${hour}:${minute}:${second}${tz}`;
}

/** Formats an RFC3339 timestamp in the browser's automatic local timezone (`DD Mon YYYY, HH:MM:SS <TZ>`). */
export function formatLocalTime(value: string | null | undefined): string | null {
	const date = parseIsoTimestamp(value);
	if (!date) return null;
	return formatLocalDate(date);
}

/** Formats a numeric timestamp for chart X-axis ticks in the browser's local timezone. */
export function formatLocalAxisTime(ms: number, spanMs: number): string {
	if (!Number.isFinite(ms)) return '';
	const date = new Date(ms);
	if (Number.isNaN(date.getTime())) return '';

	if (spanMs > 48 * 3600 * 1000) {
		const fmt = new Intl.DateTimeFormat('en-GB', {
			day: '2-digit',
			month: 'short'
		});
		const parts = partsMap(fmt.formatToParts(date));
		const day = (parts.day ?? pad2(date.getDate())).padStart(2, '0');
		const month = parts.month ?? MONTHS[date.getMonth()];
		return `${day} ${month}`;
	}

	const fmt = new Intl.DateTimeFormat('en-GB', {
		hour: '2-digit',
		minute: '2-digit',
		hour12: false
	});
	const parts = partsMap(fmt.formatToParts(date));
	const rawHour = parts.hour ?? pad2(date.getHours());
	const hour = rawHour === '24' ? '00' : rawHour.padStart(2, '0');
	const minute = (parts.minute ?? pad2(date.getMinutes())).padStart(2, '0');
	return `${hour}:${minute}`;
}
