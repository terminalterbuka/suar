const naturalCollator = new Intl.Collator(undefined, {
	numeric: true,
	sensitivity: 'base'
});

/**
 * Compares two strings using natural numeric ordering (case-insensitive) with
 * a deterministic fallback tie-breaker (e.g. "10.8.50.2" < "10.8.50.16",
 * "web-2" < "web-10").
 */
export function compareNatural(a: string, b: string): number {
	const diff = naturalCollator.compare(a, b);
	if (diff !== 0) return diff;
	return a < b ? -1 : a > b ? 1 : 0;
}
