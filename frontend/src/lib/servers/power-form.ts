import type { PowerMode } from '$lib/api/client';

export const POWER_MODE_OPTIONS: Array<{ value: PowerMode; label: string }> = [
	{ value: 'auto', label: 'Auto Detect (Sensor -> TDP Fallback)' },
	{ value: 'manual_estimate', label: 'Manual TDP Estimate' },
	{ value: 'disabled', label: 'Disabled' }
];

export function parseOptionalWatts(raw: string): { value: number | null; valid: boolean } {
	const trimmed = raw.trim();
	if (!trimmed) {
		return { value: null, valid: true };
	}
	const parsed = Number(trimmed);
	if (!Number.isFinite(parsed) || parsed < 0) {
		return { value: null, valid: false };
	}
	return { value: parsed, valid: true };
}

export function validatePowerForm(
	idleRaw: string,
	maxRaw: string
): { idleWatts?: string; maxWatts?: string } {
	const errors: { idleWatts?: string; maxWatts?: string } = {};
	const idle = parseOptionalWatts(idleRaw);
	const max = parseOptionalWatts(maxRaw);

	if (!idle.valid) {
		errors.idleWatts = 'Idle watts must be a number >= 0.';
	}
	if (!max.valid) {
		errors.maxWatts = 'Max TDP watts must be a number >= 0.';
	}
	if (idle.valid && max.valid && idle.value !== null && max.value !== null && max.value < idle.value) {
		errors.maxWatts = 'Max TDP watts must be greater than or equal to Idle watts.';
	}
	return errors;
}
