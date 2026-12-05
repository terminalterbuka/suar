import type { MetricValidity } from '$lib/fleet/types';

export type EvaluatedMetricStatus = 'valid' | 'unavailable' | 'invalid';

export interface EvaluatedMetric {
	status: EvaluatedMetricStatus;
	reason?: string;
}

/**
 * Evaluates a single metric's validity fail-closed.
 * Only an absent (undefined) validity object is treated as a legacy response.
 * Explicit null, malformed shapes, or missing metric entries resolve to 'unavailable'.
 */
export function evaluateMetricStatus(
	validity: MetricValidity | null | undefined,
	name: string
): EvaluatedMetric {
	if (validity === undefined) {
		return { status: 'valid' };
	}
	if (validity === null || typeof validity !== 'object' || !validity.metrics || typeof validity.metrics !== 'object') {
		return { status: 'unavailable' };
	}
	const check = validity.metrics[name];
	if (!check || typeof check.available !== 'boolean' || typeof check.valid !== 'boolean') {
		return { status: 'unavailable' };
	}
	if (!check.available) {
		return { status: 'unavailable' };
	}
	if (!check.valid) {
		return {
			status: 'invalid',
			reason: typeof check.reason === 'string' && check.reason ? check.reason : undefined
		};
	}
	return { status: 'valid' };
}
