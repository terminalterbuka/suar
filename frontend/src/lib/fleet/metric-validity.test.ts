import { describe, expect, it } from 'vitest';
import { evaluateMetricStatus } from './metric-validity';
import type { MetricValidity } from './types';

describe('evaluateMetricStatus', () => {
	it('treats undefined metricValidity as legacy valid', () => {
		expect(evaluateMetricStatus(undefined, 'cpu')).toEqual({ status: 'valid' });
	});

	it('fails closed to unavailable for null or malformed metricValidity objects', () => {
		expect(evaluateMetricStatus(null, 'cpu')).toEqual({ status: 'unavailable' });
		expect(evaluateMetricStatus({} as MetricValidity, 'cpu')).toEqual({ status: 'unavailable' });
		expect(
			evaluateMetricStatus({ valid: true, criticalInvalid: false, metrics: null as never }, 'cpu')
		).toEqual({ status: 'unavailable' });
		expect(
			evaluateMetricStatus({ valid: true, criticalInvalid: false, metrics: {} }, 'cpu')
		).toEqual({ status: 'unavailable' });
	});

	it('fails closed to unavailable for null or malformed metric check entries', () => {
		expect(
			evaluateMetricStatus(
				{
					valid: true,
					criticalInvalid: false,
					metrics: {
						cpu: null as never,
						memory: { available: 'yes', valid: true } as never,
						disk: { available: true } as never
					}
				},
				'cpu'
			)
		).toEqual({ status: 'unavailable' });
		expect(
			evaluateMetricStatus(
				{
					valid: true,
					criticalInvalid: false,
					metrics: { memory: { available: 'yes', valid: true } as never }
				},
				'memory'
			)
		).toEqual({ status: 'unavailable' });
		expect(
			evaluateMetricStatus(
				{
					valid: true,
					criticalInvalid: false,
					metrics: { disk: { available: true } as never }
				},
				'disk'
			)
		).toEqual({ status: 'unavailable' });
	});

	it('returns unavailable when available is false', () => {
		expect(
			evaluateMetricStatus(
				{
					valid: true,
					criticalInvalid: false,
					metrics: { cpu: { available: false, valid: false, reason: 'unavailable' } }
				},
				'cpu'
			)
		).toEqual({ status: 'unavailable' });
	});

	it('returns invalid with optional non-empty string reason when valid is false', () => {
		expect(
			evaluateMetricStatus(
				{
					valid: false,
					criticalInvalid: true,
					metrics: { cpu: { available: true, valid: false, reason: 'out of range' } }
				},
				'cpu'
			)
		).toEqual({ status: 'invalid', reason: 'out of range' });

		expect(
			evaluateMetricStatus(
				{
					valid: false,
					criticalInvalid: true,
					metrics: { cpu: { available: true, valid: false, reason: '' } }
				},
				'cpu'
			)
		).toEqual({ status: 'invalid', reason: undefined });
	});

	it('returns valid when available and valid are true', () => {
		expect(
			evaluateMetricStatus(
				{
					valid: true,
					criticalInvalid: false,
					metrics: { cpu: { available: true, valid: true } }
				},
				'cpu'
			)
		).toEqual({ status: 'valid' });
	});
});
