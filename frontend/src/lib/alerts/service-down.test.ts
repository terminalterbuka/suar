import { describe, expect, it } from 'vitest';
import { conditionUsesThreshold, formatAlertCondition } from './client';

describe('service_down alert condition helpers', () => {
	it('formats service_down label and marks threshold as unused', () => {
		expect(formatAlertCondition('service_down')).toBe('Service / container down');
		expect(conditionUsesThreshold('service_down')).toBe(false);
	});
});
