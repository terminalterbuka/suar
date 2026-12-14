import { render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import FleetSummary from '$lib/components/fleet/FleetSummary.svelte';
import FleetTable from '$lib/components/fleet/FleetTable.svelte';
import { formatKWh, formatWatts, powerSourceBadge } from '$lib/fleet/format';
import type { FleetRow, FleetSummary as FleetSummaryType } from '$lib/fleet/types';
import { parseOptionalWatts, validatePowerForm } from '$lib/servers/power-form';

vi.mock('$app/state', () => ({
	page: {
		data: {
			user: {
				id: 1,
				username: 'admin',
				role: 'admin',
				permissions: ['servers.read', 'servers.connect', 'logs.read', 'files.read']
			}
		}
	}
}));

function makeFleetRow(overrides: Partial<FleetRow> = {}): FleetRow {
	return {
		id: 1,
		name: 'node-01',
		hostname: '10.0.0.10',
		port: 22,
		username: 'root',
		authMethod: 'ssh_key',
		status: 'reachable',
		hostKeyStatus: 'trusted',
		os: 'Ubuntu 24.04',
		architecture: 'x86_64',
		remoteHostname: 'node-01',
		groups: [],
		tags: [],
		health: 'online',
		freshness: 'fresh',
		checkedAt: '2026-12-14T08:00:00Z',
		lastSuccessAt: '2026-12-14T08:00:00Z',
		latencyMs: 12,
		cpuPercent: 18,
		memoryUsedPercent: 44,
		load1: 0.25,
		diskUsedPercent: 32,
		errorCode: null,
		uptimePercent: 100,
		heartbeats: [],
		...overrides
	};
}

describe('power formatting & source badges', () => {
	it('formats watts and kWh cleanly including null/negative', () => {
		expect(formatWatts(68)).toBe('68 W');
		expect(formatWatts(142.54)).toBe('142.5 W');
		expect(formatWatts(null)).toBeNull();
		expect(formatWatts(-5)).toBeNull();

		expect(formatKWh(0)).toBe('0 kWh');
		expect(formatKWh(0.0025)).toBe('0.0025 kWh');
		expect(formatKWh(1.236)).toBe('1.24 kWh');
		expect(formatKWh(42.34)).toBe('42.3 kWh');
		expect(formatKWh(null)).toBeNull();
		expect(formatKWh(-1)).toBeNull();
	});

	it('maps all power sources and distinguishes estimated from hardware sensors', () => {
		expect(powerSourceBadge('ipmi')).toMatchObject({ label: 'IPMI', estimated: false });
		expect(powerSourceBadge('ups')).toMatchObject({ label: 'UPS', estimated: false });
		expect(powerSourceBadge('hwmon')).toMatchObject({ label: 'HWMON', estimated: false });
		expect(powerSourceBadge('rapl')).toMatchObject({ label: 'RAPL', estimated: false });
		expect(powerSourceBadge('estimated', true)).toMatchObject({ label: 'Est.', estimated: true });
		expect(powerSourceBadge('estimated', false)).toMatchObject({ label: 'Estimated TDP', estimated: true });
		expect(powerSourceBadge(null)).toBeNull();
	});
});

describe('power form validation', () => {
	it('validates idleWatts and maxWatts bounds', () => {
		expect(parseOptionalWatts('')).toEqual({ value: null, valid: true });
		expect(parseOptionalWatts('45.5')).toEqual({ value: 45.5, valid: true });
		expect(parseOptionalWatts('-1')).toEqual({ value: null, valid: false });

		expect(validatePowerForm('', '')).toEqual({});
		expect(validatePowerForm('40', '200')).toEqual({});
		expect(validatePowerForm('-5', '200').idleWatts).toBeDefined();
		expect(validatePowerForm('40', '-1').maxWatts).toBeDefined();
		expect(validatePowerForm('250', '180').maxWatts).toContain('greater than or equal');
	});
});

describe('FleetSummary power aggregation', () => {
	const baseSummary: FleetSummaryType = {
		total: 2,
		online: 2,
		degraded: 0,
		offline: 0,
		unknown: 0,
		stale: 0
	};

	it('hides power summary when no host reports power', () => {
		render(FleetSummary, { props: { summary: baseSummary } });
		expect(screen.queryByTestId('fleet-power-summary')).toBeNull();
	});

	it('renders fleet total watts and 24h/30d energy when available', () => {
		render(FleetSummary, {
			props: {
				summary: {
					...baseSummary,
					totalPowerWatts: 245.5,
					totalEnergyKwh24h: 5.89,
					totalEnergyKwh30d: 176.4
				}
			}
		});
		expect(screen.getByTestId('fleet-total-power').textContent).toBe('245.5 W');
		expect(screen.getByTestId('fleet-total-energy-24h').textContent).toBe('5.89 kWh');
		expect(screen.getByTestId('fleet-total-energy-30d').textContent).toBe('176.4 kWh');
	});
});

describe('FleetTable power column', () => {
	it('shows watts + source badge for hardware/estimated and dash without badge when null', () => {
		render(FleetTable, {
			props: {
				now: new Date('2026-12-14T08:01:00Z'),
				rows: [
					makeFleetRow({ id: 1, name: 'ipmi-host', powerWatts: 68, powerSource: 'ipmi' }),
					makeFleetRow({ id: 2, name: 'est-host', powerWatts: 95, powerSource: 'estimated' }),
					makeFleetRow({ id: 3, name: 'no-power-host', powerWatts: null, powerSource: null })
				]
			}
		});

		const readings = screen.getAllByTestId('fleet-power-reading');
		expect(readings).toHaveLength(3);
		expect(readings[0].textContent).toContain('68 W');
		expect(readings[0].textContent).toContain('IPMI');
		expect(readings[1].textContent).toContain('95 W');
		expect(readings[1].textContent).toContain('Est.');
		expect(readings[2].textContent?.trim()).toBe('—');
		expect(screen.getAllByTestId('fleet-power-source-badge')).toHaveLength(2);
	});
});
