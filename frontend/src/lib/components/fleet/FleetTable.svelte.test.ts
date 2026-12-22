import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { FleetRow } from '$lib/fleet/types';
import FleetTable from './FleetTable.svelte';

function makeRow(id: number, name: string, hiddenFromFleet = false): FleetRow {
	return {
		id,
		name,
		hostname: `10.0.0.${id}`,
		port: 22,
		username: 'deploy',
		authMethod: 'ssh_key',
		status: 'reachable',
		hostKeyStatus: 'trusted',
		os: 'Linux',
		architecture: 'amd64',
		remoteHostname: name,
		groups: [],
		tags: [],
		health: 'online',
		freshness: 'fresh',
		checkedAt: '2026-12-23T00:00:00Z',
		lastSuccessAt: '2026-12-23T00:00:00Z',
		latencyMs: 12,
		cpuPercent: 10,
		memoryUsedPercent: 20,
		load1: 0.2,
		diskUsedPercent: 30,
		errorCode: null,
		hiddenFromFleet
	};
}

describe('FleetTable hidden and snoozed states', () => {
	it('renders Hidden and Snoozed badges and fires toggle callbacks', async () => {
		const onToggleVisibility = vi.fn();
		const onSnoozeClick = vi.fn();
		const snoozedByServerId = new Map([[2, { label: 'Snoozed: OS patching', isDirect: true }]]);

		render(FleetTable, {
			props: {
				rows: [makeRow(1, 'app-01', false), makeRow(2, 'bastion-01', true)],
				now: new Date('2026-12-23T00:01:00Z'),
				canUpdate: true,
				canManageAlerts: true,
				snoozedByServerId,
				onToggleVisibility,
				onSnoozeClick
			}
		});

		expect(screen.getByTestId('fleet-hidden-badge')).toHaveTextContent('Hidden');
		expect(screen.getByTestId('fleet-row-hidden-2').className).toContain('opacity-60');
		expect(screen.getByTestId('fleet-snoozed-badge')).toHaveTextContent('Snoozed');

		await fireEvent.click(screen.getByTestId('fleet-toggle-visibility-2'));
		expect(onToggleVisibility).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByTestId('fleet-snooze-action-2'));
		expect(onSnoozeClick).toHaveBeenCalledWith(expect.objectContaining({ id: 2 }), true);
	});
});
