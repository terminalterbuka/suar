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

	it('renders watchlistSummary pill only when services are down (Quiet Fleet Rule)', () => {
		const healthy = { ...makeRow(1, 'ok-srv'), watchlistSummary: { total: 3, active: 3, down: 0 } };
		const failing = { ...makeRow(2, 'bad-srv'), watchlistSummary: { total: 2, active: 1, down: 1 } };
		const empty = { ...makeRow(3, 'empty-srv'), watchlistSummary: { total: 0, active: 0, down: 0 } };

		render(FleetTable, {
			props: {
				rows: [healthy, failing, empty],
				now: new Date('2026-12-23T00:01:00Z')
			}
		});

		const badges = screen.getAllByTestId('fleet-watchlist-badge');
		expect(badges).toHaveLength(1);
		expect(badges[0]).toHaveTextContent('1 svc down');
	});

	it('renders storage health badges only for degraded or failing servers', () => {
		const storageByServerId = new Map([
			[
				1,
				{
					serverId: 1,
					overallStatus: 'healthy' as const,
					zfsCapability: 'available' as const,
					mdadmCapability: 'unsupported' as const,
					smartCapability: 'available' as const,
					zfsPoolCount: 1,
					zfsDegradedCount: 0,
					mdadmArrayCount: 0,
					mdadmDegradedCount: 0,
					smartDeviceCount: 1,
					smartFailingCount: 0,
					smartStandbyCount: 0,
					errorSummary: '',
					collectedAt: '2026-12-24T10:00:00Z'
				}
			],
			[
				2,
				{
					serverId: 2,
					overallStatus: 'degraded' as const,
					zfsCapability: 'available' as const,
					mdadmCapability: 'unsupported' as const,
					smartCapability: 'unsupported' as const,
					zfsPoolCount: 1,
					zfsDegradedCount: 1,
					mdadmArrayCount: 0,
					mdadmDegradedCount: 0,
					smartDeviceCount: 0,
					smartFailingCount: 0,
					smartStandbyCount: 0,
					errorSummary: '',
					collectedAt: '2026-12-24T10:00:00Z'
				}
			],
			[
				3,
				{
					serverId: 3,
					overallStatus: 'failing' as const,
					zfsCapability: 'unsupported' as const,
					mdadmCapability: 'unsupported' as const,
					smartCapability: 'available' as const,
					zfsPoolCount: 0,
					zfsDegradedCount: 0,
					mdadmArrayCount: 0,
					mdadmDegradedCount: 0,
					smartDeviceCount: 1,
					smartFailingCount: 1,
					smartStandbyCount: 0,
					errorSummary: '',
					collectedAt: '2026-12-24T10:00:00Z'
				}
			]
		]);

		render(FleetTable, {
			props: {
				rows: [makeRow(1, 'ok-srv'), makeRow(2, 'deg-srv'), makeRow(3, 'fail-srv')],
				now: new Date('2026-12-23T00:01:00Z'),
				storageByServerId
			}
		});

		const badges = screen.getAllByTestId('fleet-storage-badge');
		expect(badges).toHaveLength(2);
		expect(badges[0]).toHaveTextContent('Storage degraded');
		expect(badges[1]).toHaveTextContent('Storage failing');
	});

	it('renders Maintenance badge only for servers with in_maintenance=true', () => {
		const inMaint = { ...makeRow(1, 'maint-srv'), in_maintenance: true };
		const normal = { ...makeRow(2, 'normal-srv'), in_maintenance: false };

		render(FleetTable, {
			props: {
				rows: [inMaint, normal],
				now: new Date('2026-12-23T00:01:00Z')
			}
		});

		const badges = screen.getAllByTestId('fleet-maintenance-badge');
		expect(badges).toHaveLength(1);
		expect(badges[0]).toHaveTextContent('Maintenance');
	});
});
