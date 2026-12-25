import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import ServerPostureStrip from './ServerPostureStrip.svelte';
import type { Certificate } from '$lib/certificates/types';
import type { ServerNetworkResponse } from '$lib/api/network';
import type { EndpointProbe } from '$lib/api/probes';
import type { AlertSnooze } from '$lib/api/snooze';
import type { ServerStorageResponse } from '$lib/api/storage';
import type { ServerWatchlistResponse } from '$lib/api/watchlist';

function healthyStorage(overrides: Partial<ServerStorageResponse> = {}): ServerStorageResponse {
	return {
		collected: true,
		serverId: 1,
		overallStatus: 'healthy',
		zfsCapability: 'unsupported',
		mdadmCapability: 'unsupported',
		smartCapability: 'available',
		zfsPoolCount: 0,
		zfsDegradedCount: 0,
		mdadmArrayCount: 0,
		mdadmDegradedCount: 0,
		smartDeviceCount: 1,
		smartFailingCount: 0,
		smartStandbyCount: 0,
		errorSummary: '',
		collectedAt: '2026-12-25T10:00:00Z',
		payload: {
			schemaVersion: 1,
			zfs: { capability: 'unsupported', pools: [] },
			mdadm: { capability: 'unsupported', arrays: [] },
			smart: { capability: 'available', devices: [] }
		},
		...overrides
	};
}

function healthyNetwork(overrides: Partial<ServerNetworkResponse> = {}): ServerNetworkResponse {
	return {
		collected: true,
		serverId: 1,
		overallStatus: 'healthy',
		socketsCapability: 'available',
		firewallCapability: 'available',
		firewallBackend: 'ufw',
		firewallStatus: 'active',
		totalListeningCount: 1,
		wildcardPortCount: 1,
		publicPortCount: 0,
		privatePortCount: 0,
		loopbackPortCount: 0,
		driftPortCount: 0,
		sensitiveExposedCount: 0,
		errorSummary: '',
		collectedAt: '2026-12-25T10:00:00Z',
		payload: {
			schemaVersion: 1,
			socketsCapability: 'available',
			processAttributionAvailable: true,
			sockets: [],
			driftPorts: [],
			firewall: { capability: 'available', backend: 'ufw', status: 'active', ruleCount: 3 }
		},
		baseline: { initialized: true, source: 'auto', entries: [] },
		...overrides
	};
}

describe('ServerPostureStrip', () => {
	it('renders nothing (0px Quiet Posture) when all domains are healthy and not snoozed', () => {
		render(ServerPostureStrip, {
			props: {
				isOffline: false,
				rebootRequired: false,
				storage: healthyStorage(),
				network: healthyNetwork(),
				probes: [],
				certificates: [],
				activeSnooze: null
			}
		});
		expect(screen.queryByTestId('server-posture-strip')).toBeNull();
	});

	it('does not render warning chips for unsupported or permission_denied states', () => {
		render(ServerPostureStrip, {
			props: {
				storage: healthyStorage({ overallStatus: 'unsupported' }),
				network: healthyNetwork({ overallStatus: 'permission_denied', firewallStatus: 'permission_denied' })
			}
		});
		expect(screen.queryByTestId('server-posture-strip')).toBeNull();
	});

	it('orders chips by priority (critical -> warning -> neutral) and invokes target callbacks', async () => {
		const onSelectTarget = vi.fn();
		const onSnoozeClick = vi.fn();

		const watchlist: ServerWatchlistResponse = {
			serverId: 1,
			watchlistMode: 'inherit',
			serverItems: [],
			effectiveItems: [],
			statuses: [
				{
					serverId: 1,
					runtime: 'systemd',
					unitName: 'nginx.service',
					status: 'failed',
					detail: 'failed',
					checkedAt: '2026-12-25T10:00:00Z',
					changedAt: '2026-12-25T10:00:00Z'
				}
			]
		};
		const probes: EndpointProbe[] = [
			{
				id: 1,
				name: 'API',
				probeType: 'https',
				target: 'https://example.com',
				serverId: 1,
				groupId: null,
				intervalSec: 60,
				timeoutMs: 5000,
				httpMethod: 'GET',
				expectedStatusMin: 200,
				expectedStatusMax: 399,
				followRedirects: true,
				tlsVerify: true,
				tlsWarnDays: 30,
				tlsCritDays: 7,
				sniServerName: '',
				enabled: true,
				lastStatus: 'down',
				lastCheckedAt: '2026-12-25T10:00:00Z',
				lastLatencyMs: 0,
				lastHttpStatus: 500,
				lastTlsNotAfter: null,
				lastErrorCode: '',
				lastErrorMessage: '',
				createdAt: '',
				updatedAt: '',
				history: []
			}
		];
		const certs: Certificate[] = [
			{
				id: 1,
				name: 'edge-tls',
				host: 'edge.example.com',
				port: 443,
				status: 'expiring',
				daysRemaining: 5
			} as unknown as Certificate
		];
		const snooze: AlertSnooze = {
			id: 9,
			scopeType: 'server',
			targetId: 1,
			targetName: 'web-prod-01',
			reason: 'maintenance',
			startsAt: '2026-12-25T09:00:00Z',
			expiresAt: null,
			createdAt: '2026-12-25T09:00:00Z',
			createdBy: 1
		};

		render(ServerPostureStrip, {
			props: {
				isOffline: true,
				rebootRequired: true,
				watchlist,
				storage: healthyStorage({ overallStatus: 'failing', smartFailingCount: 1 }),
				network: healthyNetwork({ firewallStatus: 'inactive', driftPortCount: 2, sensitiveExposedCount: 1 }),
				probes,
				certificates: certs,
				activeSnooze: snooze,
				onSelectTarget,
				onSnoozeClick
			}
		});

		const strip = screen.getByTestId('server-posture-strip');
		const buttons = Array.from(strip.querySelectorAll('button')).map((b) => b.getAttribute('data-testid'));
		expect(buttons).toEqual([
			'posture-chip-offline',
			'posture-chip-watchlist-down',
			'posture-chip-storage-critical',
			'posture-chip-firewall-off',
			'posture-chip-probes-down',
			'posture-chip-port-drift',
			'posture-chip-sensitive-port',
			'posture-chip-cert-expiring',
			'posture-chip-reboot-required',
			'posture-chip-alerts-snoozed'
		]);

		await fireEvent.click(screen.getByTestId('posture-chip-port-drift'));
		expect(onSelectTarget).toHaveBeenCalledWith('posture', 'card-network');

		await fireEvent.click(screen.getByTestId('posture-chip-watchlist-down'));
		expect(onSelectTarget).toHaveBeenCalledWith('services', 'card-watchlist');

		await fireEvent.click(screen.getByTestId('posture-chip-alerts-snoozed'));
		expect(onSnoozeClick).toHaveBeenCalledTimes(1);
	});
});
