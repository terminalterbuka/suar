import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	getServerStorage,
	refreshServerStorage,
	StorageApiError,
	type ServerStorageResponse
} from '$lib/api/storage';
import ServerStorageCard from './ServerStorageCard.svelte';

vi.mock('$lib/api/storage', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/storage')>();
	return {
		...actual,
		getServerStorage: vi.fn(),
		refreshServerStorage: vi.fn()
	};
});

function baseSnapshot(overrides: Partial<ServerStorageResponse> = {}): ServerStorageResponse {
	return {
		collected: true,
		serverId: 42,
		overallStatus: 'healthy',
		zfsCapability: 'unsupported',
		mdadmCapability: 'unsupported',
		smartCapability: 'unsupported',
		zfsPoolCount: 0,
		zfsDegradedCount: 0,
		mdadmArrayCount: 0,
		mdadmDegradedCount: 0,
		smartDeviceCount: 0,
		smartFailingCount: 0,
		smartStandbyCount: 0,
		errorSummary: '',
		collectedAt: '2026-12-24T12:00:00Z',
		payload: {
			schemaVersion: 1,
			zfs: { capability: 'unsupported', pools: [] },
			mdadm: { capability: 'unsupported', arrays: [] },
			smart: { capability: 'unsupported', devices: [] }
		},
		...overrides
	};
}

describe('ServerStorageCard', () => {
	afterEach(() => {
		vi.clearAllMocks();
		vi.useRealTimers();
	});

	it('renders uncollected state and hides Refresh for viewer', async () => {
		vi.mocked(getServerStorage).mockResolvedValue(
			baseSnapshot({ collected: false, overallStatus: 'unknown', collectedAt: null })
		);
		render(ServerStorageCard, { props: { serverId: 42, canManage: false } });
		expect(await screen.findByTestId('storage-uncollected')).toBeInTheDocument();
		expect(screen.queryByTestId('storage-refresh-btn')).not.toBeInTheDocument();
	});

	it('renders calm unsupported state for VPS without sudoers banner', async () => {
		vi.mocked(getServerStorage).mockResolvedValue(baseSnapshot({ overallStatus: 'unsupported' }));
		render(ServerStorageCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('storage-unsupported')).toBeInTheDocument();
		expect(screen.queryByTestId('storage-sudoers-callout')).not.toBeInTheDocument();
		expect(screen.queryByTestId('storage-error-banner')).not.toBeInTheDocument();
	});

	it('renders ZFS, mdadm, and SMART/NVMe details including standby and warnings', async () => {
		vi.mocked(getServerStorage).mockResolvedValue(
			baseSnapshot({
				overallStatus: 'degraded',
				zfsCapability: 'available',
				mdadmCapability: 'available',
				smartCapability: 'available',
				zfsPoolCount: 1,
				zfsDegradedCount: 1,
				mdadmArrayCount: 1,
				mdadmDegradedCount: 1,
				smartDeviceCount: 2,
				smartStandbyCount: 1,
				payload: {
					schemaVersion: 1,
					zfs: {
						capability: 'available',
						pools: [
							{
								name: 'tank',
								health: 'DEGRADED',
								sizeBytes: 2_000_000_000,
								allocBytes: 1_000_000_000,
								freeBytes: 1_000_000_000,
								capacityPct: 50,
								scan: 'resilvered 1.2G',
								readErrors: 2,
								writeErrors: 0,
								checksumErrors: 0,
								faultedVdevs: ['sdb1 (FAULTED)']
							}
						]
					},
					mdadm: {
						capability: 'available',
						arrays: [
							{
								name: 'md0',
								state: 'active',
								level: 'raid1',
								members: ['sda1', 'sdb1(F)'],
								totalDevices: 2,
								activeDevices: 1,
								failedDevices: 1,
								spareDevices: 0,
								bitmap: 'U_',
								degraded: true,
								syncAction: 'recovery',
								syncPct: 45
							}
						]
					},
					smart: {
						capability: 'available',
						devices: [
							{
								devicePath: '/dev/sda',
								protocol: 'ATA',
								model: 'Archive HDD',
								health: 'standby'
							},
							{
								devicePath: '/dev/nvme0n1',
								protocol: 'NVMe',
								model: 'NVMe Pro',
								health: 'warning',
								tempC: 41,
								powerOnHours: 1200,
								wearPct: 92,
								mediaErrors: 1,
								warnings: ['wear level: 92%']
							}
						]
					}
				}
			})
		);

		render(ServerStorageCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('storage-zfs-section')).toBeInTheDocument();
		expect(screen.getByText('tank')).toBeInTheDocument();
		expect(screen.getByText('sdb1 (FAULTED)')).toBeInTheDocument();
		expect(screen.getByTestId('storage-mdadm-section')).toBeInTheDocument();
		expect(screen.getByText('[U_]')).toBeInTheDocument();
		expect(screen.getByText(/recovery 45%/)).toBeInTheDocument();
		expect(screen.getByTestId('storage-smart-section')).toBeInTheDocument();
		expect(screen.getByText('Standby')).toBeInTheDocument();
		expect(screen.getByText('Wear 92%')).toBeInTheDocument();
	});

	it('shows sudoers callout only on permission_denied and supports copy', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		Object.assign(navigator, { clipboard: { writeText } });
		vi.mocked(getServerStorage).mockResolvedValue(
			baseSnapshot({ overallStatus: 'permission_denied', smartCapability: 'permission_denied' })
		);
		render(ServerStorageCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('storage-sudoers-callout')).toBeInTheDocument();
		await fireEvent.click(screen.getByTestId('storage-copy-sudoers-btn'));
		expect(writeText).toHaveBeenCalledTimes(1);
		expect(await screen.findByText('Copied')).toBeInTheDocument();
	});

	it('handles Refresh success, 429 Retry-After countdown, and 502 keeping last snapshot', async () => {
		vi.useFakeTimers();
		vi.mocked(getServerStorage).mockResolvedValue(
			baseSnapshot({
				overallStatus: 'healthy',
				smartCapability: 'available',
				smartDeviceCount: 1,
				payload: {
					schemaVersion: 1,
					zfs: { capability: 'unsupported', pools: [] },
					mdadm: { capability: 'unsupported', arrays: [] },
					smart: { capability: 'available', devices: [{ devicePath: '/dev/sda', health: 'passed' }] }
				}
			})
		);
		vi.mocked(refreshServerStorage)
			.mockRejectedValueOnce(new StorageApiError(429, 'rate_limited', 'rate limited', 3))
			.mockRejectedValueOnce(new StorageApiError(502, 'storage_refresh_failed', 'SSH unreachable'));

		render(ServerStorageCard, { props: { serverId: 42, canManage: true } });
		await vi.waitFor(() => expect(screen.getByText('/dev/sda')).toBeInTheDocument());

		const btn = screen.getByTestId('storage-refresh-btn');
		await fireEvent.click(btn);
		await vi.waitFor(() => expect(screen.getByText('Retry in 3s')).toBeInTheDocument());
		expect(btn).toBeDisabled();

		await vi.advanceTimersByTimeAsync(3000);
		await vi.waitFor(() => expect(btn).not.toBeDisabled());

		await fireEvent.click(btn);
		await waitFor(() => expect(screen.getByText('SSH unreachable')).toBeInTheDocument());
		// Previous healthy snapshot remains visible.
		expect(screen.getByText('/dev/sda')).toBeInTheDocument();
	});

	it('aborts stale Server 1 fetch and resets state when serverId changes to 2', async () => {
		let resolveS1!: (val: ReturnType<typeof baseSnapshot>) => void;
		let s1Signal: AbortSignal | undefined;
		vi.mocked(getServerStorage).mockImplementation((id, _fetchFn, init) => {
			if (id === 1) {
				s1Signal = init?.signal ?? undefined;
				return new Promise((r) => {
					resolveS1 = r;
				});
			}
			return Promise.resolve(
				baseSnapshot({
					serverId: 2,
					smartCapability: 'available',
					smartDeviceCount: 1,
					payload: {
						schemaVersion: 1,
						zfs: { capability: 'unsupported', pools: [] },
						mdadm: { capability: 'unsupported', arrays: [] },
						smart: {
							capability: 'available',
							devices: [
								{
									devicePath: '/dev/nvme0n1',
									protocol: 'NVMe',
									model: 'NVMe SSD',
									health: 'passed'
								}
							]
						}
					}
				})
			);
		});

		const { rerender } = render(ServerStorageCard, { props: { serverId: 1, canManage: true } });
		await waitFor(() => expect(getServerStorage).toHaveBeenCalledWith(1, fetch, expect.anything()));
		await rerender({ serverId: 2, canManage: true });

		expect(s1Signal?.aborted).toBe(true);
		await waitFor(() => expect(screen.getByText('/dev/nvme0n1')).toBeInTheDocument());

		// Late response for server 1 must not overwrite server 2.
		resolveS1(baseSnapshot({ serverId: 1 }));
		await Promise.resolve();
		expect(screen.getByText('/dev/nvme0n1')).toBeInTheDocument();
		expect(screen.queryByText('/dev/sda')).not.toBeInTheDocument();
	});
});
