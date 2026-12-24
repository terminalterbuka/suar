import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/svelte';
import MonitoringPanel from './MonitoringPanel.svelte';
import type { MonitoringData } from '$lib/monitoring/types';

describe('MonitoringPanel Inodes column', () => {
	it('renders inode percentage for valid mounts and em-dash without NaN for null/vfat mounts', () => {
		const data = {
			loadedBy: 'initial',
			overview: {
				id: 1,
				name: 'node-01',
				hostname: '10.0.0.10',
				port: 22,
				username: 'ops',
				authMethod: 'key',
				status: 'online',
				health: 'online',
				hostKeyTrusted: true,
				groups: [],
				tags: [],
				metrics: {
					operationalStatus: 'online',
					checkedAt: '2026-12-21T10:00:00Z',
					lastSuccessAt: '2026-12-21T10:00:00Z',
					latencyMs: 12,
					errorCode: null,
					staleAfterSeconds: 180,
					staleAfterMs: 180000
				}
			},
			monitoring: {
				snapshot: {
					operationalStatus: 'online',
					checkedAt: '2026-12-21T10:00:00Z',
					lastSuccessAt: '2026-12-21T10:00:00Z',
					latencyMs: 12,
					errorCode: null,
					staleAfterSeconds: 180,
					staleAfterMs: 180000,
					system: {
						hostname: 'node-01',
						osId: 'debian',
						osName: 'Debian',
						osVersion: '12',
						kernel: '6.1',
						arch: 'x86_64'
					},
					metrics: {
						uptimeSeconds: 3600,
						load1: 0.1,
						load5: 0.1,
						load15: 0.1,
						cpuPercent: 10,
						memoryTotalBytes: 4096,
						memoryAvailableBytes: 2048,
						memoryUsedPercent: 50
					},
					memory: {
						totalBytes: 4096,
						availableBytes: 2048,
						usedPercent: 50
					},
					load: {
						load1: 0.1,
						load5: 0.1,
						load15: 0.1
					},
					disk: {
						root: {
							filesystem: '/dev/sda1',
							mountPoint: '/',
							totalBytes: 100000,
							usedBytes: 50000,
							availableBytes: 50000,
							usedPercent: 50
						},
						filesystems: [
							{
								filesystem: '/dev/sda1',
								mountPoint: '/',
								totalBytes: 100000,
								usedBytes: 50000,
								availableBytes: 50000,
								usedPercent: 50,
								inodesTotal: 100000,
								inodesUsed: 88000,
								inodesPercent: 88
							},
							{
								filesystem: '/dev/sda2',
								type: 'vfat',
								mountPoint: '/boot/efi',
								totalBytes: 10000,
								usedBytes: 1000,
								availableBytes: 9000,
								usedPercent: 10,
								inodesTotal: 0,
								inodesUsed: 0,
								inodesPercent: null
							}
						]
					},
					collectors: {},
					capabilities: null
				}
			}
		} as unknown as MonitoringData;

		const { container } = render(MonitoringPanel, {
			props: {
				serverId: 1,
				data,
				attempt: { status: 'idle', reason: null, error: null },
				canRefresh: false,
				onRefresh: async () => ({ ok: true, joinedExisting: false, error: null }),
				onReloadMonitoring: async () => ({ ok: true, error: null }),
				onRetryMonitoring: async () => ({ ok: true, error: null }),
				onDeactivate: () => {}
			}
		});

		expect(screen.getByText('Inodes')).toBeTruthy();
		expect(screen.getByTestId('inode-usage-card')).toHaveTextContent('88%');
		expect(screen.getByTestId('inode-usage-card')).toHaveTextContent('88,000 / 100,000');
		expect(container.textContent).not.toContain('NaN');
		expect(container.textContent).toContain('—');
	});

	it('renders explicit N/A state on the Inode Usage card when inode stats are unavailable', () => {
		const data = {
			loadedBy: 'initial',
			overview: {
				id: 1,
				name: 'node-02',
				hostname: '10.0.0.11',
				port: 22,
				username: 'ops',
				authMethod: 'key',
				status: 'online',
				health: 'online',
				hostKeyTrusted: true,
				groups: [],
				tags: [],
				metrics: {
					operationalStatus: 'online',
					checkedAt: '2026-12-21T10:00:00Z',
					lastSuccessAt: '2026-12-21T10:00:00Z',
					latencyMs: 12,
					errorCode: null,
					staleAfterSeconds: 180,
					staleAfterMs: 180000
				}
			},
			monitoring: {
				snapshot: {
					operationalStatus: 'online',
					checkedAt: '2026-12-21T10:00:00Z',
					lastSuccessAt: '2026-12-21T10:00:00Z',
					latencyMs: 12,
					errorCode: null,
					staleAfterSeconds: 180,
					staleAfterMs: 180000,
					system: { hostname: 'node-02', osId: 'debian', osName: 'Debian', osVersion: '12', kernel: '6.1', arch: 'x86_64' },
					metrics: { uptimeSeconds: 3600, load1: 0.1, load5: 0.1, load15: 0.1, cpuPercent: 10, memoryTotalBytes: 4096, memoryAvailableBytes: 2048, memoryUsedPercent: 50 },
					memory: { totalBytes: 4096, availableBytes: 2048, usedPercent: 50 },
					load: { load1: 0.1, load5: 0.1, load15: 0.1 },
					disk: { root: { filesystem: '/dev/sda1', mountPoint: '/', totalBytes: 100000, usedBytes: 50000, availableBytes: 50000, usedPercent: 50 }, filesystems: [] },
					collectors: {},
					capabilities: null
				}
			}
		} as unknown as MonitoringData;

		render(MonitoringPanel, {
			props: {
				serverId: 1,
				data,
				attempt: { status: 'idle', reason: null, error: null },
				canRefresh: false,
				onRefresh: async () => ({ ok: true, joinedExisting: false, error: null }),
				onReloadMonitoring: async () => ({ ok: true, error: null }),
				onRetryMonitoring: async () => ({ ok: true, error: null }),
				onDeactivate: () => {}
			}
		});

		expect(screen.getByTestId('inode-usage-card')).toHaveTextContent('N/A');
		expect(screen.getByTestId('inode-usage-card')).toHaveTextContent('No inode stats');
	});
});
