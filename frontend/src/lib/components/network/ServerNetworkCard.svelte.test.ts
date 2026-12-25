import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	getServerNetwork,
	NetworkApiError,
	refreshServerNetwork,
	updateServerNetworkBaseline,
	type ServerNetworkResponse
} from '$lib/api/network';
import ServerNetworkCard from './ServerNetworkCard.svelte';

vi.mock('$lib/api/network', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/network')>();
	return {
		...actual,
		getServerNetwork: vi.fn(),
		refreshServerNetwork: vi.fn(),
		updateServerNetworkBaseline: vi.fn()
	};
});

function baseSnapshot(overrides: Partial<ServerNetworkResponse> = {}): ServerNetworkResponse {
	return {
		collected: true,
		serverId: 42,
		overallStatus: 'healthy',
		socketsCapability: 'available',
		firewallCapability: 'available',
		firewallBackend: 'ufw',
		firewallStatus: 'active',
		totalListeningCount: 3,
		wildcardPortCount: 1,
		publicPortCount: 0,
		privatePortCount: 1,
		loopbackPortCount: 1,
		driftPortCount: 0,
		sensitiveExposedCount: 0,
		errorSummary: '',
		collectedAt: '2026-12-25T10:00:00Z',
		payload: {
			schemaVersion: 1,
			socketsCapability: 'available',
			processAttributionAvailable: true,
			sockets: [
				{
					protocol: 'tcp',
					address: '0.0.0.0',
					port: 22,
					scope: 'wildcard',
					process: 'sshd',
					pid: 412,
					unacknowledged: false
				},
				{
					protocol: 'tcp',
					address: '10.0.0.5',
					port: 5432,
					scope: 'private',
					process: 'postgres',
					pid: 800,
					unacknowledged: false
				},
				{
					protocol: 'tcp',
					address: '127.0.0.1',
					port: 8080,
					scope: 'loopback',
					process: 'app',
					pid: 901,
					unacknowledged: false
				}
			],
			driftPorts: [],
			firewall: {
				capability: 'available',
				backend: 'ufw',
				status: 'active',
				defaultIncoming: 'deny',
				ruleCount: 4
			}
		},
		baseline: {
			initialized: true,
			source: 'auto',
			updatedAt: '2026-12-25T10:00:00Z',
			entries: [{ protocol: 'tcp', port: 22, note: 'SSH bastion' }]
		},
		...overrides
	};
}

describe('ServerNetworkCard', () => {
	afterEach(() => {
		vi.clearAllMocks();
		vi.useRealTimers();
	});

	it('renders uncollected state with Scan Now for admin and hides mutation actions for viewer', async () => {
		vi.mocked(getServerNetwork).mockResolvedValue(
			baseSnapshot({ collected: false, overallStatus: 'unknown', collectedAt: null })
		);

		const viewer = render(ServerNetworkCard, { props: { serverId: 42, canManage: false } });
		expect(await screen.findByTestId('network-uncollected')).toBeInTheDocument();
		expect(screen.queryByTestId('network-scan-now-btn')).not.toBeInTheDocument();
		expect(screen.queryByTestId('network-refresh-btn')).not.toBeInTheDocument();
		expect(screen.queryByTestId('network-edit-baseline-btn')).not.toBeInTheDocument();
		viewer.unmount();

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('network-scan-now-btn')).toBeInTheDocument();
		expect(screen.getByTestId('network-refresh-btn')).toBeInTheDocument();
		expect(screen.getByTestId('network-edit-baseline-btn')).toBeInTheDocument();
	});

	it('renders healthy ufw active state, scope filter pills, and subtle non-root process note', async () => {
		vi.mocked(getServerNetwork).mockResolvedValue(
			baseSnapshot({
				payload: {
					...baseSnapshot().payload,
					processAttributionAvailable: false,
					sockets: [
						{ protocol: 'tcp', address: '0.0.0.0', port: 22, scope: 'wildcard', unacknowledged: false },
						{ protocol: 'tcp', address: '10.0.0.5', port: 5432, scope: 'private', unacknowledged: false },
						{ protocol: 'tcp', address: '127.0.0.1', port: 8080, scope: 'loopback', unacknowledged: false }
					]
				}
			})
		);

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('network-firewall-summary')).toHaveTextContent('Active');
		expect(screen.getByTestId('network-firewall-summary')).toHaveTextContent('ufw');
		expect(screen.getByTestId('network-nonroot-note')).toBeInTheDocument();
		expect(screen.queryByTestId('network-sudoers-callout')).not.toBeInTheDocument();
		expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(3);

		// Default All shows 3 sockets.
		expect(screen.getByText('22/tcp')).toBeInTheDocument();
		expect(screen.getByText('5432/tcp')).toBeInTheDocument();
		expect(screen.getByText('8080/tcp')).toBeInTheDocument();

		// Exposed filter shows only 22/tcp.
		await fireEvent.click(screen.getByTestId('network-filter-exposed'));
		expect(screen.getByText('22/tcp')).toBeInTheDocument();
		expect(screen.queryByText('5432/tcp')).not.toBeInTheDocument();

		// Private filter shows only 5432/tcp.
		await fireEvent.click(screen.getByTestId('network-filter-private'));
		expect(screen.getByText('5432/tcp')).toBeInTheDocument();
		expect(screen.queryByText('22/tcp')).not.toBeInTheDocument();

		// Loopback filter shows only 8080/tcp.
		await fireEvent.click(screen.getByTestId('network-filter-loopback'));
		expect(screen.getByText('8080/tcp')).toBeInTheDocument();
		expect(screen.queryByText('5432/tcp')).not.toBeInTheDocument();
	});

	it('renders calm unsupported firewall state without sudoers callout', async () => {
		vi.mocked(getServerNetwork).mockResolvedValue(
			baseSnapshot({
				overallStatus: 'healthy',
				firewallCapability: 'unsupported',
				firewallBackend: 'none',
				firewallStatus: 'unsupported',
				payload: {
					...baseSnapshot().payload,
					firewall: {
						capability: 'unsupported',
						backend: 'none',
						status: 'unsupported',
						ruleCount: 0
					}
				}
			})
		);

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('network-firewall-summary')).toHaveTextContent('No local firewall');
		expect(screen.queryByTestId('network-sudoers-callout')).not.toBeInTheDocument();
	});

	it('shows sudoers callout only on permission_denied and supports copying snippet', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		Object.assign(navigator, { clipboard: { writeText } });
		vi.mocked(getServerNetwork).mockResolvedValue(
			baseSnapshot({
				overallStatus: 'permission_denied',
				firewallCapability: 'permission_denied',
				firewallStatus: 'permission_denied',
				payload: {
					...baseSnapshot().payload,
					firewall: {
						capability: 'permission_denied',
						backend: 'ufw',
						status: 'permission_denied',
						ruleCount: 0
					}
				}
			})
		);

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		const callout = await screen.findByTestId('network-sudoers-callout');
		expect(callout).toHaveTextContent('/etc/sudoers.d/suar-network');
		await fireEvent.click(screen.getByTestId('network-copy-sudoers-btn'));
		expect(writeText).toHaveBeenCalledTimes(1);
		expect(await screen.findByText('Copied')).toBeInTheDocument();
	});

	it('renders drift banner with sensitive badge and excludes UDP ephemeral >= 32768 on Accept Current as Baseline', async () => {
		const driftSnap = baseSnapshot({
			overallStatus: 'drift',
			wildcardPortCount: 3,
			driftPortCount: 2,
			sensitiveExposedCount: 1,
			payload: {
				schemaVersion: 1,
				socketsCapability: 'available',
				processAttributionAvailable: true,
				sockets: [
					{ protocol: 'tcp', address: '0.0.0.0', port: 22, scope: 'wildcard', process: 'sshd', pid: 412, unacknowledged: false },
					{ protocol: 'tcp', address: '0.0.0.0', port: 6379, scope: 'wildcard', process: 'redis-server', pid: 999, sensitiveLabel: 'Redis', unacknowledged: true },
					{ protocol: 'udp', address: '0.0.0.0', port: 41234, scope: 'wildcard', unacknowledged: true }
				],
				driftPorts: [
					{ protocol: 'tcp', port: 6379, scope: 'wildcard', address: '0.0.0.0', sensitiveLabel: 'Redis' },
					{ protocol: 'udp', port: 41234, scope: 'wildcard', address: '0.0.0.0' }
				],
				firewall: { capability: 'available', backend: 'ufw', status: 'active', defaultIncoming: 'deny', ruleCount: 2 }
			}
		});
		const healthySnap = baseSnapshot({ overallStatus: 'healthy', driftPortCount: 0, sensitiveExposedCount: 0 });
		vi.mocked(getServerNetwork).mockResolvedValue(driftSnap);
		vi.mocked(updateServerNetworkBaseline).mockResolvedValue(healthySnap);

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		expect(await screen.findByTestId('network-drift-banner')).toBeInTheDocument();
		expect(screen.getAllByText(/Redis/).length).toBeGreaterThanOrEqual(2);

		await fireEvent.click(screen.getByTestId('network-accept-baseline-btn'));
		await waitFor(() => {
			expect(updateServerNetworkBaseline).toHaveBeenCalledWith(42, [
				{ protocol: 'tcp', port: 22, note: 'SSH bastion' },
				{ protocol: 'tcp', port: 6379 }
			]);
		});
		await waitFor(() => {
			expect(screen.queryByTestId('network-drift-banner')).not.toBeInTheDocument();
			expect(screen.getByTestId('network-overall-badge')).toHaveTextContent('Healthy');
		});
	});

	it('supports baseline editor add, validation, remove, sync, inline 400 error, and save', async () => {
		vi.mocked(getServerNetwork).mockResolvedValue(baseSnapshot());
		vi.mocked(updateServerNetworkBaseline)
			.mockRejectedValueOnce(new NetworkApiError(400, 'invalid_request', 'port rejected by server'))
			.mockResolvedValueOnce(
				baseSnapshot({
					baseline: {
						initialized: true,
						source: 'manual',
						updatedAt: '2026-12-25T10:05:00Z',
						entries: [{ protocol: 'tcp', port: 443, note: 'HTTPS' }]
					}
				})
			);

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		await screen.findByTestId('network-edit-baseline-btn');
		await fireEvent.click(screen.getByTestId('network-edit-baseline-btn'));
		expect(await screen.findByTestId('network-baseline-modal')).toBeInTheDocument();

		// Invalid port validation
		await fireEvent.input(screen.getByTestId('baseline-port-input'), { target: { value: '70000' } });
		await fireEvent.click(screen.getByTestId('baseline-add-btn'));
		expect(screen.getByTestId('network-baseline-error')).toHaveTextContent('1 and 65535');

		// Duplicate entry validation (tcp/22 already exists)
		await fireEvent.input(screen.getByTestId('baseline-port-input'), { target: { value: '22' } });
		await fireEvent.click(screen.getByTestId('baseline-add-btn'));
		expect(screen.getByTestId('network-baseline-error')).toHaveTextContent('already in the baseline');

		// Add tcp/443 and remove tcp/22
		await fireEvent.input(screen.getByTestId('baseline-port-input'), { target: { value: '443' } });
		await fireEvent.input(screen.getByTestId('baseline-note-input'), { target: { value: 'HTTPS' } });
		await fireEvent.click(screen.getByTestId('baseline-add-btn'));
		await fireEvent.click(screen.getByTestId('baseline-remove-tcp-22'));

		// First save returns 400 -> inline error & modal stays open
		await fireEvent.click(screen.getByTestId('baseline-save-btn'));
		await waitFor(() => {
			expect(screen.getByTestId('network-baseline-error')).toHaveTextContent('port rejected by server');
		});
		expect(screen.getByTestId('network-baseline-modal')).toBeInTheDocument();

		// Second save succeeds -> modal closes
		await fireEvent.click(screen.getByTestId('baseline-save-btn'));
		await waitFor(() => {
			expect(screen.queryByTestId('network-baseline-modal')).not.toBeInTheDocument();
		});
	});

	it('handles Refresh 429 countdown with fake timers and 502 error keeping last snapshot', async () => {
		vi.useFakeTimers();
		vi.mocked(getServerNetwork).mockResolvedValue(baseSnapshot());
		vi.mocked(refreshServerNetwork)
			.mockRejectedValueOnce(new NetworkApiError(429, 'rate_limited', 'slow down', 3))
			.mockRejectedValueOnce(new NetworkApiError(502, 'network_refresh_failed', 'SSH connection refused'));

		render(ServerNetworkCard, { props: { serverId: 42, canManage: true } });
		await vi.waitFor(() => expect(screen.getByText('22/tcp')).toBeInTheDocument());

		const btn = screen.getByTestId('network-refresh-btn');
		await fireEvent.click(btn);
		await vi.waitFor(() => expect(screen.getByText('Retry in 3s')).toBeInTheDocument());
		expect(btn).toBeDisabled();

		await vi.advanceTimersByTimeAsync(3000);
		await vi.waitFor(() => expect(btn).not.toBeDisabled());

		await fireEvent.click(btn);
		await waitFor(() => expect(screen.getByText('SSH connection refused')).toBeInTheDocument());
		expect(screen.getByText('22/tcp')).toBeInTheDocument();
	});

	it('aborts stale Server 1 fetch and resets state when serverId changes to 2', async () => {
		let resolveS1!: (val: ReturnType<typeof baseSnapshot>) => void;
		let s1Signal: AbortSignal | undefined;
		vi.mocked(getServerNetwork).mockImplementation((id, _fetchFn, init) => {
			if (id === 1) {
				s1Signal = init?.signal ?? undefined;
				return new Promise((r) => {
					resolveS1 = r;
				});
			}
			return Promise.resolve(
				baseSnapshot({
					serverId: 2,
					payload: {
						...baseSnapshot().payload,
						sockets: [{ ...baseSnapshot().payload.sockets[0], port: 8443 }]
					}
				})
			);
		});

		const { rerender } = render(ServerNetworkCard, { props: { serverId: 1, canManage: true } });
		await waitFor(() => expect(getServerNetwork).toHaveBeenCalledWith(1, fetch, expect.anything()));
		await rerender({ serverId: 2, canManage: true });

		expect(s1Signal?.aborted).toBe(true);
		await waitFor(() => expect(screen.getByText('8443/tcp')).toBeInTheDocument());

		// Late response for server 1 must not overwrite server 2.
		resolveS1(baseSnapshot({ serverId: 1 }));
		await Promise.resolve();
		expect(screen.getByText('8443/tcp')).toBeInTheDocument();
		expect(screen.queryByText('22/tcp')).not.toBeInTheDocument();
	});
});
