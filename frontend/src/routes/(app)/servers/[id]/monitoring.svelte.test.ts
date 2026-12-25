import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { tick } from 'svelte';
import { reactivePage, setServerId } from '$lib/testing/reactive-page.svelte';
import {
	ApiError,
	getMonitoring,
	getServer,
	getServerCapabilities,
	getServerOverview,
	listGroups,
	listTags,
	refreshMonitoring,
	replaceServerGroups,
	replaceServerTags,
	type ServerMonitoringResponse,
	type ServerOverviewResponse,
	type ServerResponse
} from '$lib/api/client';
import { monitoringStateAfterFailure, monitoringStateAfterSuccess } from '$lib/monitoring/state';
import {
	fetchServerTelemetryHistory,
	type TelemetryHistoryResponse
} from '$lib/monitoring/telemetry';
import { getRuntimeOverview } from '$lib/runtime/client';
import type { RuntimeOverview } from '$lib/runtime/types';
import { listServerTriageRuns, listTriageChecks } from '$lib/triage/client';
import ServerDetail from './+page.svelte';
import { goto } from '$app/navigation';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', async () => {
	const { reactivePage } = await import('$lib/testing/reactive-page.svelte');
	return { page: reactivePage };
});
vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		listProbes: vi.fn().mockResolvedValue([])
	};
});
vi.mock('$lib/api/uptime', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/uptime')>();
	return {
		...actual,
		fetchServerUptime: vi.fn().mockResolvedValue({
			server_id: 42,
			sla_24h: 100,
			sla_7d: 100,
			sla_30d: 100,
			incident_count: 0,
			mttr_seconds: 0,
			active_incident: null,
			incidents: []
		})
	};
});
vi.mock('$lib/api/storage', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/storage')>();
	return {
		...actual,
		getServerStorage: vi.fn().mockResolvedValue({
			collected: false,
			serverId: 1,
			overallStatus: 'unknown',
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
			collectedAt: null,
			payload: {
				schemaVersion: 1,
				zfs: { capability: 'unsupported', pools: [] },
				mdadm: { capability: 'unsupported', arrays: [] },
				smart: { capability: 'unsupported', devices: [] }
			}
		})
	};
});
vi.mock('$lib/api/network', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/network')>();
	return {
		...actual,
		getServerNetwork: vi.fn().mockResolvedValue({
			collected: false,
			serverId: 1,
			overallStatus: 'unknown',
			socketsCapability: 'unsupported',
			firewallCapability: 'unsupported',
			firewallBackend: 'none',
			firewallStatus: 'unknown',
			totalListeningCount: 0,
			wildcardPortCount: 0,
			publicPortCount: 0,
			privatePortCount: 0,
			loopbackPortCount: 0,
			driftPortCount: 0,
			sensitiveExposedCount: 0,
			errorSummary: '',
			collectedAt: null,
			payload: {
				schemaVersion: 1,
				socketsCapability: 'unsupported',
				processAttributionAvailable: false,
				sockets: [],
				driftPorts: [],
				firewall: { capability: 'unsupported', backend: 'none', status: 'unknown', ruleCount: 0 }
			},
			baseline: { initialized: false, entries: [] }
		})
	};
});
vi.mock('$lib/monitoring/telemetry', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/monitoring/telemetry')>();
	return {
		...actual,
		fetchServerTelemetryHistory: vi.fn()
	};
});
vi.mock('$lib/runtime/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runtime/client')>();
	return {
		...actual,
		getRuntimeOverview: vi.fn()
	};
});
vi.mock('$lib/triage/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/triage/client')>();
	return {
		...actual,
		listTriageChecks: vi.fn(),
		listServerTriageRuns: vi.fn()
	};
});
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		getServer: vi.fn(),
		getServerCapabilities: vi.fn(),
		getServerOverview: vi.fn(),
		getMonitoring: vi.fn(),
		refreshMonitoring: vi.fn(),
		listGroups: vi.fn(),
		listTags: vi.fn(),
		replaceServerGroups: vi.fn(),
		replaceServerTags: vi.fn()
	};
});

const server: ServerResponse = {
	id: 42, name: 'web-prod-01', hostname: '10.0.0.1', port: 22, username: 'root',
	authMethod: 'password', credentialStatus: 'ok', hostKeyStatus: 'trusted',
	hostKeyAddedAt: '2026-11-01T00:00:00Z', os: 'Ubuntu', kernel: '6.8', architecture: 'x86_64',
	remoteHostname: 'web-prod-01', status: 'reachable',
	lastTestedAt: '2026-11-20T00:00:00Z', createdAt: '2026-11-01T00:00:00Z', updatedAt: '2026-11-20T00:00:00Z'
};

function overview(): ServerOverviewResponse {
	return {
		id: 42, name: 'web-prod-01', hostname: '10.0.0.1', port: 22, username: 'root',
		authMethod: 'password', credentialStatus: 'ok', hostKeyStatus: 'trusted', status: 'reachable',
		os: 'Ubuntu', kernel: '6.8', architecture: 'x86_64', remoteHostname: 'web-prod-01',
		lastTestedAt: null, createdAt: '2026-11-01T00:00:00Z', updatedAt: '2026-11-20T00:00:00Z',
		groups: [], tags: [], health: 'online', freshness: 'fresh',
		checkedAt: '2026-11-20T11:59:00Z', lastSuccessAt: '2026-11-20T11:59:00Z',
		latencyMs: 42, cpuPercent: 12.5, memoryUsedPercent: 55.5, errorCode: null,
		staleAfterSeconds: 120, staleAfterMs: 120000
	};
}

function monitoring(cpuPercent: number | null = 12.5): ServerMonitoringResponse {
	return {
		serverId: 42, freshness: 'fresh', staleAfterSeconds: 120, staleAfterMs: 120000,
		snapshot: {
			operationalStatus: 'online',
			metricValidity: {
				valid: true,
				criticalInvalid: false,
				metrics: {
					cpu: { available: true, valid: true, critical: true },
					memory: { available: true, valid: true, critical: true },
					disk: { available: true, valid: true, critical: true },
					load1: { available: true, valid: true },
					load5: { available: true, valid: true },
					load15: { available: true, valid: true },
					uptime: { available: true, valid: true }
				}
			},
			checkedAt: '2026-11-20T11:59:00Z', lastSuccessAt: '2026-11-20T11:59:00Z',
			latencyMs: 42,
			system: {
				detectedHostname: 'web-prod-01', osId: 'ubuntu', osName: 'Ubuntu',
				osVersion: '24.04', kernelVersion: '6.8', architecture: 'x86_64'
			},
			uptimeSeconds: 3661,
			load: { load1: 0.4, load5: 0.3, load15: 0.2 },
			cpuPercent,
			memory: { totalBytes: 1073741824, availableBytes: 536870912, usedPercent: 50 },
			disk: { root: {
				filesystem: 'ext4', mountPoint: '/', totalBytes: 1073741824,
				usedBytes: 536870912, availableBytes: 536870912, usedPercent: 50
			} },
			capabilityData: {
				collectedAt: '2026-11-20T11:59:00Z',
				capabilities: [{ capability: 'systemctl', available: true, version: null }],
				errors: []
			},
			collectors: {
				cpu: { state: 'ok' },
				disk: { state: 'unsupported' }
			},
			errorCode: null
		}
	};
}

function emptyTelemetryHistory(serverId = 42): TelemetryHistoryResponse {
	const emptyStat = { min: null, avg: null, max: null, latest: null };
	return {
		serverId,
		range: '24h',
		bucketSeconds: 300,
		from: '2026-11-19T12:00:00Z',
		to: '2026-11-20T12:00:00Z',
		summary: {
			totalSamples: 0,
			uptimePercent: null,
			cpuPercent: emptyStat,
			memoryPercent: emptyStat,
			diskPercent: emptyStat,
			load1: emptyStat,
			latencyMs: emptyStat
		},
		points: [],
		alerts: []
	};
}

const DEFAULT_PERMISSIONS = [...reactivePage.data.user.permissions];

function setPermissions(permissions: string[]): void {
	reactivePage.data.user.permissions = permissions;
}

beforeEach(() => {
	vi.mocked(goto).mockReset();
	setServerId('42');
	setPermissions(DEFAULT_PERMISSIONS);
	vi.mocked(getServer).mockReset().mockResolvedValue(server);
	vi.mocked(getServerCapabilities).mockReset().mockResolvedValue([]);
	vi.mocked(getServerOverview).mockReset().mockResolvedValue(overview());
	vi.mocked(getMonitoring).mockReset().mockResolvedValue(monitoring());
	vi.mocked(refreshMonitoring).mockReset().mockResolvedValue({
		jobId: 'job-1', serverId: 42, state: 'accepted', joinedExisting: false
	});
	vi.mocked(listGroups).mockReset().mockResolvedValue([]);
	vi.mocked(listTags).mockReset().mockResolvedValue([]);
	vi.mocked(replaceServerGroups).mockReset().mockResolvedValue([]);
	vi.mocked(replaceServerTags).mockReset().mockResolvedValue([]);
	vi.mocked(fetchServerTelemetryHistory)
		.mockReset()
		.mockImplementation(async (id) => emptyTelemetryHistory(id));
	vi.mocked(listTriageChecks).mockReset().mockResolvedValue([
		{ id: 'dmesg', label: 'Kernel Errors', description: 'Inspect kernel errors' },
		{ id: 'bruteforce', label: 'Bruteforce & Connections', description: 'Inspect SSH bursts' },
		{ id: 'failed_services', label: 'Failed Services', description: 'Inspect systemd units' }
	]);
	vi.mocked(listServerTriageRuns).mockReset().mockResolvedValue({
		items: [],
		total: 0,
		limit: 20,
		offset: 0
	});
	vi.mocked(getRuntimeOverview).mockReset().mockResolvedValue({
		serverId: 42,
		collectedAt: '2026-12-10T12:00:00Z',
		systemd: {
			available: true,
			truncated: false,
			services: [
				{
					unit: 'nginx.service',
					loadState: 'loaded',
					activeState: 'active',
					subState: 'running',
					description: 'Nginx HTTP server'
				}
			]
		},
		containers: {
			runtimes: ['docker'],
			truncated: false,
			items: []
		}
	} satisfies RuntimeOverview);
});

afterEach(() => vi.useRealTimers());

async function renderDetail() {
	const view = render(ServerDetail);
	await waitFor(() => expect(screen.getAllByText('web-prod-01').length).toBeGreaterThan(0));
	return view;
}

describe('independent data lifecycles', () => {
	it('loads management data even when monitoring fails', async () => {
		vi.mocked(getServerOverview).mockRejectedValue(new ApiError(503, 'unavailable', 'monitoring down'));
		await renderDetail();
		expect(screen.getByRole('heading', { name: 'web-prod-01' })).toBeTruthy();
		expect(screen.getByRole('alert')).toHaveTextContent('monitoring down');
	});

	it('loads monitoring data even when management fails', async () => {
		vi.mocked(getServer).mockRejectedValue(new ApiError(500, 'internal_error', 'inventory down'));
		render(ServerDetail);
		await waitFor(() => expect(screen.getByText('12.5%')).toBeTruthy());
		expect(screen.getByRole('heading', { name: 'Monitoring' })).toBeTruthy();
	});

	it('monitoring reload does not reload management', async () => {
		await renderDetail();
		const before = vi.mocked(getServer).mock.calls.length;
		fireEvent.click(screen.getAllByRole('button', { name: 'Reload' })[0]);
		await waitFor(() => expect(vi.mocked(getServerOverview)).toHaveBeenCalledTimes(2));
		expect(vi.mocked(getServer).mock.calls.length).toBe(before);
	});

	it('initial success publishes overview and snapshot together', async () => {
		await renderDetail();
		expect(screen.getByLabelText('Health: Online')).toBeTruthy();
		expect(screen.queryByLabelText('Freshness: Fresh')).toBeNull();
		expect(screen.getByText('12.5%')).toBeTruthy();
	});

	it('initial failure leaves monitoring data null and renders Retry label', async () => {
		vi.mocked(getMonitoring).mockRejectedValue(new ApiError(500, 'internal_error', 'snapshot unavailable'));
		render(ServerDetail);
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('snapshot unavailable'));
		expect(screen.queryByText('12.5%')).toBeNull();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'Reload' })).toBeNull();

		vi.mocked(getMonitoring).mockResolvedValueOnce(monitoring());
		fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(screen.getByText('12.5%')).toBeTruthy());
		expect(screen.getByRole('button', { name: 'Reload' })).toBeTruthy();
	});

	it('aborted requests are not shown as user-facing failures', async () => {
		vi.mocked(getServerOverview).mockRejectedValue(new ApiError(0, 'aborted', 'Request cancelled'));
		render(ServerDetail);
		await waitFor(() => expect(screen.getAllByText('web-prod-01').length).toBeGreaterThan(0));
		expect(screen.queryByRole('alert')).toBeNull();
	});
});

describe('atomic retention reducers', () => {
	const error = new ApiError(503, 'unavailable', 'temporary');

	it('failed retry retains the exact previous data object', () => {
		const previous = { overview: overview(), monitoring: monitoring(), loadedBy: 'initial' as const };
		const next = monitoringStateAfterFailure(previous, 'retry', error);
		expect(next.data).toBe(previous);
		expect(next.attempt.status).toBe('error');
		expect(next.attempt.reason).toBe('retry');
	});

	it('failed scheduled reload retains the exact previous data object', () => {
		const previous = { overview: overview(), monitoring: monitoring(), loadedBy: 'initial' as const };
		const next = monitoringStateAfterFailure(previous, 'scheduled', error);
		expect(next.data).toBe(previous);
	});

	it('successful retry replaces the complete data object', () => {
		const previous = { overview: overview(), monitoring: monitoring(), loadedBy: 'initial' as const };
		const next = monitoringStateAfterSuccess(previous, overview(), monitoring(99), 'retry');
		expect(next.data).not.toBe(previous);
		expect(next.data?.monitoring.snapshot?.cpuPercent).toBe(99);
		expect(next.attempt.status).toBe('idle');
	});
});

describe('stale response protection', () => {
	it('an old monitoring response cannot overwrite a newer one', async () => {
		let first!: (value: ServerMonitoringResponse) => void;
		vi.mocked(getMonitoring).mockReturnValue(new Promise((r) => { first = r; }));
		render(ServerDetail);
		await waitFor(() => expect(screen.getAllByText('web-prod-01').length).toBeGreaterThan(0));
		vi.mocked(getMonitoring).mockResolvedValue(monitoring(77));
		fireEvent.click(screen.getAllByRole('button', { name: 'Reload' })[0]);
		await waitFor(() => expect(screen.getByText('77%')).toBeTruthy());
		first(monitoring(11));
		await waitFor(() => expect(screen.queryByText('11%')).toBeNull());
		expect(screen.getByText('77%')).toBeTruthy();
	});

	it('deactivation invalidates pending monitoring responses', async () => {
		let pending!: (value: ServerMonitoringResponse) => void;
		vi.mocked(getMonitoring).mockReturnValue(new Promise((r) => { pending = r; }));
		const view = render(ServerDetail);
		await waitFor(() => expect(screen.getAllByText('web-prod-01').length).toBeGreaterThan(0));
		view.unmount();
		pending(monitoring(33));
		expect(screen.queryByText('33%')).toBeNull();
	});
});

describe('refresh interaction', () => {
	it('202 is accepted, never completed', async () => {
		await renderDetail();
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(screen.getByText(/Refresh accepted/)).toBeTruthy());
		expect(screen.queryByText(/completed/i)).toBeNull();
	});

	it('prevents duplicate refresh submissions while in flight', async () => {
		let resolve!: (value: { jobId: string; serverId: number; state: 'accepted'; joinedExisting: boolean }) => void;
		vi.mocked(refreshMonitoring).mockReturnValue(new Promise((r) => { resolve = r; }));
		await renderDetail();
		const button = screen.getByRole('button', { name: 'Refresh' });
		fireEvent.click(button);
		fireEvent.click(button);
		expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1);
		resolve({ jobId: 'job-1', serverId: 42, state: 'accepted', joinedExisting: false });
	});

	it('refresh errors keep the last complete snapshot', async () => {
		await renderDetail();
		vi.mocked(refreshMonitoring).mockRejectedValue(new ApiError(409, 'cooldown_active', 'cooldown', 4));
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(screen.getByText(/Refresh available in 4s/)).toBeTruthy());
		expect(screen.getByText('12.5%')).toBeTruthy();
	});

	it('GET reload is distinct from POST refresh', async () => {
		vi.useFakeTimers();
		await renderDetail();
		const getBefore = vi.mocked(getMonitoring).mock.calls.length;
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));
		vi.advanceTimersByTime(2000);
		await waitFor(() => expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + 1));
		expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1);
	});
});

describe('monitoring presentation', () => {
	it('renders health and freshness independently', async () => {
		const stale = monitoring();
		stale.freshness = 'stale';
		stale.snapshot!.operationalStatus = 'offline';
		const staleOverview = overview();
		staleOverview.health = 'offline';
		vi.mocked(getMonitoring).mockResolvedValue(stale);
		vi.mocked(getServerOverview).mockResolvedValue(staleOverview);
		await renderDetail();
		expect(screen.getByLabelText('Health: Offline')).toBeTruthy();
		expect(screen.getByLabelText('Freshness: Stale')).toBeTruthy();
	});

	it('does not fabricate zero for null metrics', async () => {
		vi.mocked(getMonitoring).mockResolvedValue(monitoring(null));
		await renderDetail();
		await waitFor(() => expect(screen.getByText('—')).toBeTruthy());
		expect(screen.queryByText('0%')).toBeNull();
	});

	it('represents collector and capability states', async () => {
		const data = monitoring();
		data.snapshot!.capabilityData = {
			collectedAt: '2026-11-20T12:00:00Z',
			capabilities: [
				{ capability: 'systemctl', available: false, version: null },
				{ capability: 'docker', available: true, version: '27.3.1' },
				{ capability: 'podman', available: false, version: null }
			],
			errors: [{ capability: 'podman', code: 'capability_check_failed' }]
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		await fireEvent.click(screen.getByRole('tab', { name: 'Collectors & Capabilities' }));
		expect(screen.queryByText('Not run')).toBeNull();
		expect(screen.getByText('Unsupported')).toBeTruthy();
		expect(screen.getByText('systemctl')).toBeTruthy();
		expect(screen.getByText('Not installed')).toBeTruthy();
		expect(screen.getByText('Available')).toBeTruthy();
		expect(screen.getByText('27.3.1')).toBeTruthy();
		expect(screen.getByText('Check failed')).toBeTruthy();
		expect(screen.getByText('capability_check_failed')).toBeTruthy();
	});

	it('preserves existing management actions', async () => {
		await renderDetail();
		fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		expect(vi.mocked(goto)).toHaveBeenCalledWith('/servers/42/edit');
	});
});

async function switchServer(id: string) {
	setServerId(id);
	await tick();
}

describe('E-1 panel lifecycle on server change', () => {
	it('a reload timer from server A does not reload server B', async () => {
		vi.useFakeTimers();
		await renderDetail();
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));
		const before = vi.mocked(getMonitoring).mock.calls.length;
		await switchServer('43');
		await waitFor(() => expect(vi.mocked(getMonitoring).mock.calls.length).toBe(before + 1));
		vi.advanceTimersByTime(2500);
		expect(vi.mocked(getMonitoring).mock.calls.length).toBe(before + 1);
	});

	it('a cooldown timer from A does not change state on B', async () => {
		vi.useFakeTimers();
		vi.mocked(refreshMonitoring).mockRejectedValueOnce(new ApiError(409, 'cooldown_active', 'cooldown A', 5));
		await renderDetail();
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await Promise.resolve();
		await tick();
		expect(screen.getByText(/Refresh available in 5s/)).toBeTruthy();

		await switchServer('43');
		expect(screen.queryByText(/Refresh available/)).toBeNull();

		vi.mocked(refreshMonitoring).mockRejectedValueOnce(new ApiError(409, 'cooldown_active', 'cooldown B', 60));
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await Promise.resolve();
		await tick();
		const beforeExpiry = screen.queryByText(/Refresh available in 60s/);
		expect(beforeExpiry).toBeTruthy();
		expect(beforeExpiry?.getAttribute('data-interaction')).toBe('cooldown');

		vi.advanceTimersByTime(5000);
		await tick();
		const afterAExpiry = screen.queryByText(/Refresh available in 60s/);
		expect(afterAExpiry).toBeTruthy();
		expect(afterAExpiry?.getAttribute('data-interaction')).toBe('cooldown');
		expect(screen.queryByText(/Refresh available in 5s/)).toBeNull();

		vi.advanceTimersByTime(55000);
		await tick();
		expect(screen.queryByText(/Refresh available/)).toBeNull();
		expect(document.querySelector('[data-interaction="cooldown"]')).toBeNull();
	});

	it('a POST accepted after switching does not schedule a reload for B', async () => {
		vi.useFakeTimers();
		let accept!: (value: { jobId: string; serverId: number; state: 'accepted'; joinedExisting: boolean }) => void;
		vi.mocked(refreshMonitoring).mockReturnValue(new Promise((r) => { accept = r; }));
		await renderDetail();
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await switchServer('43');
		const before = vi.mocked(getMonitoring).mock.calls.length;

		accept({ jobId: 'job-1', serverId: 42, state: 'accepted', joinedExisting: false });
		await Promise.resolve();
		await tick();
		expect(screen.queryByText(/Refresh accepted/)).toBeNull();

		vi.advanceTimersByTime(2500);
		await tick();
		expect(vi.mocked(getMonitoring).mock.calls.length).toBe(before);
	});

	it('feedback from A is not displayed as feedback for B', async () => {
		await renderDetail();
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(screen.getByText(/Refresh accepted/)).toBeTruthy());
		await switchServer('43');
		expect(screen.queryByText(/Refresh accepted/)).toBeNull();
	});

	it('the reload timer still works when the server does not change', async () => {
		vi.useFakeTimers();
		await renderDetail();
		const before = vi.mocked(getMonitoring).mock.calls.length;
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));
		vi.advanceTimersByTime(2000);
		await waitFor(() => expect(vi.mocked(getMonitoring).mock.calls.length).toBe(before + 1));
	});

	it('unmount clears timers and invalidates the panel', async () => {
		vi.useFakeTimers();
		const view = render(ServerDetail);
		await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).toBeTruthy());
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await Promise.resolve();
		await tick();
		expect(screen.getByText(/Refresh accepted/)).toBeTruthy();
		const before = vi.mocked(getMonitoring).mock.calls.length;
		view.unmount();
		vi.advanceTimersByTime(2500);
		await tick();
		expect(vi.mocked(getMonitoring).mock.calls.length).toBe(before);
	});

});

describe('E-2 management stale-response protection', () => {
	it('a late A response cannot overwrite B state', async () => {
		let resolveA!: (value: ServerResponse) => void;
		vi.mocked(getServer)
			.mockImplementationOnce(() => new Promise((r) => { resolveA = r; }))
			.mockResolvedValue({ ...server, id: 43, name: 'server-b' });
		render(ServerDetail);
		await switchServer('43');
		await waitFor(() => expect(screen.getByRole('heading', { name: 'server-b' })).toBeTruthy());
		resolveA({ ...server, name: 'server-a' });
		await tick();
		expect(screen.queryByRole('heading', { name: 'server-a' })).toBeNull();
		expect(screen.getByRole('heading', { name: 'server-b' })).toBeTruthy();
	});

	it('a late A error cannot overwrite B pageError', async () => {
		let rejectA!: (error: ApiError) => void;
		vi.mocked(getServer)
			.mockImplementationOnce(() => new Promise((_r, rej) => { rejectA = rej; }))
			.mockRejectedValue(new ApiError(500, 'internal_error', 'B failed'));
		render(ServerDetail);
		await switchServer('43');
		await waitFor(() => expect(screen.getByText('B failed')).toBeTruthy());
		rejectA(new ApiError(500, 'internal_error', 'A failed'));
		await tick();
		expect(screen.queryByText('A failed')).toBeNull();
		expect(screen.getByText('B failed')).toBeTruthy();
	});

	it('late finally from A cannot clear B loading state', async () => {
		let resolveA!: (value: ServerResponse) => void;
		let resolveB!: (value: ServerResponse) => void;
		vi.mocked(getServer)
			.mockImplementationOnce(() => new Promise((r) => { resolveA = r; }))
			.mockImplementationOnce(() => new Promise((r) => { resolveB = r; }));
		render(ServerDetail);
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		await switchServer('43');
		resolveA(server);
		await tick();
		expect(screen.getByText('Loading server details...')).toBeTruthy();
		resolveB({ ...server, name: 'server-b' });
		await waitFor(() => expect(screen.getByRole('heading', { name: 'server-b' })).toBeTruthy());
	});

	it('a late 401 from A does not redirect after switching to B', async () => {
		let rejectA!: (error: ApiError) => void;
		vi.mocked(getServer)
			.mockImplementationOnce(() => new Promise((_r, rej) => { rejectA = rej; }))
			.mockResolvedValue({ ...server, name: 'server-b' });
		render(ServerDetail);
		await switchServer('43');
		rejectA(new ApiError(401, 'unauthorized', 'authentication required'));
		await tick();
		expect(vi.mocked(goto)).not.toHaveBeenCalledWith('/login?reason=expired');
	});
});

describe('G-T1 UI RBAC for on-demand refresh', () => {
	it('hides Refresh from a viewer but keeps Reload and never posts a refresh', async () => {
		setPermissions(['servers.read']);
		await renderDetail();
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
		const reload = screen.getByRole('button', { name: 'Reload' });
		expect(reload).toBeTruthy();

		fireEvent.click(reload);
		await waitFor(() => expect(vi.mocked(getServerOverview)).toHaveBeenCalledTimes(2));
		expect(vi.mocked(refreshMonitoring)).not.toHaveBeenCalled();
	});

	it('shows a working Refresh button for a user holding monitoring.refresh', async () => {
		setPermissions(['servers.read', 'monitoring.refresh']);
		await renderDetail();
		const refresh = screen.getByRole('button', { name: 'Refresh' });
		expect(refresh).toBeTruthy();

		fireEvent.click(refresh);
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(screen.getByText(/Refresh accepted/)).toBeTruthy());
	});
});

describe('G-T2 snapshot retention with a failing monitoring GET', () => {
	it('keeps the complete previous snapshot and shows the retention banner', async () => {
		await renderDetail();
		await waitFor(() => expect(screen.getByText('12.5%')).toBeTruthy());
		expect(screen.getByLabelText('Health: Online')).toBeTruthy();

		// The overview half succeeds with a different value while the snapshot
		// half fails: no partial pair may ever be published.
		vi.mocked(getServerOverview).mockResolvedValueOnce({ ...overview(), health: 'offline' });
		vi.mocked(getMonitoring).mockRejectedValueOnce(
			new ApiError(500, 'internal_error', 'snapshot read failed')
		);

		fireEvent.click(screen.getByRole('button', { name: 'Reload' }));
		await waitFor(() =>
			expect(screen.getByText(/Latest refresh check failed/)).toBeTruthy()
		);
		expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();

		expect(screen.getByText('12.5%')).toBeTruthy();
		expect(screen.getByLabelText('Health: Online')).toBeTruthy();
		expect(screen.queryByLabelText('Health: Offline')).toBeNull();
		expect(vi.mocked(getServerOverview)).toHaveBeenCalledTimes(2);
		expect(vi.mocked(getMonitoring)).toHaveBeenCalledTimes(2);
	});
});

describe('per-metric validity UX', () => {
	it('renders valid values without an invalid marker', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = {
			valid: true,
			criticalInvalid: false,
			metrics: { cpu: { available: true, valid: true, critical: true } }
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('12.5%')).toBeTruthy();
		expect(screen.queryByText(/Invalid metric/)).toBeNull();
	});

	it('shows unavailable as dash with accessible label, not invalid', async () => {
		const data = monitoring();
		data.snapshot!.cpuPercent = null;
		data.snapshot!.metricValidity = {
			valid: true,
			criticalInvalid: false,
			metrics: { cpu: { available: false, valid: false, critical: true, reason: 'unavailable' } }
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		const cpu = document.querySelector('[data-metric-status="unavailable"]') as HTMLElement;
		expect(cpu).toBeTruthy();
		expect(cpu.textContent).toBe('—');
		expect(cpu.getAttribute('aria-label')).toContain('data unavailable');
		expect(screen.queryByText(/Invalid metric/)).toBeNull();
	});

	it('shows invalid value as explicit text with reason and ARIA label', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = {
			valid: false,
			criticalInvalid: true,
			metrics: { cpu: { available: true, valid: false, critical: true, reason: 'percent out of range' } }
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('Invalid metric: percent out of range')).toBeTruthy();
		expect(screen.queryByText('12.5%')).toBeNull();
		const cpu = document.querySelector('[data-metric-status="invalid"]') as HTMLElement;
		expect(cpu?.getAttribute('aria-label')).toContain('Invalid metric');
		expect(screen.getByText(/marked as invalid/)).toBeTruthy();
	});

	it('does not raise critical banner for non-critical invalid metrics', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = {
			valid: false,
			criticalInvalid: false,
			metrics: { load1: { available: true, valid: false, critical: false, reason: 'negative value' } }
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('Invalid metric: negative value')).toBeTruthy();
		expect(screen.queryByText(/marked as invalid/)).toBeNull();
	});

	it('keeps zero as a valid value', async () => {
		const data = monitoring(0);
		data.snapshot!.metricValidity = {
			valid: true,
			criticalInvalid: false,
			metrics: { cpu: { available: true, valid: true, critical: true } }
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('0%')).toBeTruthy();
		expect(screen.queryByText(/Invalid metric/)).toBeNull();
	});

	it('renders legacy snapshots without metricValidity', async () => {
		const data = monitoring();
		delete (data.snapshot as unknown as Record<string, unknown>).metricValidity;
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('12.5%')).toBeTruthy();
		expect(screen.queryByText(/marked as invalid/)).toBeNull();
	});

	it('keeps disk root/primary/filesystems semantics intact', async () => {
		const data = monitoring();
		data.snapshot!.disk = {
			root: { filesystem: 'composefs', mountPoint: '/', totalBytes: 8704000, usedBytes: 8704000, availableBytes: 0, usedPercent: 100 },
			primary: { filesystem: '/dev/sda4', mountPoint: '/var', totalBytes: 1000, usedBytes: 400, availableBytes: 600, usedPercent: 40 },
			filesystems: [
				{ filesystem: 'composefs', mountPoint: '/', totalBytes: 8704000, usedBytes: 8704000, availableBytes: 0, usedPercent: 100 },
				{ filesystem: '/dev/sda4', mountPoint: '/var', totalBytes: 1000, usedBytes: 400, availableBytes: 600, usedPercent: 40 }
			]
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('/ (root)')).toBeTruthy();
		expect(screen.getByText('/var')).toBeTruthy();
		expect(screen.getByText('Disk used (/var)')).toBeTruthy();
	});

	it('uses the actual primary mountpoint when it is /etc, not a /var assumption', async () => {
		const data = monitoring();
		data.snapshot!.disk = {
			root: { filesystem: 'composefs', mountPoint: '/', totalBytes: 8704000, usedBytes: 8704000, availableBytes: 0, usedPercent: 100 },
			primary: { filesystem: '/dev/sda4', type: 'xfs', mountPoint: '/etc', totalBytes: 85294297088, usedBytes: 38771908608, availableBytes: 46522388480, usedPercent: 45 },
			filesystems: [
				{ filesystem: 'composefs', mountPoint: '/', totalBytes: 8704000, usedBytes: 8704000, availableBytes: 0, usedPercent: 100 },
				{ filesystem: '/dev/sda4', type: 'xfs', mountPoint: '/etc', totalBytes: 85294297088, usedBytes: 38771908608, availableBytes: 46522388480, usedPercent: 45 }
			]
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('Disk used (/etc)')).toBeTruthy();
		expect(screen.queryByText('Disk used (/var)')).toBeNull();
		expect(screen.getByText('/etc')).toBeTruthy();
		expect(screen.getByText('/ (root)')).toBeTruthy();
	});

	it('falls back to root mountpoint when primary is unavailable', async () => {
		const data = monitoring();
		data.snapshot!.disk = {
			root: { filesystem: '/dev/root', mountPoint: '/', totalBytes: 1000, usedBytes: 600, availableBytes: 400, usedPercent: 60 }
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('Disk used (/)')).toBeTruthy();
		expect(screen.queryByText('Disk used (/var)')).toBeNull();
	});

	it('renders Mounted filesystems even when only 1 filesystem is reported and marks primary cleanly', async () => {
		const data = monitoring();
		data.snapshot!.disk = {
			root: { filesystem: 'overlay', type: 'overlay', mountPoint: '/', totalBytes: 1024 * 1024 * 1024, usedBytes: 256 * 1024 * 1024, availableBytes: 768 * 1024 * 1024, usedPercent: 25 },
			primary: { filesystem: 'overlay', type: 'overlay', mountPoint: '/', totalBytes: 1024 * 1024 * 1024, usedBytes: 256 * 1024 * 1024, availableBytes: 768 * 1024 * 1024, usedPercent: 25 },
			filesystems: [
				{ filesystem: 'overlay', type: 'overlay', mountPoint: '/', totalBytes: 1024 * 1024 * 1024, usedBytes: 256 * 1024 * 1024, availableBytes: 768 * 1024 * 1024, usedPercent: 25 }
			]
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('Mounted filesystems')).toBeTruthy();
		expect(screen.getByText('/ (root)')).toBeTruthy();
		expect(screen.getByText('Primary')).toBeTruthy();
		expect(screen.getByText('overlay · overlay')).toBeTruthy();
		expect(screen.getByText('256 MiB / 1 GiB')).toBeTruthy();
		expect(screen.getByText('768 MiB')).toBeTruthy();
		expect(screen.getAllByText('25%').length).toBeGreaterThanOrEqual(2);
	});
});

describe('monitoring semantics', () => {
	it('labels collection time and shows logical CPU context', async () => {
		const data = monitoring();
		data.snapshot!.system.logicalCpus = 2;
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.getByText('Collection time')).toBeTruthy();
		expect(screen.queryByText('Latency')).toBeNull();
		expect(screen.getByText('Load 1m')).toBeTruthy();
		expect(screen.getByText(/2 logical CPUs/)).toBeTruthy();
	});

	it('warns when a critical metric is structurally invalid', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = {
			valid: false,
			criticalInvalid: true,
			metrics: { memory: { available: true, valid: false } },
			issues: ['memory: byte values inconsistent']
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		await waitFor(() =>
			expect(screen.getByText(/marked as invalid/)).toBeTruthy()
		);
	});
});

describe('monitoring fail-closed metricValidity', () => {
	it('fails closed to unavailable when metricValidity is null', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = null as never;
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.queryByText('12.5%')).toBeNull();
		expect(document.querySelectorAll('[data-metric-status="unavailable"]').length).toBeGreaterThan(0);
	});

	it('fails closed to unavailable when metricValidity is empty or missing metric entries', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = {} as never;
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.queryByText('12.5%')).toBeNull();
		expect(document.querySelectorAll('[data-metric-status="unavailable"]').length).toBeGreaterThan(0);
	});

	it('fails closed to unavailable for malformed metric check entries', async () => {
		const data = monitoring();
		data.snapshot!.metricValidity = {
			valid: true,
			criticalInvalid: false,
			metrics: {
				cpu: null as never,
				memory: { available: 'yes' } as never
			}
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(data);
		await renderDetail();
		expect(screen.queryByText('12.5%')).toBeNull();
		expect(document.querySelectorAll('[data-metric-status="unavailable"]').length).toBeGreaterThan(0);
	});
});

describe('monitoring bounded refresh polling', () => {
	it('stops polling early as soon as checkedAt advances', async () => {
		vi.useFakeTimers();
		await renderDetail();
		const getBefore = vi.mocked(getMonitoring).mock.calls.length;

		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));

		// Attempt 1 returns unchanged checkedAt -> schedules attempt 2.
		vi.advanceTimersByTime(2000);
		await waitFor(() => expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + 1));

		// Attempt 2 returns an updated checkedAt -> stops polling and returns interaction to idle.
		const updated = monitoring(44);
		updated.snapshot!.checkedAt = '2026-11-20T12:00:00Z';
		vi.mocked(getMonitoring).mockResolvedValueOnce(updated);
		vi.advanceTimersByTime(2000);
		await waitFor(() => expect(screen.getByText('44%')).toBeTruthy());
		expect(document.querySelector('[data-interaction="idle"]')).toBeTruthy();

		vi.advanceTimersByTime(6000);
		await tick();
		expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + 2);
	});

	it('caps polling at 4 attempts when checkedAt does not advance', async () => {
		vi.useFakeTimers();
		await renderDetail();
		const getBefore = vi.mocked(getMonitoring).mock.calls.length;

		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));

		for (let attempt = 1; attempt <= 4; attempt += 1) {
			vi.advanceTimersByTime(2000);
			await waitFor(() => expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + attempt));
			await Promise.resolve();
			await tick();
		}

		await waitFor(() => expect(document.querySelector('[data-interaction="idle"]')).toBeTruthy());
		vi.advanceTimersByTime(6000);
		await tick();
		expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + 4);
	});

	it('stops polling immediately if a poll reload fails', async () => {
		vi.useFakeTimers();
		await renderDetail();
		const getBefore = vi.mocked(getMonitoring).mock.calls.length;

		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() => expect(vi.mocked(refreshMonitoring)).toHaveBeenCalledTimes(1));

		vi.mocked(getMonitoring).mockRejectedValueOnce(new ApiError(503, 'unavailable', 'down'));
		vi.advanceTimersByTime(2000);
		await waitFor(() => expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + 1));
		await waitFor(() => expect(document.querySelector('[data-interaction="idle"]')).toBeTruthy());

		vi.advanceTimersByTime(6000);
		await tick();
		expect(vi.mocked(getMonitoring).mock.calls.length).toBe(getBefore + 1);
	});
});

describe('system identity display', () => {
	it('falls back to snapshot system identity in System Information before manual Test Connection', async () => {
		vi.mocked(getServer).mockResolvedValueOnce({
			...server,
			os: null,
			kernel: null,
			architecture: null,
			remoteHostname: null
		});
		const ov = overview();
		ov.os = null;
		ov.kernel = null;
		ov.architecture = null;
		ov.remoteHostname = null;
		vi.mocked(getServerOverview).mockResolvedValueOnce(ov);
		const mon = monitoring();
		mon.snapshot!.system = {
			detectedHostname: 'edge-01.lan',
			osId: 'debian',
			osName: 'Debian GNU/Linux',
			osVersion: '12',
			kernelVersion: '6.1.0-18',
			architecture: 'aarch64'
		};
		vi.mocked(getMonitoring).mockResolvedValueOnce(mon);

		await renderDetail();
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		expect(screen.getAllByText('Debian GNU/Linux 12').length).toBe(1);
		expect(screen.getAllByText('6.1.0-18').length).toBe(1);
		expect(screen.getAllByText('aarch64').length).toBe(1);
		expect(screen.getAllByText('edge-01.lan').length).toBe(1);
		expect(screen.queryByText('Not detected')).toBeNull();
	});

	it('does not render redundant system identity strip inside MonitoringPanel', async () => {
		await renderDetail();
		expect(screen.queryByTestId('monitoring-system-identity')).toBeNull();
	});
});

describe('server organization card', () => {
	it('displays assigned groups and tags without calling listGroups/listTags on mount', async () => {
		setPermissions(['servers.read']);
		const ov = overview();
		ov.groups = [{ id: 1, name: 'prod' }];
		ov.tags = [{ id: 2, name: 'linux' }];
		vi.mocked(getServerOverview).mockResolvedValueOnce(ov);

		await renderDetail();
		const badges = screen.getByTestId('server-detail-groups-tags');
		expect(badges.textContent).toContain('prod');
		expect(badges.textContent).toContain('linux');
		expect(screen.queryByTestId('server-organization-card')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Edit groups & tags' })).toBeNull();
		expect(listGroups).not.toHaveBeenCalled();
		expect(listTags).not.toHaveBeenCalled();
	});

	it('renders read-only groups and tags badges without the removed edit card', async () => {
		setPermissions(['servers.read', 'servers.organize']);
		const ov = overview();
		ov.groups = [{ id: 1, name: 'prod' }];
		ov.tags = [{ id: 2, name: 'linux' }];
		vi.mocked(getServerOverview).mockResolvedValueOnce(ov);

		await renderDetail();
		const badges = await waitFor(() => screen.getByTestId('server-detail-groups-tags'));
		expect(badges.textContent).toContain('prod');
		expect(badges.textContent).toContain('linux');
		expect(listGroups).not.toHaveBeenCalled();
		expect(listTags).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: 'Edit groups & tags' })).toBeNull();
		expect(screen.queryByTestId('server-organization-card')).toBeNull();
	});
});

describe('server detail logs navigation', () => {
	it('shows Logs button only when user has logs.read', async () => {
		setPermissions(['servers.read']);
		const withoutLogs = render(ServerDetail);
		await waitFor(() => expect(screen.getAllByText('web-prod-01').length).toBeGreaterThan(0));
		expect(screen.queryByRole('button', { name: 'Logs' })).toBeNull();
		withoutLogs.unmount();

		setPermissions(['servers.read', 'logs.read']);
		await renderDetail();
		const logsButton = screen.getByRole('button', { name: 'Logs' });
		expect(logsButton).toBeTruthy();
		fireEvent.click(logsButton);
		expect(goto).toHaveBeenCalledWith('/servers/42/logs');
	});

	it('shows Files button only when user has files.read', async () => {
		setPermissions(['servers.read']);
		const withoutFiles = render(ServerDetail);
		await waitFor(() => expect(screen.getAllByText('web-prod-01').length).toBeGreaterThan(0));
		expect(screen.queryByRole('button', { name: 'Files' })).toBeNull();
		withoutFiles.unmount();

		setPermissions(['servers.read', 'files.read']);
		await renderDetail();
		const filesButton = screen.getByRole('button', { name: 'Files' });
		expect(filesButton).toBeTruthy();
		fireEvent.click(filesButton);
		expect(goto).toHaveBeenCalledWith('/servers/42/files');
	});
});

describe('telemetry history integration', () => {
	it('renders TelemetryHistoryPanel and triggers reload on successful monitoring refresh', async () => {
		await renderDetail();
		expect(screen.getByRole('heading', { name: 'Telemetry History' })).toBeTruthy();
		await waitFor(() =>
			expect(vi.mocked(fetchServerTelemetryHistory)).toHaveBeenCalledWith(
				42,
				'24h',
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);

		const beforeCalls = vi.mocked(fetchServerTelemetryHistory).mock.calls.length;
		fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
		await waitFor(() =>
			expect(vi.mocked(fetchServerTelemetryHistory).mock.calls.length).toBeGreaterThan(beforeCalls)
		);
	});

	it('switches between Trends & Storage and Collectors & Capabilities tabs', async () => {
		await renderDetail();
		const trendsTab = screen.getByRole('tab', { name: 'Trends & Storage' });
		const collectorsTab = screen.getByRole('tab', { name: 'Collectors & Capabilities' });
		expect(trendsTab).toHaveAttribute('aria-selected', 'true');
		expect(collectorsTab).toHaveAttribute('aria-selected', 'false');
		expect(screen.getByTestId('telemetry-history-panel')).toBeTruthy();

		await fireEvent.click(collectorsTab);
		expect(collectorsTab).toHaveAttribute('aria-selected', 'true');
		expect(screen.queryByTestId('telemetry-history-panel')).toBeNull();
		expect(screen.getByText('Collectors')).toBeTruthy();
		expect(screen.getByText('Monitoring capabilities')).toBeTruthy();

		await fireEvent.click(trendsTab);
		expect(screen.getByTestId('telemetry-history-panel')).toBeTruthy();
	});

	it('toggles Live 15s auto-refresh and pauses when document is hidden', async () => {
		vi.useFakeTimers();
		let hiddenState = false;
		const origHidden = Object.getOwnPropertyDescriptor(document, 'hidden');
		Object.defineProperty(document, 'hidden', { configurable: true, get: () => hiddenState });

		try {
			await renderDetail();
			const liveBtn = screen.getByRole('button', { name: 'Live 15s' });
			expect(liveBtn).toHaveAttribute('aria-pressed', 'false');

			await fireEvent.click(liveBtn);
			expect(liveBtn).toHaveAttribute('aria-pressed', 'true');

			const callsBefore = vi.mocked(refreshMonitoring).mock.calls.length;
			await vi.advanceTimersByTimeAsync(15000);
			expect(vi.mocked(refreshMonitoring).mock.calls.length).toBe(callsBefore + 1);

			// Pause when tab becomes hidden
			hiddenState = true;
			document.dispatchEvent(new Event('visibilitychange'));
			await vi.advanceTimersByTimeAsync(30000);
			expect(vi.mocked(refreshMonitoring).mock.calls.length).toBe(callsBefore + 1);

			// Resume when tab becomes visible again
			hiddenState = false;
			document.dispatchEvent(new Event('visibilitychange'));
			await vi.advanceTimersByTimeAsync(15000);
			expect(vi.mocked(refreshMonitoring).mock.calls.length).toBe(callsBefore + 2);
		} finally {
			if (origHidden) {
				Object.defineProperty(document, 'hidden', origHidden);
			} else {
				delete (document as unknown as Record<string, unknown>).hidden;
			}
			vi.useRealTimers();
		}
	});
});

describe('Services & Containers runtime tab', () => {
	it('lazy-loads runtime overview only when Services & Containers tab is clicked', async () => {
		setPermissions(['servers.read', 'monitoring.refresh', 'logs.read', 'runtime.manage']);
		await renderDetail();

		expect(getRuntimeOverview).not.toHaveBeenCalled();

		const runtimeTab = screen.getByRole('tab', { name: 'Services & Containers' });
		expect(runtimeTab).toHaveAttribute('aria-selected', 'false');

		await fireEvent.click(runtimeTab);
		expect(runtimeTab).toHaveAttribute('aria-selected', 'true');

		await waitFor(() =>
			expect(getRuntimeOverview).toHaveBeenCalledWith(
				42,
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);
		expect(await screen.findByText('nginx.service')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Restart' })).toBeTruthy();

		// Clicking Reload while on Services & Containers tab refreshes runtime overview too
		await fireEvent.click(screen.getAllByRole('button', { name: 'Reload' })[0]);
		await waitFor(() => expect(getRuntimeOverview).toHaveBeenCalledTimes(2));
	});

	it('renders Diagnostics & Triage tab and lazy-loads triage data when clicked', async () => {
		setPermissions(['servers.read', 'monitoring.refresh']);
		await renderDetail();

		expect(listServerTriageRuns).not.toHaveBeenCalled();

		const triageTab = screen.getByRole('tab', { name: 'Diagnostics & Triage' });
		expect(triageTab).toHaveAttribute('aria-selected', 'false');

		await fireEvent.click(triageTab);
		expect(triageTab).toHaveAttribute('aria-selected', 'true');

		await waitFor(() =>
			expect(listServerTriageRuns).toHaveBeenCalledWith(
				42,
				{ limit: 20, offset: 0 },
				expect.any(Function),
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			)
		);
		expect(screen.getByTestId('diagnostics-triage-panel')).toBeTruthy();
		expect(screen.getByTestId('run-triage-now-btn')).toBeTruthy();
	});
});

describe('System Updates summary on server detail', () => {
	it('renders pending, security, reboot required, and package manager or up-to-date state', async () => {
		const monWithUpdates = monitoring();
		monWithUpdates.snapshot!.pendingUpdates = 7;
		monWithUpdates.snapshot!.securityUpdates = 2;
		monWithUpdates.snapshot!.rebootRequired = true;
		monWithUpdates.snapshot!.packageManager = 'apt';
		vi.mocked(getMonitoring).mockResolvedValueOnce(monWithUpdates);

		const first = await renderDetail();
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		const summary = screen.getByTestId('server-system-updates');
		expect(summary).toHaveTextContent('7 pending');
		expect(summary).toHaveTextContent('(2 security)');
		expect(screen.getByTestId('server-reboot-required-badge')).toHaveTextContent('Reboot required');
		expect(summary).toHaveTextContent('apt');
		first.unmount();

		const monClean = monitoring();
		monClean.snapshot!.pendingUpdates = 0;
		monClean.snapshot!.securityUpdates = 0;
		monClean.snapshot!.rebootRequired = false;
		monClean.snapshot!.packageManager = 'dnf';
		vi.mocked(getMonitoring).mockResolvedValueOnce(monClean);

		await renderDetail();
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		const cleanSummary = screen.getByTestId('server-system-updates');
		expect(cleanSummary).toHaveTextContent('Up to date');
		expect(cleanSummary).toHaveTextContent('dnf');
		expect(screen.queryByTestId('server-reboot-required-badge')).toBeNull();
	});

	it('shows Power & Energy Usage card on bare metal with thermal sensors even when powerWatts is null', async () => {
		const monBareMetal = monitoring();
		monBareMetal.snapshot!.powerWatts = null;
		monBareMetal.snapshot!.powerSource = null;
		monBareMetal.snapshot!.temperature = {
			cpuC: 52.0,
			maxC: 61.0,
			sensors: [{ id: 'hwmon0/temp1', name: 'coretemp', label: 'Package id 0', source: 'hwmon', tempC: 52.0 }]
		};
		const ovBareMetal = overview();
		ovBareMetal.powerWatts = null;
		ovBareMetal.energyKwh24h = null;
		ovBareMetal.energyKwh7d = null;
		ovBareMetal.energyKwh30d = null;
		vi.mocked(getMonitoring).mockResolvedValueOnce(monBareMetal);
		vi.mocked(getServerOverview).mockResolvedValueOnce(ovBareMetal);

		await renderDetail();
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		expect(screen.getByTestId('server-power-card')).toBeTruthy();
		expect(screen.getByTestId('server-power-empty')).toHaveTextContent('Power settings');
	});
});
