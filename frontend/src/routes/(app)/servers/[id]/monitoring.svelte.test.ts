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
	refreshMonitoring,
	type ServerMonitoringResponse,
	type ServerOverviewResponse,
	type ServerResponse
} from '$lib/api/client';
import { monitoringStateAfterFailure, monitoringStateAfterSuccess } from '$lib/monitoring/state';
import ServerDetail from './+page.svelte';
import { goto } from '$app/navigation';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', async () => {
	const { reactivePage } = await import('$lib/testing/reactive-page.svelte');
	return { page: reactivePage };
});
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		getServer: vi.fn(),
		getServerCapabilities: vi.fn(),
		getServerOverview: vi.fn(),
		getMonitoring: vi.fn(),
		refreshMonitoring: vi.fn()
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

	it('monitoring retry does not reload management', async () => {
		await renderDetail();
		const before = vi.mocked(getServer).mock.calls.length;
		fireEvent.click(screen.getAllByRole('button', { name: 'Retry' })[0]);
		await waitFor(() => expect(vi.mocked(getServerOverview)).toHaveBeenCalledTimes(2));
		expect(vi.mocked(getServer).mock.calls.length).toBe(before);
	});

	it('initial success publishes overview and snapshot together', async () => {
		await renderDetail();
		expect(screen.getByLabelText('Health: Online')).toBeTruthy();
		expect(screen.getByLabelText('Freshness: Fresh')).toBeTruthy();
		expect(screen.getByText('12.5%')).toBeTruthy();
	});

	it('initial failure leaves monitoring data null', async () => {
		vi.mocked(getMonitoring).mockRejectedValue(new ApiError(500, 'internal_error', 'snapshot unavailable'));
		render(ServerDetail);
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('snapshot unavailable'));
		expect(screen.queryByText('12.5%')).toBeNull();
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
		fireEvent.click(screen.getAllByRole('button', { name: 'Retry' })[0]);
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
		await renderDetail();
		expect(screen.queryByText('Not run')).toBeNull();
		expect(screen.getByText('Unsupported')).toBeTruthy();
		expect(screen.getByText('systemctl')).toBeTruthy();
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
	it('hides Refresh from a viewer but keeps Retry and never posts a refresh', async () => {
		setPermissions(['servers.read']);
		await renderDetail();
		expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
		const retry = screen.getByRole('button', { name: 'Retry' });
		expect(retry).toBeTruthy();

		fireEvent.click(retry);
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

		fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() =>
			expect(screen.getByText(/Latest refresh check failed/)).toBeTruthy()
		);

		expect(screen.getByText('12.5%')).toBeTruthy();
		expect(screen.getByLabelText('Health: Online')).toBeTruthy();
		expect(screen.queryByLabelText('Health: Offline')).toBeNull();
		expect(vi.mocked(getServerOverview)).toHaveBeenCalledTimes(2);
		expect(vi.mocked(getMonitoring)).toHaveBeenCalledTimes(2);
	});
});
