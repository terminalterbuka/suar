import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { listProbes, ProbeApiError, runProbeNow, type EndpointProbe } from '$lib/api/probes';
import ServerProbesCard from './ServerProbesCard.svelte';

vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		listProbes: vi.fn(),
		runProbeNow: vi.fn()
	};
});

const sample: EndpointProbe = {
	id: 7,
	name: 'Server Health',
	probeType: 'https',
	target: 'https://node.example.com/healthz',
	serverId: 42,
	groupId: null,
	intervalSec: 300,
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
	lastStatus: 'up',
	lastCheckedAt: '2026-12-24T10:00:00Z',
	lastLatencyMs: 18,
	lastHttpStatus: 200,
	lastTlsNotAfter: null,
	lastErrorCode: '',
	lastErrorMessage: '',
	createdAt: '2026-12-24T09:00:00Z',
	updatedAt: '2026-12-24T10:00:00Z',
	history: [
		{
			id: 1,
			probeId: 7,
			status: 'up',
			latencyMs: 18,
			httpStatus: 200,
			tlsNotBefore: null,
			tlsNotAfter: null,
			tlsIssuer: '',
			tlsSubject: '',
			tlsSans: [],
			tlsDaysRemaining: null,
			errorCode: '',
			errorMessage: '',
			checkedAt: '2026-12-24T10:00:00Z'
		}
	]
};

beforeEach(() => {
	vi.mocked(listProbes).mockReset();
	vi.mocked(runProbeNow).mockReset();
});

afterEach(() => {
	vi.useRealTimers();
});

describe('ServerProbesCard', () => {
	it('renders empty state when no probes are linked', async () => {
		vi.mocked(listProbes).mockResolvedValue([]);
		render(ServerProbesCard, { props: { serverId: 42, canManage: true } });
		await waitFor(() => expect(screen.getByTestId('server-probes-empty')).toBeTruthy());
		expect(listProbes).toHaveBeenCalledWith(
			{ serverId: 42, historyLimit: 20 },
			fetch,
			expect.objectContaining({ signal: expect.any(AbortSignal) })
		);
	});

	it('renders linked probes and handles 429 countdown on Run', async () => {
		vi.useFakeTimers();
		vi.mocked(listProbes).mockResolvedValue([sample]);
		vi.mocked(runProbeNow).mockRejectedValueOnce(new ProbeApiError(429, 'rate_limited', 'limit', 2));

		render(ServerProbesCard, { props: { serverId: 42, canManage: true } });
		await vi.waitFor(() => expect(screen.getByText('Server Health')).toBeTruthy());

		const runBtn = screen.getByRole('button', { name: 'Run' });
		await fireEvent.click(runBtn);
		await vi.waitFor(() => expect(runBtn).toBeDisabled());
		expect(runBtn).toHaveTextContent('2s');

		await vi.advanceTimersByTimeAsync(2000);
		expect(runBtn).not.toBeDisabled();
	});

	it('aborts stale Server 1 fetch and resets probes when serverId changes to 2', async () => {
		let resolveS1!: (val: EndpointProbe[]) => void;
		let s1Signal: AbortSignal | undefined;
		vi.mocked(listProbes).mockImplementation((params, _fetchFn, init) => {
			if (params?.serverId === 1) {
				s1Signal = init?.signal ?? undefined;
				return new Promise((r) => {
					resolveS1 = r;
				});
			}
			return Promise.resolve([{ ...sample, id: 9, serverId: 2, name: 'Node-2 API' }]);
		});

		const { rerender } = render(ServerProbesCard, { props: { serverId: 1, canManage: true } });
		await waitFor(() => expect(listProbes).toHaveBeenCalled());
		await rerender({ serverId: 2, canManage: true });

		expect(s1Signal?.aborted).toBe(true);
		await waitFor(() => expect(screen.getByText('Node-2 API')).toBeTruthy());

		resolveS1([{ ...sample, id: 7, serverId: 1, name: 'Node-1 Legacy' }]);
		await Promise.resolve();
		expect(screen.getByText('Node-2 API')).toBeTruthy();
		expect(screen.queryByText('Node-1 Legacy')).toBeNull();
	});
});
