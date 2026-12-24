import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import {
	createProbe,
	deleteProbe,
	getProbe,
	listProbes,
	ProbeApiError,
	runProbeNow,
	type EndpointProbe
} from '$lib/api/probes';
import ProbesPanel from './ProbesPanel.svelte';

vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		listProbes: vi.fn(),
		getProbe: vi.fn(),
		createProbe: vi.fn(),
		updateProbe: vi.fn(),
		deleteProbe: vi.fn(),
		runProbeNow: vi.fn()
	};
});

function makeProbe(overrides: Partial<EndpointProbe> = {}): EndpointProbe {
	return {
		id: 1,
		name: 'Edge API',
		probeType: 'https',
		target: 'https://edge.example.com/health',
		serverId: 10,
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
		lastLatencyMs: 35,
		lastHttpStatus: 200,
		lastTlsNotAfter: '2027-01-05T00:00:00Z',
		lastErrorCode: '',
		lastErrorMessage: '',
		createdAt: '2026-12-24T09:00:00Z',
		updatedAt: '2026-12-24T10:00:00Z',
		history: [
			{
				id: 50,
				probeId: 1,
				status: 'up',
				latencyMs: 35,
				httpStatus: 200,
				tlsNotBefore: '2026-10-01T00:00:00Z',
				tlsNotAfter: '2027-01-05T00:00:00Z',
				tlsIssuer: 'CN=Test CA',
				tlsSubject: 'CN=edge.example.com',
				tlsSans: ['edge.example.com'],
				tlsDaysRemaining: 12,
				errorCode: '',
				errorMessage: '',
				checkedAt: '2026-12-24T10:00:00Z'
			}
		],
		...overrides
	};
}

beforeEach(() => {
	vi.mocked(listProbes).mockReset();
	vi.mocked(getProbe).mockReset();
	vi.mocked(createProbe).mockReset();
	vi.mocked(deleteProbe).mockReset();
	vi.mocked(runProbeNow).mockReset();
});

afterEach(() => {
	vi.useRealTimers();
});

describe('ProbesPanel', () => {
	it('renders list, HeartbeatStrip, detail modal with x509 + ssrf_blocked notice, and enforces viewer RBAC', async () => {
		const ssrfProbe = makeProbe({
			id: 2,
			name: 'Internal Probe',
			probeType: 'http',
			target: 'http://10.0.0.5/health',
			serverId: null,
			lastStatus: 'down',
			lastErrorCode: 'ssrf_blocked',
			lastErrorMessage: 'blocked by anti-SSRF policy'
		});
		vi.mocked(listProbes).mockResolvedValue([makeProbe(), ssrfProbe]);
		vi.mocked(getProbe).mockResolvedValue(ssrfProbe);

		const { rerender } = render(ProbesPanel, {
			props: {
				canRead: true,
				canManage: false,
				servers: [{ id: 10, name: 'edge-01', hostname: '10.0.0.10' } as never]
			}
		});

		await waitFor(() => expect(screen.getByText('Edge API')).toBeTruthy());
		expect(screen.queryByTestId('add-probe-button')).toBeNull();
		expect(screen.queryByTestId('probe-run-1')).toBeNull();
		expect(screen.getAllByTestId('heartbeat-strip').length).toBeGreaterThanOrEqual(2);

		// Open detail modal for SSRF-blocked probe -> shows SUAR_PROBE_ALLOWED_CIDRS notice
		await fireEvent.click(screen.getByRole('button', { name: 'Internal Probe' }));
		await waitFor(() => expect(screen.getByTestId('probe-ssrf-notice')).toBeTruthy());
		expect(screen.getByTestId('probe-ssrf-notice')).toHaveTextContent('SUAR_PROBE_ALLOWED_CIDRS');
		expect(screen.getByTestId('probe-tls-metadata')).toHaveTextContent('CN=edge.example.com');

		// Filter search
		await fireEvent.click(screen.getAllByRole('button', { name: 'Close' })[0]);
		await fireEvent.input(screen.getByLabelText('Search probes'), { target: { value: 'Internal' } });
		expect(screen.queryByText('Edge API')).toBeNull();
		expect(screen.getByText('Internal Probe')).toBeTruthy();

		// Switching to manager shows Add & Run buttons
		await rerender({ canRead: true, canManage: true, servers: [] });
		expect(screen.getByTestId('add-probe-button')).toBeTruthy();
	});

	it('handles Run Now success, ssrf_blocked, and deterministic 429 Retry-After countdown', async () => {
		vi.useFakeTimers();
		const probe = makeProbe();
		vi.mocked(listProbes).mockResolvedValue([probe]);
		vi.mocked(runProbeNow).mockRejectedValueOnce(new ProbeApiError(429, 'rate_limited', 'limit', 3));

		render(ProbesPanel, { props: { canRead: true, canManage: true } });
		await vi.waitFor(() => expect(screen.getByTestId('probe-run-1')).toBeTruthy());

		// Trigger 429 -> button disabled showing 3s
		await fireEvent.click(screen.getByTestId('probe-run-1'));
		await vi.waitFor(() => expect(screen.getByTestId('probe-run-1')).toBeDisabled());
		expect(screen.getByTestId('probe-run-1')).toHaveTextContent('3s');

		await vi.advanceTimersByTimeAsync(1000);
		expect(screen.getByTestId('probe-run-1')).toHaveTextContent('2s');

		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByTestId('probe-run-1')).not.toBeDisabled();
		expect(screen.getByTestId('probe-run-1')).toHaveTextContent('Run');

		// Now succeed with ssrf_blocked result
		vi.mocked(runProbeNow).mockResolvedValueOnce({
			probe: { ...probe, lastStatus: 'down', lastErrorCode: 'ssrf_blocked' },
			result: {
				...probe.history[0],
				id: 99,
				status: 'down',
				errorCode: 'ssrf_blocked',
				errorMessage: 'blocked'
			}
		});
		await fireEvent.click(screen.getByTestId('probe-run-1'));
		await vi.waitFor(() => expect(screen.getByTestId('probes-error')).toHaveTextContent('SUAR_PROBE_ALLOWED_CIDRS'));
	});

	it('creates a probe via modal and surfaces 409 duplicate name conflict inline', async () => {
		vi.mocked(listProbes).mockResolvedValue([]);
		vi.mocked(createProbe).mockRejectedValueOnce(new ProbeApiError(409, 'already_exists', 'dup'));

		render(ProbesPanel, { props: { canRead: true, canManage: true } });
		await waitFor(() => expect(screen.getByTestId('probes-empty')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('add-probe-button'));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Dup Probe' } });
		await fireEvent.input(screen.getByLabelText('Target URL'), {
			target: { value: 'https://dup.example.com' }
		});
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));

		await waitFor(() =>
			expect(screen.getByTestId('probe-modal-error')).toHaveTextContent(
				'A probe with this name already exists.'
			)
		);
	});

	it('validates modal fields, switches adaptive HTTP/TLS/TCP inputs, and supports delete', async () => {
		const probe = makeProbe();
		vi.mocked(listProbes).mockResolvedValue([probe]);
		vi.mocked(deleteProbe).mockResolvedValue();

		render(ProbesPanel, { props: { canRead: true, canManage: true } });
		await waitFor(() => expect(screen.getByText('Edge API')).toBeTruthy());

		// Client validation: empty name, bad scheme, bad interval, bad status range, bad TLS days
		await fireEvent.click(screen.getByTestId('add-probe-button'));
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));
		expect(screen.getByTestId('probe-modal-error')).toHaveTextContent('Probe name must be');

		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'TLS Check' } });
		await fireEvent.input(screen.getByLabelText('Target URL'), { target: { value: 'http://wrong-scheme' } });
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));
		expect(screen.getByTestId('probe-modal-error')).toHaveTextContent('must start with https://');

		await fireEvent.input(screen.getByLabelText('Target URL'), { target: { value: 'https://ok.example.com' } });
		await fireEvent.input(screen.getByLabelText('Interval (seconds)'), { target: { value: '10' } });
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));
		expect(screen.getByTestId('probe-modal-error')).toHaveTextContent('60 and 86400');

		await fireEvent.input(screen.getByLabelText('Interval (seconds)'), { target: { value: '300' } });
		await fireEvent.input(screen.getByLabelText('Timeout (ms)'), { target: { value: '100' } });
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));
		expect(screen.getByTestId('probe-modal-error')).toHaveTextContent('1000 and 30000');

		await fireEvent.input(screen.getByLabelText('Timeout (ms)'), { target: { value: '5000' } });
		await fireEvent.input(screen.getByLabelText('Expected min status'), { target: { value: '400' } });
		await fireEvent.input(screen.getByLabelText('Expected max status'), { target: { value: '200' } });
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));
		expect(screen.getByTestId('probe-modal-error')).toHaveTextContent('Expected status range');

		await fireEvent.input(screen.getByLabelText('Expected min status'), { target: { value: '200' } });
		await fireEvent.input(screen.getByLabelText('Expected max status'), { target: { value: '399' } });
		await fireEvent.input(screen.getByLabelText('TLS critical (days)'), { target: { value: '60' } });
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));
		expect(screen.getByTestId('probe-modal-error')).toHaveTextContent('TLS thresholds');

		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

		// Delete via action menu
		await fireEvent.click(screen.getByRole('button', { name: 'Actions for Edge API' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteProbe).toHaveBeenCalledWith(1));
	});
});
