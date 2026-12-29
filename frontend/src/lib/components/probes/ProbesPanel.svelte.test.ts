import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import {
	createProbe,
	deleteProbe,
	getProbe,
	getProbeSLA,
	listProbes,
	pauseProbe,
	ProbeApiError,
	resumeProbe,
	runProbeNow,
	type EndpointProbe,
	type ProbeSLAResponse
} from '$lib/api/probes';
import ProbesPanel from './ProbesPanel.svelte';

vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		listProbes: vi.fn(),
		getProbe: vi.fn(),
		getProbeSLA: vi.fn(),
		createProbe: vi.fn(),
		updateProbe: vi.fn(),
		deleteProbe: vi.fn(),
		pauseProbe: vi.fn(),
		resumeProbe: vi.fn(),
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
		sla_24h: 100,
		sla_7d: 99.95,
		sla_30d: 99.5,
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
				inMaintenance: false,
				checkedAt: '2026-12-24T10:00:00Z'
			}
		],
		...overrides
	};
}

function makeSLAResponse(overrides: Partial<ProbeSLAResponse> = {}): ProbeSLAResponse {
	return {
		probe_id: 1,
		enabled: true,
		sla_24h: 100,
		sla_7d: 99.5,
		sla_30d: 98.25,
		window_24h: {
			uptime_pct: 100,
			total_checks: 12,
			up_checks: 11,
			degraded_checks: 0,
			down_checks: 0,
			maintenance_checks: 1,
			avg_latency_ms: 42,
			max_latency_ms: 88
		},
		window_7d: {
			uptime_pct: 99.5,
			total_checks: 202,
			up_checks: 198,
			degraded_checks: 1,
			down_checks: 1,
			maintenance_checks: 2,
			avg_latency_ms: 47,
			max_latency_ms: 140
		},
		window_30d: {
			uptime_pct: 98.25,
			total_checks: 405,
			up_checks: 390,
			degraded_checks: 3,
			down_checks: 7,
			maintenance_checks: 5,
			avg_latency_ms: 53,
			max_latency_ms: 220
		},
		hourly_buckets: [],
		...overrides
	};
}

async function selectDropdownOption(label: string, optionLabel: string): Promise<void> {
	await fireEvent.click(screen.getByLabelText(label));
	await fireEvent.click(screen.getByRole('option', { name: optionLabel }));
}

function getRenderedRowNames(): string[] {
	const table = screen.getByTestId('probes-table');
	const rows = within(table).getAllByTestId(/^probe-row-/);
	return rows.map((row) => within(row).getAllByRole('button')[0]?.textContent?.trim() ?? '');
}

beforeEach(() => {
	vi.mocked(listProbes).mockReset();
	vi.mocked(getProbe).mockReset();
	vi.mocked(getProbeSLA).mockReset().mockResolvedValue(makeSLAResponse());
	vi.mocked(createProbe).mockReset();
	vi.mocked(deleteProbe).mockReset();
	vi.mocked(pauseProbe).mockReset();
	vi.mocked(resumeProbe).mockReset();
	vi.mocked(runProbeNow).mockReset();
});

afterEach(() => {
	vi.useRealTimers();
});

describe('ProbesPanel', () => {
	it('renders list, HeartbeatStrip, detail modal with SLA breakdown + x509 + ssrf_blocked notice, and enforces viewer RBAC', async () => {
		const ssrfProbe = makeProbe({
			id: 2,
			name: 'Internal Probe',
			probeType: 'http',
			target: 'http://10.0.0.5/health',
			serverId: null,
			lastStatus: 'down',
			lastErrorCode: 'ssrf_blocked',
			lastErrorMessage: 'blocked by anti-SSRF policy',
			sla_24h: null,
			sla_7d: null,
			sla_30d: null
		});
		vi.mocked(listProbes).mockResolvedValue([makeProbe(), ssrfProbe]);
		vi.mocked(getProbe).mockResolvedValue(ssrfProbe);
		vi.mocked(getProbeSLA).mockResolvedValue(makeSLAResponse({ probe_id: 2 }));

		const { rerender } = render(ProbesPanel, {
			props: {
				canRead: true,
				canManage: false,
				servers: [{ id: 10, name: 'edge-01', hostname: '10.0.0.10' } as never]
			}
		});

		await waitFor(() => expect(screen.getByText('Edge API')).toBeTruthy());
		expect(screen.queryByTestId('add-probe-button')).toBeNull();
		expect(screen.queryByTestId('probe-toggle-1')).toBeNull();
		expect(screen.queryByTestId('probe-check-1')).toBeNull();
		expect(screen.getAllByTestId('heartbeat-strip').length).toBeGreaterThanOrEqual(2);

		// Default 30d SLA displays formatted percentage and em-dash for null
		expect(screen.getByTestId('probe-sla-1')).toHaveTextContent('99.50%');
		expect(screen.getByTestId('probe-sla-2')).toHaveTextContent('—');

		// Switch SLA window to 24h and 7d
		await fireEvent.click(screen.getByTestId('sla-window-24h'));
		expect(screen.getByTestId('probe-sla-1')).toHaveTextContent('100.00%');
		await fireEvent.click(screen.getByTestId('sla-window-7d'));
		expect(screen.getByTestId('probe-sla-1')).toHaveTextContent('99.95%');

		// Open detail modal -> shows Service SLA 24h/7d/30d breakdown + maintenance exclusion + SSRF notice
		await fireEvent.click(screen.getByRole('button', { name: 'Internal Probe' }));
		await waitFor(() => expect(screen.getByTestId('probe-ssrf-notice')).toBeTruthy());
		expect(screen.getByTestId('probe-ssrf-notice')).toHaveTextContent('SUAR_PROBE_ALLOWED_CIDRS');
		expect(screen.getByTestId('probe-tls-metadata')).toHaveTextContent('CN=edge.example.com');
		const slaBreakdown = screen.getByTestId('probe-sla-breakdown');
		expect(slaBreakdown).toHaveTextContent('Planned maintenance checks are excluded');
		expect(within(slaBreakdown).getByTestId('probe-sla-window-24h')).toHaveTextContent('100.00%');
		expect(within(slaBreakdown).getByTestId('probe-sla-window-24h')).toHaveTextContent('1 maintenance excluded');
		expect(within(slaBreakdown).getByTestId('probe-sla-window-7d')).toHaveTextContent('99.50%');
		expect(within(slaBreakdown).getByTestId('probe-sla-window-30d')).toHaveTextContent('98.25%');
		expect(within(slaBreakdown).getByTestId('probe-sla-window-30d')).toHaveTextContent('5 maintenance excluded');

		// Filter search & conditional Clear filters
		await fireEvent.click(screen.getAllByRole('button', { name: 'Close' })[0]);
		expect(screen.queryByTestId('clear-probe-filters')).toBeNull();
		await fireEvent.input(screen.getByLabelText('Search probes'), { target: { value: 'Internal' } });
		expect(screen.queryByText('Edge API')).toBeNull();
		expect(screen.getByText('Internal Probe')).toBeTruthy();
		expect(screen.getByTestId('clear-probe-filters')).toBeTruthy();

		// Switching to manager shows Add, Pause, and Check now buttons
		await rerender({ canRead: true, canManage: true, servers: [] });
		expect(screen.getByTestId('add-probe-button')).toBeTruthy();
		expect(screen.getByTestId('probe-toggle-2')).toBeTruthy();
		expect(screen.getByTestId('probe-check-2')).toBeTruthy();
	});

	it('supports Pause <-> Resume toggling and independent Check now with 429 countdown', async () => {
		vi.useFakeTimers();
		const probe = makeProbe();
		vi.mocked(listProbes).mockResolvedValue([probe]);
		vi.mocked(pauseProbe).mockResolvedValueOnce({ ...probe, enabled: false });
		vi.mocked(resumeProbe).mockResolvedValueOnce({ ...probe, enabled: true });
		vi.mocked(runProbeNow).mockRejectedValueOnce(new ProbeApiError(429, 'rate_limited', 'limit', 3));

		render(ProbesPanel, { props: { canRead: true, canManage: true } });
		await vi.waitFor(() => expect(screen.getByTestId('probe-toggle-1')).toBeTruthy());

		// Pause probe -> status badge becomes Paused, button switches to Resume
		expect(screen.getByTestId('probe-toggle-1')).toHaveTextContent('Pause');
		await fireEvent.click(screen.getByTestId('probe-toggle-1'));
		await vi.waitFor(() => expect(pauseProbe).toHaveBeenCalledWith(1));
		expect(screen.getByTestId('probe-status-1')).toHaveTextContent('Paused');
		expect(screen.getByTestId('probe-toggle-1')).toHaveTextContent('Resume');

		// Check now works independently and shows deterministic 429 countdown
		await fireEvent.click(screen.getByTestId('probe-check-1'));
		await vi.waitFor(() => expect(screen.getByTestId('probe-check-1')).toBeDisabled());
		expect(screen.getByTestId('probe-check-1')).toHaveTextContent('3s');

		await vi.advanceTimersByTimeAsync(1000);
		expect(screen.getByTestId('probe-check-1')).toHaveTextContent('2s');

		await vi.advanceTimersByTimeAsync(2000);
		expect(screen.getByTestId('probe-check-1')).not.toBeDisabled();

		// Resume probe -> status badge returns to Up
		await fireEvent.click(screen.getByTestId('probe-toggle-1'));
		await vi.waitFor(() => expect(resumeProbe).toHaveBeenCalledWith(1));
		expect(screen.getByTestId('probe-status-1')).toHaveTextContent('Up');
		expect(screen.getByTestId('probe-toggle-1')).toHaveTextContent('Pause');

		// Succeed Check now with ssrf_blocked result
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
		await fireEvent.click(screen.getByTestId('probe-check-1'));
		await vi.waitFor(() =>
			expect(screen.getByTestId('probes-error')).toHaveTextContent('SUAR_PROBE_ALLOWED_CIDRS')
		);
	});

	it('supports Scope filter, Paused status filter, clickable KPI quick filters, Sort modes (null-last), and Clear filters', async () => {
		const now = Date.now();
		const inDays = (d: number) => new Date(now + d * 86_400_000).toISOString();

		const pAlpha = makeProbe({
			id: 1,
			name: 'Alpha Global',
			serverId: null,
			enabled: true,
			lastStatus: 'up',
			lastLatencyMs: 25,
			lastTlsNotAfter: inDays(60),
			sla_30d: 99.95
		});
		const pBeta = makeProbe({
			id: 2,
			name: 'Beta Prod Down',
			serverId: 10,
			enabled: true,
			lastStatus: 'down',
			lastLatencyMs: 120,
			lastTlsNotAfter: inDays(14),
			tlsWarnDays: 30,
			sla_30d: 92.5
		});
		const pGamma = makeProbe({
			id: 3,
			name: 'Gamma Paused TCP',
			probeType: 'tcp',
			target: 'db.internal:5432',
			serverId: 20,
			enabled: false,
			lastStatus: 'up',
			lastLatencyMs: null,
			lastTlsNotAfter: null,
			sla_30d: null
		});
		const pDelta = makeProbe({
			id: 4,
			name: 'Delta Degraded',
			serverId: 10,
			enabled: true,
			lastStatus: 'degraded',
			lastLatencyMs: 420,
			lastTlsNotAfter: inDays(5),
			tlsWarnDays: 30,
			sla_30d: 99.1
		});

		vi.mocked(listProbes).mockResolvedValue([pGamma, pBeta, pDelta, pAlpha]);

		render(ProbesPanel, {
			props: {
				canRead: true,
				canManage: true,
				servers: [
					{ id: 10, name: 'prod-web-01', hostname: '10.0.1.10' } as never,
					{ id: 20, name: 'db-01', hostname: '10.0.1.20' } as never
				]
			}
		});

		await waitFor(() => expect(screen.getByTestId('probes-table')).toBeTruthy());

		// Default sort: Name A-Z; Clear filters hidden at rest
		expect(getRenderedRowNames()).toEqual([
			'Alpha Global',
			'Beta Prod Down',
			'Delta Degraded',
			'Gamma Paused TCP'
		]);
		expect(screen.queryByTestId('clear-probe-filters')).toBeNull();

		// Sort: Worst SLA (ascending, null sorted last)
		await selectDropdownOption('Sort probes', 'Sort: Worst SLA');
		expect(getRenderedRowNames()).toEqual([
			'Beta Prod Down',
			'Delta Degraded',
			'Alpha Global',
			'Gamma Paused TCP'
		]);

		// Sort: Soonest TLS expiry (ascending: Delta 5d < Beta 14d < Alpha 60d, null Gamma last)
		await selectDropdownOption('Sort probes', 'Sort: Soonest TLS expiry');
		expect(getRenderedRowNames()).toEqual([
			'Delta Degraded',
			'Beta Prod Down',
			'Alpha Global',
			'Gamma Paused TCP'
		]);

		// Sort: Highest latency (descending: Delta 420ms > Beta 120ms > Alpha 25ms, null Gamma last)
		await selectDropdownOption('Sort probes', 'Sort: Highest latency');
		expect(getRenderedRowNames()).toEqual([
			'Delta Degraded',
			'Beta Prod Down',
			'Alpha Global',
			'Gamma Paused TCP'
		]);

		// Reset sort to Name
		await selectDropdownOption('Sort probes', 'Sort: Name');

		// KPI quick filter: DOWN -> toggle on & toggle off
		const kpiDown = screen.getByTestId('kpi-down');
		await fireEvent.click(kpiDown);
		expect(kpiDown).toHaveAttribute('aria-pressed', 'true');
		expect(getRenderedRowNames()).toEqual(['Beta Prod Down']);
		expect(screen.getByTestId('clear-probe-filters')).toBeTruthy();

		await fireEvent.click(kpiDown);
		expect(kpiDown).toHaveAttribute('aria-pressed', 'false');
		expect(getRenderedRowNames()).toHaveLength(4);
		expect(screen.queryByTestId('clear-probe-filters')).toBeNull();

		// KPI quick filter: TLS EXPIRING -> matches Beta (5d) & Delta (14d)
		const kpiTls = screen.getByTestId('kpi-tls-expiring');
		await fireEvent.click(kpiTls);
		expect(kpiTls).toHaveAttribute('aria-pressed', 'true');
		expect(getRenderedRowNames()).toEqual(['Beta Prod Down', 'Delta Degraded']);

		// Clear filters button resets everything
		await fireEvent.click(screen.getByTestId('clear-probe-filters'));
		expect(kpiTls).toHaveAttribute('aria-pressed', 'false');
		expect(getRenderedRowNames()).toHaveLength(4);
		expect(screen.queryByTestId('clear-probe-filters')).toBeNull();

		// Status filter: Paused
		await selectDropdownOption('Filter by probe status', 'Paused');
		expect(getRenderedRowNames()).toEqual(['Gamma Paused TCP']);
		await fireEvent.click(screen.getByTestId('clear-probe-filters'));

		// Scope filter: Global vs specific server
		await selectDropdownOption('Filter by scope', 'Global');
		expect(getRenderedRowNames()).toEqual(['Alpha Global']);

		await selectDropdownOption('Filter by scope', 'prod-web-01');
		expect(getRenderedRowNames()).toEqual(['Beta Prod Down', 'Delta Degraded']);

		// TOTAL PROBES KPI clears status/quick filters, Clear filters clears scope too
		await fireEvent.click(screen.getByTestId('clear-probe-filters'));
		expect(getRenderedRowNames()).toHaveLength(4);
		expect(screen.queryByTestId('clear-probe-filters')).toBeNull();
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

		await fireEvent.click(screen.getByRole('button', { name: 'Actions for Edge API' }));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteProbe).toHaveBeenCalledWith(1));
	});
});
