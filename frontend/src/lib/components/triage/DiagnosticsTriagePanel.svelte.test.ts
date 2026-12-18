import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { ApiError } from '$lib/api/client';
import {
	listServerTriageRuns,
	listTriageChecks,
	runServerTriage
} from '$lib/triage/client';
import type { TriageCheckDescriptor, TriageRun } from '$lib/triage/types';
import { formatLocalTime, formatUtcTime } from '$lib/utils/datetime';
import DiagnosticsTriagePanel from './DiagnosticsTriagePanel.svelte';

vi.mock('$lib/triage/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/triage/client')>();
	return {
		...actual,
		listTriageChecks: vi.fn(),
		listServerTriageRuns: vi.fn(),
		runServerTriage: vi.fn()
	};
});

const SAMPLE_CHECKS: TriageCheckDescriptor[] = [
	{
		id: 'dmesg',
		label: 'Kernel Errors',
		description: 'Inspect kernel ring buffer errors.'
	},
	{
		id: 'bruteforce',
		label: 'Bruteforce & Connections',
		description: 'Inspect SSH authentication bursts.'
	},
	{
		id: 'failed_services',
		label: 'Failed Services',
		description: 'Inspect failed systemd units.'
	}
];

const SAMPLE_RUNS: TriageRun[] = [
	{
		id: 101,
		serverId: 42,
		serverName: 'baremetal-01',
		triggerSource: 'manual',
		overallStatus: 'warning',
		windowHours: 24,
		checksRequested: ['dmesg', 'bruteforce', 'failed_services'],
		summaryText: '1 warning: dmesg restricted; 1 failed service',
		startedAt: '2026-12-10T10:00:00Z',
		completedAt: '2026-12-10T10:00:02Z',
		durationMs: 1850,
		results: [
			{
				checkId: 'dmesg',
				label: 'Kernel Errors',
				status: 'restricted',
				summary: 'dmesg requires elevated kernel log access.',
				hint: 'Grant CAP_SYSLOG or add the SSH user to the adm/systemd-journal group.',
				findingsCount: 0,
				windowHours: 24,
				durationMs: 320
			},
			{
				checkId: 'bruteforce',
				label: 'Bruteforce & Connections',
				status: 'clean',
				summary: 'No SSH brute-force spikes detected.',
				findingsCount: 0,
				windowHours: 24,
				durationMs: 740
			},
			{
				checkId: 'failed_services',
				label: 'Failed Services',
				status: 'warning',
				summary: '1 failed systemd unit detected.',
				details: { units: ['certbot.service'] },
				findingsCount: 1,
				windowHours: 24,
				durationMs: 790
			}
		]
	},
	{
		id: 100,
		serverId: 42,
		serverName: 'baremetal-01',
		triggerSource: 'scheduled',
		overallStatus: 'critical',
		windowHours: 72,
		checksRequested: ['dmesg'],
		summaryText: 'OOM killer invoked for worker process',
		startedAt: '2026-12-09T08:00:00Z',
		completedAt: '2026-12-09T08:00:01Z',
		durationMs: 1120,
		results: [
			{
				checkId: 'dmesg',
				label: 'Kernel Errors',
				status: 'critical',
				summary: 'Out of memory: Killed process 4412 (node).',
				findingsCount: 2,
				windowHours: 72,
				durationMs: 1120
			}
		]
	}
];

beforeEach(() => {
	vi.mocked(listTriageChecks).mockReset().mockResolvedValue(SAMPLE_CHECKS);
	vi.mocked(listServerTriageRuns).mockReset().mockResolvedValue({
		items: SAMPLE_RUNS,
		total: 2,
		limit: 20,
		offset: 0
	});
	vi.mocked(runServerTriage).mockReset();
});

describe('DiagnosticsTriagePanel', () => {
	it('loads checks and history, shows restricted Hint callout, and formats local + UTC timestamps', async () => {
		render(DiagnosticsTriagePanel, { props: { serverId: 42, canRun: true } });

		await waitFor(() => expect(screen.getByTestId('triage-run-item-101')).toBeTruthy());

		// Latest run auto-selected
		const detail = screen.getByTestId('triage-run-detail');
		expect(detail).toHaveTextContent('Run #101');
		expect(within(detail).getByTestId('triage-check-hint')).toHaveTextContent(
			'Grant CAP_SYSLOG or add the SSH user to the adm/systemd-journal group.'
		);
		expect(within(detail).getByTestId('triage-check-result-failed_services')).toHaveTextContent(
			'certbot.service'
		);

		// Local time + UTC tooltip
		const expectedLocal = formatLocalTime('2026-12-10T10:00:02Z')!;
		const expectedUtc = formatUtcTime('2026-12-10T10:00:02Z')!;
		const runItem = screen.getByTestId('triage-run-item-101');
		const timeEl = runItem.querySelector('time')!;
		expect(timeEl).toHaveTextContent(expectedLocal);
		expect(timeEl.getAttribute('title')).toBe(expectedUtc);

		// Select older critical run #100
		await fireEvent.click(screen.getByTestId('triage-run-item-100'));
		expect(screen.getByTestId('triage-run-detail')).toHaveTextContent('Run #100');
		expect(screen.getByTestId('triage-run-detail')).toHaveTextContent(
			'Out of memory: Killed process 4412 (node).'
		);
	});

	it('allows toggling checks, selecting time window, and running triage now', async () => {
		const newRun: TriageRun = {
			id: 102,
			serverId: 42,
			serverName: 'baremetal-01',
			triggerSource: 'manual',
			overallStatus: 'clean',
			windowHours: 168,
			checksRequested: ['dmesg', 'failed_services'],
			summaryText: 'All selected checks clean',
			startedAt: '2026-12-10T12:00:00Z',
			completedAt: '2026-12-10T12:00:01Z',
			durationMs: 910,
			results: [
				{
					checkId: 'dmesg',
					label: 'Kernel Errors',
					status: 'clean',
					summary: 'No kernel errors in last 7d.',
					findingsCount: 0,
					windowHours: 168,
					durationMs: 420
				},
				{
					checkId: 'failed_services',
					label: 'Failed Services',
					status: 'clean',
					summary: 'All systemd units healthy.',
					findingsCount: 0,
					windowHours: 168,
					durationMs: 490
				}
			]
		};
		vi.mocked(runServerTriage).mockResolvedValueOnce(newRun);

		render(DiagnosticsTriagePanel, { props: { serverId: 42, canRun: true } });
		await waitFor(() => expect(screen.getByTestId('triage-run-item-101')).toBeTruthy());

		// Uncheck bruteforce
		await fireEvent.click(screen.getByLabelText(/Bruteforce & Connections/));

		// Select 7d window
		const windowGroup = screen.getByRole('group', { name: 'Triage time window' });
		await fireEvent.click(within(windowGroup).getByRole('button', { name: '7d' }));

		await fireEvent.click(screen.getByTestId('run-triage-now-btn'));

		await waitFor(() => {
			expect(vi.mocked(runServerTriage)).toHaveBeenCalledWith(42, {
				checks: ['dmesg', 'failed_services'],
				windowHours: 168
			});
		});

		expect(screen.getByTestId('triage-run-detail')).toHaveTextContent('Run #102');
		expect(screen.getByTestId('triage-run-detail')).toHaveTextContent('No kernel errors in last 7d.');
	});

	it('hides Run Triage Now when canRun is false and surfaces errors on run failure', async () => {
		const view = render(DiagnosticsTriagePanel, { props: { serverId: 42, canRun: false } });
		await waitFor(() => expect(screen.getByTestId('triage-run-item-101')).toBeTruthy());
		expect(screen.queryByTestId('run-triage-now-btn')).toBeNull();
		view.unmount();

		vi.mocked(runServerTriage).mockRejectedValueOnce(
			new ApiError(504, 'ssh_timeout', 'SSH triage command timed out')
		);
		render(DiagnosticsTriagePanel, { props: { serverId: 42, canRun: true } });
		await waitFor(() => expect(screen.getByTestId('run-triage-now-btn')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('run-triage-now-btn'));
		await waitFor(() => {
			expect(screen.getByTestId('triage-run-error')).toHaveTextContent('SSH triage command timed out.');
		});
	});

	it('sends background: true on refreshSignal increments', async () => {
		const view = render(DiagnosticsTriagePanel, {
			props: { serverId: 42, canRun: true, refreshSignal: 0 }
		});
		await waitFor(() => expect(vi.mocked(listServerTriageRuns)).toHaveBeenCalledTimes(1));
		expect(vi.mocked(listServerTriageRuns).mock.calls[0]?.[3]).toEqual(
			expect.objectContaining({ signal: expect.any(AbortSignal), background: false })
		);

		await view.rerender({ serverId: 42, canRun: true, refreshSignal: 1 });
		await waitFor(() => expect(vi.mocked(listServerTriageRuns)).toHaveBeenCalledTimes(2));
		expect(vi.mocked(listServerTriageRuns).mock.calls[1]?.[3]).toEqual(
			expect.objectContaining({ signal: expect.any(AbortSignal), background: true })
		);
	});

	it('renders structured tables for failed_services, bruteforce, and dmesg with collapsed raw JSON', async () => {
		const structuredRun: TriageRun = {
			id: 202,
			serverId: 42,
			serverName: 'baremetal-01',
			triggerSource: 'manual',
			overallStatus: 'warning',
			windowHours: 24,
			checksRequested: ['failed_services', 'bruteforce', 'dmesg'],
			summaryText: 'Structured findings',
			startedAt: '2026-12-18T02:00:00Z',
			completedAt: '2026-12-18T02:00:02Z',
			durationMs: 1200,
			results: [
				{
					checkId: 'failed_services',
					label: 'Failed Services',
					status: 'warning',
					summary: '1 failed systemd unit(s) detected',
					details: {
						supported: true,
						failedCount: 1,
						units: [
							{
								unit: 'nginx.service',
								load: 'loaded',
								active: 'failed',
								sub: 'failed',
								description: 'A high performance web server'
							}
						]
					},
					findingsCount: 1,
					windowHours: 24,
					durationMs: 300
				},
				{
					checkId: 'bruteforce',
					label: 'SSH Brute-Force & Connection Floods',
					status: 'warning',
					summary: '12 failed SSH attempts',
					details: {
						authLog: {
							source: 'journalctl',
							failedAttempts: 12,
							uniqueIPs: 1,
							topSourceIPs: [{ ip: '203.0.113.5', count: 12 }]
						},
						connections: {
							synRecvCount: 0,
							maxConnectionsPerIP: 2,
							topRemoteIPs: []
						},
						fail2ban: { available: false }
					},
					findingsCount: 12,
					windowHours: 24,
					durationMs: 450
				},
				{
					checkId: 'dmesg',
					label: 'Kernel Errors',
					status: 'warning',
					summary: '1 kernel error',
					details: {
						source: 'journalctl -k',
						matchedLines: 1,
						criticalMatches: 0,
						sampleLines: ['[123.45] nvme0n1: I/O tag timeout']
					},
					findingsCount: 1,
					windowHours: 24,
					durationMs: 450
				}
			]
		};
		vi.mocked(listServerTriageRuns).mockResolvedValueOnce({
			items: [structuredRun],
			total: 1,
			limit: 20,
			offset: 0
		});

		render(DiagnosticsTriagePanel, { props: { serverId: 42, canRun: true } });
		await waitFor(() => expect(screen.getByTestId('triage-table-failed-services')).toBeTruthy());

		expect(screen.getByTestId('triage-table-failed-services')).toHaveTextContent('nginx.service');
		expect(screen.getByTestId('triage-summary-bruteforce')).toHaveTextContent('12');
		expect(screen.getByTestId('triage-table-bruteforce-auth')).toHaveTextContent('203.0.113.5');
		expect(screen.getByTestId('triage-list-dmesg')).toHaveTextContent('nvme0n1: I/O tag timeout');

		const rawDetails = screen.getAllByTestId('triage-raw-json');
		expect(rawDetails.length).toBe(3);
		for (const el of rawDetails) {
			expect((el as HTMLDetailsElement).open).toBe(false);
		}
		await fireEvent.click(rawDetails[0].querySelector('summary')!);
		expect((rawDetails[0] as HTMLDetailsElement).open).toBe(true);
	});
});
