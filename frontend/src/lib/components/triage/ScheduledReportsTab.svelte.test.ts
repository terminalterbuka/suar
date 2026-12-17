import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import type { AlertChannel } from '$lib/alerts/types';
import { listGroups, listServers, listTags } from '$lib/api/client';
import {
	createTriageSchedule,
	deleteTriageSchedule,
	listTriageChecks,
	listTriageSchedules,
	runTriageScheduleNow,
	updateTriageSchedule
} from '$lib/triage/client';
import type { TriageSchedule } from '$lib/triage/types';
import { formatLocalTime, formatUtcTime, getBrowserTimeZone } from '$lib/utils/datetime';
import ScheduledReportsTab from './ScheduledReportsTab.svelte';

vi.mock('$lib/triage/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/triage/client')>();
	return {
		...actual,
		listTriageChecks: vi.fn(),
		listTriageSchedules: vi.fn(),
		createTriageSchedule: vi.fn(),
		updateTriageSchedule: vi.fn(),
		deleteTriageSchedule: vi.fn(),
		runTriageScheduleNow: vi.fn()
	};
});

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn(),
		listTags: vi.fn(),
		listServers: vi.fn()
	};
});

const SAMPLE_CHANNELS: AlertChannel[] = [
	{
		id: 1,
		name: 'Ops Telegram',
		kind: 'telegram',
		enabled: true,
		targetHint: 'chat -1001234',
		hasSecret: true,
		customHeaderName: '',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-01T00:00:00Z'
	}
];

const SAMPLE_SCHEDULES: TriageSchedule[] = [
	{
		id: 5,
		name: 'Morning Fleet Audit',
		enabled: true,
		scopeType: 'all',
		scopeId: null,
		checks: ['dmesg', 'failed_services'],
		runTimes: ['08:00', '20:00'],
		timezone: 'Asia/Jakarta',
		windowHours: 24,
		deliveryMode: 'only_on_findings',
		channelIds: [1],
		lastRunAt: '2026-12-10T01:00:00Z',
		nextRunAt: '2026-12-10T13:00:00Z',
		lastStatus: 'warning',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-10T01:00:00Z'
	}
];

beforeEach(() => {
	vi.mocked(listTriageChecks).mockReset().mockResolvedValue([
		{ id: 'dmesg', label: 'Kernel Errors', description: 'Kernel logs' },
		{ id: 'bruteforce', label: 'Bruteforce & Connections', description: 'SSH auth checks' },
		{ id: 'failed_services', label: 'Failed Services', description: 'Systemd failures' }
	]);
	vi.mocked(listTriageSchedules).mockReset().mockResolvedValue(SAMPLE_SCHEDULES);
	vi.mocked(createTriageSchedule).mockReset();
	vi.mocked(updateTriageSchedule).mockReset();
	vi.mocked(deleteTriageSchedule).mockReset().mockResolvedValue(undefined);
	vi.mocked(runTriageScheduleNow).mockReset();
	vi.mocked(listGroups).mockReset().mockResolvedValue([
		{ id: 7, name: 'Production', description: null, createdAt: '', updatedAt: '' }
	]);
	vi.mocked(listTags).mockReset().mockResolvedValue([]);
	vi.mocked(listServers).mockReset().mockResolvedValue([]);
});

describe('ScheduledReportsTab', () => {
	it('renders schedule list with local/UTC timestamps, toggles enabled, and executes Run Now', async () => {
		const onNotice = vi.fn();
		vi.mocked(updateTriageSchedule).mockResolvedValueOnce({
			...SAMPLE_SCHEDULES[0],
			enabled: false
		});
		vi.mocked(runTriageScheduleNow).mockResolvedValueOnce({
			scheduleId: 5,
			overallStatus: 'clean',
			serverCount: 4,
			findingsCount: 0
		});

		render(ScheduledReportsTab, {
			props: {
				channels: SAMPLE_CHANNELS,
				canManageAlerts: true,
				onNotice
			}
		});

		await waitFor(() => expect(screen.getByTestId('schedule-row-5')).toBeTruthy());

		const row = screen.getByTestId('schedule-row-5');
		expect(row).toHaveTextContent('Morning Fleet Audit');
		expect(row).toHaveTextContent('08:00');
		expect(row).toHaveTextContent('20:00');
		expect(row).toHaveTextContent('Asia/Jakarta');
		expect(row).toHaveTextContent('Only on findings');
		expect(row).toHaveTextContent('Ops Telegram');

		const expectedLastLocal = formatLocalTime('2026-12-10T01:00:00Z')!;
		const expectedLastUtc = formatUtcTime('2026-12-10T01:00:00Z')!;
		expect(row).toHaveTextContent(expectedLastLocal);
		expect(row.querySelector(`time[title="${expectedLastUtc}"]`)).toBeTruthy();

		// Toggle enabled
		await fireEvent.click(within(row).getByRole('switch', { name: 'Toggle schedule Morning Fleet Audit' }));
		await waitFor(() => {
			expect(vi.mocked(updateTriageSchedule)).toHaveBeenCalledWith(
				5,
				expect.objectContaining({ enabled: false })
			);
		});
		expect(onNotice).toHaveBeenCalledWith('Disabled schedule "Morning Fleet Audit".');

		// Run Now
		await fireEvent.click(within(row).getByRole('button', { name: 'Run schedule Morning Fleet Audit now' }));
		await waitFor(() => {
			expect(vi.mocked(runTriageScheduleNow)).toHaveBeenCalledWith(5);
		});
		expect(onNotice).toHaveBeenCalledWith(
			'Executed schedule "Morning Fleet Audit" (Clean) across 4 servers.'
		);
	});

	it('creates a multi-time schedule defaulting timezone to getBrowserTimeZone() and validates HH:MM', async () => {
		const onNotice = vi.fn();
		const created: TriageSchedule = {
			id: 9,
			name: 'Nightly Prod Triage',
			enabled: true,
			scopeType: 'group',
			scopeId: 7,
			checks: ['dmesg', 'bruteforce', 'failed_services'],
			runTimes: ['07:30', '22:15'],
			timezone: getBrowserTimeZone(),
			windowHours: 72,
			deliveryMode: 'always',
			channelIds: [1],
			createdAt: '2026-12-10T12:00:00Z',
			updatedAt: '2026-12-10T12:00:00Z'
		};
		vi.mocked(createTriageSchedule).mockResolvedValueOnce(created);

		render(ScheduledReportsTab, {
			props: {
				channels: SAMPLE_CHANNELS,
				canManageAlerts: true,
				onNotice
			}
		});

		await waitFor(() => expect(screen.getByTestId('schedule-row-5')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Create schedule' }));
		const dialog = screen.getByRole('dialog');

		// Defaults timezone to browser timezone
		const tzSelect = within(dialog).getByRole('combobox', { name: 'Timezone' });
		expect(tzSelect).toHaveTextContent(getBrowserTimeZone());

		await fireEvent.input(within(dialog).getByLabelText('Schedule name'), {
			target: { value: 'Nightly Prod Triage' }
		});

		// Add second time slot, test invalid HH:MM validation first
		await fireEvent.click(within(dialog).getByTestId('add-run-time-btn'));
		await fireEvent.input(within(dialog).getByLabelText('Run time 1'), {
			target: { value: '25:99' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create schedule' }));
		expect(within(dialog).getByTestId('triage-schedule-modal-error')).toHaveTextContent(
			'Use 24-hour HH:MM format'
		);
		expect(vi.mocked(createTriageSchedule)).not.toHaveBeenCalled();

		// Fix run times
		await fireEvent.input(within(dialog).getByLabelText('Run time 1'), {
			target: { value: '07:30' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Run time 2'), {
			target: { value: '22:15' }
		});

		// Window 72h
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Lookback window' }));
		await fireEvent.click(screen.getByRole('option', { name: '72 hours (72h)' }));

		// Group scope
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Server group' }));
		await waitFor(() => expect(vi.mocked(listGroups)).toHaveBeenCalled());
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Server group' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Production' }));

		// Select channel
		await fireEvent.click(within(dialog).getByLabelText(/Ops Telegram/));

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create schedule' }));

		await waitFor(() => {
			expect(vi.mocked(createTriageSchedule)).toHaveBeenCalledWith({
				name: 'Nightly Prod Triage',
				enabled: true,
				scopeType: 'group',
				scopeId: 7,
				checks: ['dmesg', 'bruteforce', 'failed_services'],
				runTimes: ['07:30', '22:15'],
				timezone: getBrowserTimeZone(),
				windowHours: 72,
				deliveryMode: 'always',
				channelIds: [1]
			});
		});
		expect(onNotice).toHaveBeenCalledWith('Created scheduled report "Nightly Prod Triage".');
	});

	it('hides management actions when canManageAlerts is false and deletes schedule when allowed', async () => {
		const readonlyView = render(ScheduledReportsTab, {
			props: {
				channels: SAMPLE_CHANNELS,
				canManageAlerts: false
			}
		});
		await waitFor(() => expect(screen.getByTestId('schedule-row-5')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'Create schedule' })).toBeNull();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('button', { name: /Run schedule/i })).toBeNull();
		expect(screen.queryByTestId('schedule-actions-btn-5')).toBeNull();
		readonlyView.unmount();

		const onNotice = vi.fn();
		render(ScheduledReportsTab, {
			props: {
				channels: SAMPLE_CHANNELS,
				canManageAlerts: true,
				onNotice
			}
		});
		await waitFor(() => expect(screen.getByTestId('schedule-row-5')).toBeTruthy());

		const row = screen.getByTestId('schedule-row-5');
		await fireEvent.click(within(row).getByTestId('schedule-actions-btn-5'));
		await fireEvent.click(within(row).getByRole('menuitem', { name: 'Delete' }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

		await waitFor(() => expect(vi.mocked(deleteTriageSchedule)).toHaveBeenCalledWith(5));
		expect(onNotice).toHaveBeenCalledWith('Deleted schedule "Morning Fleet Audit".');
	});
});
