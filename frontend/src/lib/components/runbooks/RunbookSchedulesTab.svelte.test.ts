import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import {
	createRunbookSchedule,
	listRunbookSchedules,
	previewRunbookSchedule,
	runNowRunbookSchedule
} from '$lib/runbooks/client';
import { getFleetOverview, listGroups, listServers, listTags } from '$lib/api/client';
import type { Runbook, RunbookSchedule } from '$lib/runbooks/types';
import RunbookSchedulesTab from './RunbookSchedulesTab.svelte';

vi.mock('$lib/runbooks/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runbooks/client')>();
	return {
		...actual,
		listRunbookSchedules: vi.fn(),
		createRunbookSchedule: vi.fn(),
		updateRunbookSchedule: vi.fn(),
		deleteRunbookSchedule: vi.fn(),
		previewRunbookSchedule: vi.fn(),
		runNowRunbookSchedule: vi.fn()
	};
});

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn().mockResolvedValue([]),
		listTags: vi.fn().mockResolvedValue([]),
		listServers: vi.fn().mockResolvedValue([]),
		getFleetOverview: vi.fn().mockResolvedValue({ servers: [] })
	};
});

const SAMPLE_RUNBOOK: Runbook = {
	id: 10,
	name: 'Disk Cleanup',
	description: 'Clean tmp',
	script: 'echo ok',
	interpreter: 'sh',
	timeoutSeconds: 60,
	maxConcurrency: 5,
	defaultScopeType: 'all',
	defaultScopeId: null,
	parameters: [],
	createdBy: 1,
	updatedBy: 1,
	createdAt: '2026-12-20T00:00:00Z',
	updatedAt: '2026-12-20T00:00:00Z'
};

const SAMPLE_SCHEDULE: RunbookSchedule = {
	id: 1,
	name: 'Nightly Cleanup',
	runbookId: 10,
	runbookName: 'Disk Cleanup',
	enabled: true,
	scheduleType: 'recurring',
	cronExpr: '0 2 * * *',
	runAt: null,
	timezone: 'Asia/Jakarta',
	scopeMode: 'override',
	scopeType: 'all',
	scopeId: null,
	serverIds: [],
	parameterValues: {},
	overlapPolicy: 'skip',
	misfirePolicy: 'skip',
	timeoutSeconds: 60,
	nextRunAt: '2026-12-20T19:00:00Z',
	lastRunAt: '2026-12-19T19:00:00Z',
	lastStatus: 'skipped_overlap',
	createdBy: 1,
	updatedBy: 1,
	createdAt: '2026-12-01T00:00:00Z',
	updatedAt: '2026-12-19T19:00:00Z'
};

beforeEach(() => {
	vi.mocked(listRunbookSchedules).mockReset().mockResolvedValue({ items: [SAMPLE_SCHEDULE] });
	vi.mocked(previewRunbookSchedule).mockReset().mockResolvedValue({
		timezone: 'Asia/Jakarta',
		nextRuns: [{ utc: '2026-12-20T19:00:00Z', local: '2026-12-21T02:00:00+07:00' }],
		effectiveTargetCount: 2,
		effectiveTargets: ['web-01', 'web-02']
	});
	vi.mocked(createRunbookSchedule).mockReset().mockResolvedValue(SAMPLE_SCHEDULE);
	vi.mocked(runNowRunbookSchedule).mockReset();
	vi.mocked(listGroups).mockResolvedValue([]);
	vi.mocked(listTags).mockResolvedValue([]);
	vi.mocked(listServers).mockResolvedValue([]);
	vi.mocked(getFleetOverview).mockResolvedValue({ servers: [] } as never);
});

describe('RunbookSchedulesTab', () => {
	it('renders schedule list with skipped_overlap badge and enforces RBAC gating', async () => {
		const viewer = render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: false, canExecute: false }
		});
		await waitFor(() => expect(screen.getByTestId('schedule-row-1')).toBeTruthy());
		expect(screen.getByTestId('schedule-row-1')).toHaveTextContent('Skipped (overlap)');
		expect(screen.getByTestId('schedule-row-1')).toHaveTextContent('Override');
		expect(screen.queryByTestId('new-schedule-btn')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Run Nightly Cleanup now' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Edit Nightly Cleanup' })).toBeNull();
		viewer.unmount();

		render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: false, canExecute: true }
		});
		await waitFor(() => expect(screen.getByRole('button', { name: 'Run Nightly Cleanup now' })).toBeTruthy());
		expect(screen.queryByTestId('new-schedule-btn')).toBeNull();
	});

	it('opens builder modal with autocomplete=off and fetches live preview next runs', async () => {
		render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: true, canExecute: true }
		});
		await waitFor(() => expect(screen.getByTestId('new-schedule-btn')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('new-schedule-btn'));
		const modal = screen.getByTestId('runbook-schedule-modal');
		expect(modal.querySelector('form')?.getAttribute('autocomplete')).toBe('off');

		await waitFor(() => expect(vi.mocked(previewRunbookSchedule)).toHaveBeenCalled());
		expect(screen.getByTestId('schedule-preview-box')).toHaveTextContent('2026-12-21T02:00:00+07:00');
		expect(screen.getByTestId('schedule-effective-targets')).toHaveTextContent('2 servers');
		expect(screen.getByTestId('schedule-effective-targets')).toHaveTextContent('web-01, web-02');
	});

	it('defaults modal to inherit scope, switches to override, and submits override payload', async () => {
		vi.mocked(listGroups).mockResolvedValue([{ id: 7, name: 'prod-web', serverCount: 2 } as never]);
		render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: true, canExecute: true }
		});
		await waitFor(() => expect(screen.getByTestId('new-schedule-btn')).toBeTruthy());
		await fireEvent.click(screen.getByTestId('new-schedule-btn'));

		const inheritRadio = screen.getByLabelText(/Follow runbook default scope/i) as HTMLInputElement;
		expect(inheritRadio.checked).toBe(true);
		expect(screen.queryByLabelText(/Override Scope/i)).toBeNull();
		expect(screen.getByTestId('runbook-default-scope-summary')).toHaveTextContent('All servers');

		// Switch to override and select Group scope
		await fireEvent.click(screen.getByLabelText(/Override target scope for this schedule/i));
		expect(screen.getByLabelText(/Override Scope/i)).toBeTruthy();

		await fireEvent.input(screen.getByLabelText(/^Name$/i), { target: { value: 'Prod Group Job' } });
		await fireEvent.click(screen.getByLabelText(/Override Scope/i));
		await fireEvent.click(screen.getByRole('option', { name: 'Group' }));
		await fireEvent.click(screen.getByLabelText(/^Group$/i));
		await fireEvent.click(screen.getByRole('option', { name: 'prod-web' }));

		await fireEvent.click(screen.getByRole('button', { name: /Create Schedule/i }));
		await waitFor(() => expect(vi.mocked(createRunbookSchedule)).toHaveBeenCalled());
		const submitted = vi.mocked(createRunbookSchedule).mock.calls[0]?.[0];
		expect(submitted?.scopeMode).toBe('override');
		expect(submitted?.scopeType).toBe('group');
		expect(submitted?.scopeId).toBe(7);
	});

	it('displays Default badge for inherit schedules alongside Override badge', async () => {
		vi.mocked(listRunbookSchedules).mockResolvedValueOnce({
			items: [
				SAMPLE_SCHEDULE,
				{ ...SAMPLE_SCHEDULE, id: 2, name: 'Inherited Job', scopeMode: 'inherit' }
			]
		});
		render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: false, canExecute: false }
		});
		await waitFor(() => expect(screen.getByTestId('schedule-row-2')).toBeTruthy());
		expect(screen.getByTestId('schedule-row-1')).toHaveTextContent('Override');
		expect(screen.getByTestId('schedule-row-2')).toHaveTextContent('Default');
	});

	it('skips 15s polling when document is hidden, refreshes on visibilitychange, and cleans up on unmount', async () => {
		vi.useFakeTimers();
		vi.mocked(listRunbookSchedules).mockResolvedValue({ items: [SAMPLE_SCHEDULE] });
		let hidden = false;
		Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });

		const { unmount } = render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: true, canExecute: true }
		});
		await vi.waitFor(() => expect(listRunbookSchedules).toHaveBeenCalledTimes(1));

		hidden = true;
		await vi.advanceTimersByTimeAsync(30_000);
		expect(listRunbookSchedules).toHaveBeenCalledTimes(1);

		hidden = false;
		document.dispatchEvent(new Event('visibilitychange'));
		await vi.waitFor(() => expect(listRunbookSchedules).toHaveBeenCalledTimes(2));

		unmount();
		await vi.advanceTimersByTimeAsync(30_000);
		expect(listRunbookSchedules).toHaveBeenCalledTimes(2);
		vi.useRealTimers();
	});

	it('renders pending approval banner with review link when Run Now returns 202 pending_approval', async () => {
		vi.mocked(runNowRunbookSchedule).mockResolvedValueOnce({
			status: 'pending_approval',
			approval: {
				id: 77,
				kind: 'runbook_exec',
				status: 'pending',
				target_server_ids: [1],
				capabilities: ['runbook'],
				reason: 'Runbook requires approval',
				payload_summary: {},
				payload_digest: 'abc',
				requested_duration_minutes: 0,
				pending_expires_at: '2027-01-03T00:00:00Z',
				created_at: '2027-01-02T00:00:00Z',
				updated_at: '2027-01-02T00:00:00Z'
			}
		});
		const onRunTriggered = vi.fn();
		render(RunbookSchedulesTab, {
			props: { runbooks: [SAMPLE_RUNBOOK], canManage: true, canExecute: true, onRunTriggered }
		});
		await waitFor(() => expect(screen.getByTestId('schedule-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Run Nightly Cleanup now' }));

		const banner = await screen.findByTestId('schedule-pending-approval-banner');
		expect(banner).toHaveTextContent('Request #77');
		const link = banner.querySelector('a');
		expect(link?.getAttribute('href')).toBe('/security?tab=approvals&request=77');
		expect(onRunTriggered).not.toHaveBeenCalled();
	});
});
