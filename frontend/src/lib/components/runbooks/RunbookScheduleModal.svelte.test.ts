import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { getFleetOverview, listGroups, listServers, listTags } from '$lib/api/client';
import { createRunbookSchedule, previewRunbookSchedule } from '$lib/runbooks/client';
import type { Runbook } from '$lib/runbooks/types';
import RunbookScheduleModal from './RunbookScheduleModal.svelte';

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn(),
		listTags: vi.fn(),
		listServers: vi.fn(),
		getFleetOverview: vi.fn()
	};
});

vi.mock('$lib/runbooks/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runbooks/client')>();
	return {
		...actual,
		previewRunbookSchedule: vi.fn(),
		createRunbookSchedule: vi.fn(),
		updateRunbookSchedule: vi.fn()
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

beforeEach(() => {
	vi.mocked(getFleetOverview).mockReset();
	vi.mocked(listGroups)
		.mockReset()
		.mockResolvedValue([{ id: 3, name: 'web-tier', description: null, createdAt: '', updatedAt: '' }]);
	vi.mocked(listTags).mockReset().mockRejectedValue(new Error('tags unavailable'));
	vi.mocked(listServers)
		.mockReset()
		.mockResolvedValue([
			{ id: 11, name: 'srv-alpha' } as never,
			{ id: 12, name: 'srv-beta' } as never
		]);
	vi.mocked(previewRunbookSchedule).mockReset().mockResolvedValue({
		timezone: 'UTC',
		nextRuns: [{ utc: '2026-12-21T02:00:00Z', local: '2026-12-21T02:00:00Z' }],
		effectiveTargetCount: 1,
		effectiveTargets: ['srv-alpha']
	});
	vi.mocked(createRunbookSchedule).mockReset();
});

describe('RunbookScheduleModal (HIGH-14)', () => {
	it('loads servers via listServers() with Promise.allSettled and never calls getFleetOverview({ pageSize: 200 })', async () => {
		render(RunbookScheduleModal, {
			props: {
				open: true,
				runbooks: [SAMPLE_RUNBOOK],
				onClose: vi.fn(),
				onSaved: vi.fn()
			}
		});

		await waitFor(() => {
			expect(vi.mocked(listServers)).toHaveBeenCalledTimes(1);
			expect(vi.mocked(listGroups)).toHaveBeenCalledTimes(1);
		});
		expect(vi.mocked(getFleetOverview)).not.toHaveBeenCalled();

		// Even though listTags() rejected, server and group dropdowns remain populated.
		await fireEvent.click(screen.getByLabelText(/Override target scope for this schedule/i));
		await fireEvent.click(screen.getByLabelText(/Override Scope/i));
		await fireEvent.click(screen.getByRole('option', { name: 'Single server' }));
		await fireEvent.click(screen.getByLabelText(/^Server$/i));
		expect(await screen.findByRole('option', { name: 'srv-alpha' })).toBeTruthy();
		expect(screen.getByRole('option', { name: 'srv-beta' })).toBeTruthy();
	});
});
