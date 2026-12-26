import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { ReleaseNotesResponse, UpdateStatusResponse } from '$lib/api/updates';
import { createUpdatesStore } from '$lib/stores/updates.svelte';
import SystemUpdatesCard from './SystemUpdatesCard.svelte';

const baseNotes: ReleaseNotesResponse = {
	currentVersion: '2.8.1',
	lastSeenVersion: '2.8.1',
	hasUnseen: false,
	releases: []
};

describe('SystemUpdatesCard', () => {
	it('hides update checker block completely for non-admin users while keeping What\'s new button', async () => {
		const store = createUpdatesStore({
			getReleaseNotesFn: vi.fn().mockResolvedValue(baseNotes)
		});
		store.start({ userId: 2, role: 'viewer' });
		await Promise.resolve();

		render(SystemUpdatesCard, { props: { isAdmin: false, store } });

		expect(screen.getByTestId('settings-installed-version')).toHaveTextContent('v2.8.1');
		expect(screen.queryByTestId('admin-update-status-block')).toBeNull();

		await fireEvent.click(screen.getByTestId('settings-whats-new-btn'));
		expect(store.modalOpen).toBe(true);

		store.stop();
	});

	it('renders all 4 admin update states: update_available, up_to_date, disabled, and error + Retry', async () => {
		// 1. update_available
		const statusAvail: UpdateStatusResponse = {
			enabled: true,
			status: 'update_available',
			currentVersion: '2.8.1',
			latestVersion: '2.9.0',
			releaseUrl: 'https://github.com/terminalterbuka/suar/releases/tag/v2.9.0',
			publishedAt: '2026-12-26T01:00:00Z',
			updateAvailable: true
		};
		const s1 = createUpdatesStore({
			getReleaseNotesFn: vi.fn().mockResolvedValue(baseNotes),
			getUpdateStatusFn: vi.fn().mockResolvedValue(statusAvail)
		});
		s1.start({ userId: 1, role: 'admin' });
		await Promise.resolve();
		await Promise.resolve();

		const r1 = render(SystemUpdatesCard, { props: { isAdmin: true, store: s1 } });
		expect(screen.getByTestId('update-status-available')).toHaveTextContent('v2.9.0 available');
		const link = screen.getByTestId('update-status-view-release');
		expect(link).toHaveAttribute('href', statusAvail.releaseUrl);
		expect(link).toHaveAttribute('target', '_blank');
		expect(link).toHaveAttribute('rel', 'noopener noreferrer');
		r1.unmount();
		s1.stop();

		// 2. up_to_date
		const s2 = createUpdatesStore({
			getReleaseNotesFn: vi.fn().mockResolvedValue(baseNotes),
			getUpdateStatusFn: vi.fn().mockResolvedValue({
				enabled: true,
				status: 'up_to_date',
				currentVersion: '2.8.1',
				latestVersion: '2.8.1',
				updateAvailable: false,
				checkedAt: '2026-12-26T02:00:00Z'
			})
		});
		s2.start({ userId: 1, role: 'admin' });
		await Promise.resolve();
		await Promise.resolve();

		const r2 = render(SystemUpdatesCard, { props: { isAdmin: true, store: s2 } });
		expect(screen.getByTestId('update-status-up-to-date')).toHaveTextContent(
			"You're running the latest release."
		);
		r2.unmount();
		s2.stop();

		// 3. disabled
		const s3 = createUpdatesStore({
			getReleaseNotesFn: vi.fn().mockResolvedValue(baseNotes),
			getUpdateStatusFn: vi.fn().mockResolvedValue({
				enabled: false,
				status: 'disabled',
				currentVersion: '2.8.1',
				updateAvailable: false
			})
		});
		s3.start({ userId: 1, role: 'admin' });
		await Promise.resolve();
		await Promise.resolve();

		const r3 = render(SystemUpdatesCard, { props: { isAdmin: true, store: s3 } });
		expect(screen.getByTestId('update-status-disabled')).toHaveTextContent('SUAR_UPDATE_CHECK=false');
		r3.unmount();
		s3.stop();

		// 4. error + Retry
		const getStatusMock = vi
			.fn()
			.mockResolvedValueOnce({
				enabled: true,
				status: 'error',
				currentVersion: '2.8.1',
				updateAvailable: false,
				error: 'unable to reach release endpoint'
			})
			.mockResolvedValueOnce({
				enabled: true,
				status: 'up_to_date',
				currentVersion: '2.8.1',
				latestVersion: '2.8.1',
				updateAvailable: false
			});
		const s4 = createUpdatesStore({
			getReleaseNotesFn: vi.fn().mockResolvedValue(baseNotes),
			getUpdateStatusFn: getStatusMock
		});
		s4.start({ userId: 1, role: 'admin' });
		await Promise.resolve();
		await Promise.resolve();

		render(SystemUpdatesCard, { props: { isAdmin: true, store: s4 } });
		const errBox = screen.getByTestId('update-status-error');
		expect(errBox).toHaveAttribute('role', 'alert');
		expect(errBox).toHaveTextContent('unable to reach release endpoint');

		await fireEvent.click(screen.getByTestId('update-status-retry'));
		await Promise.resolve();
		await Promise.resolve();
		expect(getStatusMock).toHaveBeenCalledTimes(2);
		expect(screen.getByTestId('update-status-up-to-date')).toBeTruthy();

		s4.stop();
	});
});
