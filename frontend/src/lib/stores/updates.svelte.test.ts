import { describe, expect, it, vi } from 'vitest';
import {
	isSafeGitHubReleaseUrl,
	type ReleaseNotesResponse,
	type UpdateStatusResponse
} from '$lib/api/updates';
import { createUpdatesStore } from './updates.svelte';

const sampleNotes: ReleaseNotesResponse = {
	currentVersion: '2.8.1',
	lastSeenVersion: '2.8.0',
	hasUnseen: true,
	current: {
		version: '2.8.1',
		date: '2026-12-25',
		title: 'Hardening',
		highlights: [{ category: 'Security', text: 'Hardened RBAC' }]
	},
	releases: [
		{
			version: '2.8.1',
			date: '2026-12-25',
			title: 'Hardening',
			highlights: [{ category: 'Security', text: 'Hardened RBAC' }]
		}
	]
};

const sampleStatus: UpdateStatusResponse = {
	enabled: true,
	status: 'update_available',
	currentVersion: '2.8.1',
	latestVersion: '2.9.0',
	releaseUrl: 'https://github.com/terminalterbuka/suar/releases/tag/v2.9.0',
	publishedAt: '2026-12-26T00:00:00Z',
	updateAvailable: true
};

describe('isSafeGitHubReleaseUrl', () => {
	it('accepts only https://github.com/ URLs and rejects unsafe schemes or other hosts', () => {
		expect(
			isSafeGitHubReleaseUrl('https://github.com/terminalterbuka/suar/releases/tag/v2.9.0')
		).toBe(true);
		expect(isSafeGitHubReleaseUrl('javascript:alert(1)')).toBe(false);
		expect(isSafeGitHubReleaseUrl('http://github.com/terminalterbuka/suar')).toBe(false);
		expect(isSafeGitHubReleaseUrl('https://evil.example.com/github.com')).toBe(false);
		expect(isSafeGitHubReleaseUrl('https://github.com.evil.com/releases')).toBe(false);
		expect(isSafeGitHubReleaseUrl('')).toBe(false);
		expect(isSafeGitHubReleaseUrl(null)).toBe(false);
	});
});

describe('updatesStore', () => {
	it('loads release notes AND update status for admin users', async () => {
		const getReleaseNotesFn = vi.fn().mockResolvedValue(sampleNotes);
		const getUpdateStatusFn = vi.fn().mockResolvedValue(sampleStatus);
		const store = createUpdatesStore({ getReleaseNotesFn, getUpdateStatusFn });

		store.start({ userId: 1, role: 'admin' });
		// Idempotent start for same user+role does not re-fetch.
		store.start({ userId: 1, role: 'admin' });
		await Promise.resolve();
		await Promise.resolve();

		expect(getReleaseNotesFn).toHaveBeenCalledTimes(1);
		expect(getUpdateStatusFn).toHaveBeenCalledTimes(1);
		expect(store.currentVersion).toBe('2.8.1');
		expect(store.hasUnseen).toBe(true);
		expect(store.hasAvailableUpdate).toBe(true);
		expect(store.safeReleaseUrl).toBe(sampleStatus.releaseUrl);

		store.stop();
	});

	it('never calls getUpdateStatus for operator or viewer roles', async () => {
		const getReleaseNotesFn = vi.fn().mockResolvedValue(sampleNotes);
		const getUpdateStatusFn = vi.fn().mockResolvedValue(sampleStatus);
		const store = createUpdatesStore({ getReleaseNotesFn, getUpdateStatusFn });

		store.start({ userId: 2, role: 'operator' });
		await Promise.resolve();
		expect(getReleaseNotesFn).toHaveBeenCalledTimes(1);
		expect(getUpdateStatusFn).toHaveBeenCalledTimes(0);
		expect(store.updateStatus).toBeNull();

		store.start({ userId: 3, role: 'viewer' });
		await Promise.resolve();
		expect(getReleaseNotesFn).toHaveBeenCalledTimes(2);
		expect(getUpdateStatusFn).toHaveBeenCalledTimes(0);

		// refreshUpdateStatus is also a no-op for non-admins.
		await store.refreshUpdateStatus();
		expect(getUpdateStatusFn).toHaveBeenCalledTimes(0);

		store.stop();
	});

	it('acknowledges unseen release notes on closeModal() once and skips ack when already seen', async () => {
		const getReleaseNotesFn = vi.fn().mockResolvedValue(sampleNotes);
		const ackReleaseNotesFn = vi
			.fn()
			.mockResolvedValue({ lastSeenVersion: '2.8.1', hasUnseen: false });
		const store = createUpdatesStore({ getReleaseNotesFn, ackReleaseNotesFn });

		store.start({ userId: 1, role: 'viewer' });
		await Promise.resolve();
		expect(store.hasUnseen).toBe(true);

		store.openModal();
		expect(store.modalOpen).toBe(true);

		store.closeModal();
		expect(store.modalOpen).toBe(false);
		expect(store.hasUnseen).toBe(false);
		await Promise.resolve();
		expect(ackReleaseNotesFn).toHaveBeenCalledTimes(1);

		// Opening and closing again when hasUnseen === false does not call ack again.
		store.openModal();
		store.closeModal();
		await Promise.resolve();
		expect(ackReleaseNotesFn).toHaveBeenCalledTimes(1);

		store.stop();
	});

	it('captures statusError on refresh failure and resets all state cleanly on stop()', async () => {
		const getReleaseNotesFn = vi.fn().mockRejectedValue(new Error('offline'));
		const getUpdateStatusFn = vi.fn().mockRejectedValue(new Error('Network down'));
		const store = createUpdatesStore({ getReleaseNotesFn, getUpdateStatusFn });

		store.start({ userId: 1, role: 'admin' });
		await Promise.resolve();
		await Promise.resolve();

		expect(store.statusError).toBe('Network down');
		expect(store.loadingNotes).toBe(false);
		expect(store.loadingStatus).toBe(false);

		getUpdateStatusFn.mockResolvedValueOnce({
			enabled: true,
			status: 'up_to_date',
			currentVersion: '2.8.1',
			latestVersion: '2.8.1',
			updateAvailable: false
		});
		await store.refreshUpdateStatus();
		expect(store.statusError).toBeNull();
		expect(store.updateStatus?.status).toBe('up_to_date');

		store.openModal();
		store.stop();
		expect(store.modalOpen).toBe(false);
		expect(store.releaseNotes).toBeNull();
		expect(store.updateStatus).toBeNull();
		expect(store.startedForKey).toBeNull();
	});
});
