import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import SessionIdleWarningModal from './SessionIdleWarningModal.svelte';
import { keepaliveSession } from '$lib/auth/sessions';

vi.mock('$lib/auth/sessions', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/auth/sessions')>();
	return {
		...actual,
		keepaliveSession: vi.fn()
	};
});

describe('SessionIdleWarningModal', () => {
	beforeEach(() => {
		vi.useFakeTimers();
		vi.setSystemTime(new Date('2026-12-15T10:00:00Z'));
		vi.mocked(keepaliveSession).mockReset();
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it('shows warning inside 2-minute window, extends on Stay signed in, and handles Sign out', async () => {
		const onSignOut = vi.fn();
		const onExpired = vi.fn();

		vi.mocked(keepaliveSession).mockResolvedValue({
			session_id: 1,
			last_activity_at: '2026-12-15T10:00:00Z',
			session_expires_at: '2026-12-15T12:00:00Z',
			idle_timeout_seconds: 600
		});

		render(SessionIdleWarningModal, {
			idleTimeoutSeconds: 600,
			initialLastActivityAt: '2026-12-15T09:51:30Z', // 90s remaining (<= 120s window)
			sessionExpiresAt: '2026-12-15T12:00:00Z',
			onSignOut,
			onExpired
		});

		expect(screen.getByTestId('session-idle-warning-modal')).toBeTruthy();
		expect(screen.getByTestId('session-idle-countdown')).toHaveTextContent('01:30');

		await fireEvent.click(screen.getByTestId('stay-signed-in-btn'));
		await waitFor(() => {
			expect(vi.mocked(keepaliveSession)).toHaveBeenCalledTimes(1);
		});
		expect(screen.queryByTestId('session-idle-warning-modal')).toBeNull();
		expect(onExpired).not.toHaveBeenCalled();

		// Advance 8m1s so idle warning opens again, then verify Sign out button.
		await vi.advanceTimersByTimeAsync(481_000);
		expect(screen.getByTestId('session-idle-warning-modal')).toBeTruthy();
		await fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
		expect(onSignOut).toHaveBeenCalledTimes(1);
	});

	it('invokes onExpired when countdown reaches zero', async () => {
		const onSignOut = vi.fn();
		const onExpired = vi.fn();

		render(SessionIdleWarningModal, {
			idleTimeoutSeconds: 300,
			initialLastActivityAt: '2026-12-15T09:55:05Z', // 5s left
			sessionExpiresAt: '2026-12-15T12:00:00Z',
			onSignOut,
			onExpired
		});

		expect(screen.getByTestId('session-idle-warning-modal')).toBeTruthy();
		await vi.advanceTimersByTimeAsync(6_000);
		expect(onExpired).toHaveBeenCalledTimes(1);
		expect(screen.queryByTestId('session-idle-warning-modal')).toBeNull();
	});

	it('silently refreshes session on real local activity instead of interrupting with warning', async () => {
		const onSignOut = vi.fn();
		const onExpired = vi.fn();

		vi.mocked(keepaliveSession).mockResolvedValue({
			session_id: 1,
			last_activity_at: '2026-12-15T10:00:01Z',
			session_expires_at: '2026-12-15T12:00:00Z',
			idle_timeout_seconds: 600
		});

		render(SessionIdleWarningModal, {
			idleTimeoutSeconds: 600,
			initialLastActivityAt: '2026-12-15T09:52:02Z', // 122s left -> silent until 2s later
			sessionExpiresAt: '2026-12-15T12:00:00Z',
			onSignOut,
			onExpired
		});

		expect(screen.queryByTestId('session-idle-warning-modal')).toBeNull();
		window.dispatchEvent(new KeyboardEvent('keydown', { key: 'j' }));

		await vi.advanceTimersByTimeAsync(3_000);
		await waitFor(() => {
			expect(vi.mocked(keepaliveSession)).toHaveBeenCalledTimes(1);
		});
		expect(screen.queryByTestId('session-idle-warning-modal')).toBeNull();
	});
});
