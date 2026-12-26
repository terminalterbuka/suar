import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { goto } from '$app/navigation';
import type { InAppNotification } from '$lib/api/notifications';
import { createNotificationsStore } from '$lib/stores/notifications.svelte';
import { ALERT_SOUND_STORAGE_KEY } from '$lib/notifications/alertSound';
import NotificationBell from './NotificationBell.svelte';

vi.mock('$app/navigation', () => ({
	goto: vi.fn()
}));

class FakeAudioContext {
	static initialState: AudioContextState = 'running';
	static starts = 0;
	state: AudioContextState;
	currentTime = 0;
	destination = {} as AudioDestinationNode;
	constructor() {
		this.state = FakeAudioContext.initialState;
	}
	async resume() {
		this.state = 'running';
	}
	async close() {
		this.state = 'closed';
	}
	createOscillator() {
		return {
			type: 'sine',
			frequency: { setValueAtTime: vi.fn() },
			connect: vi.fn(),
			start: () => {
				FakeAudioContext.starts += 1;
			},
			stop: vi.fn()
		};
	}
	createGain() {
		return {
			gain: { setValueAtTime: vi.fn(), exponentialRampToValueAtTime: vi.fn() },
			connect: vi.fn()
		};
	}
}

class FakeNotification {
	static permission: NotificationPermission = 'default';
	static requestPermission = vi.fn(async () => {
		FakeNotification.permission = 'granted';
		return 'granted' as NotificationPermission;
	});
}

function makeItem(id: number, overrides: Partial<InAppNotification> = {}): InAppNotification {
	return {
		id,
		kind: 'alert.firing',
		severity: 'critical',
		title: `CPU high on srv-${id}`,
		body: 'CPU at 96%',
		linkPath: `/servers/${id}?tab=telemetry`,
		createdAt: new Date().toISOString(),
		...overrides
	};
}

describe('NotificationBell', () => {
	const origNotif = globalThis.Notification;
	const origAudio = (window as unknown as { AudioContext?: unknown }).AudioContext;

	beforeEach(() => {
		localStorage.clear();
		vi.mocked(goto).mockReset();
		Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true });
		FakeNotification.permission = 'default';
		FakeNotification.requestPermission.mockClear();
		FakeAudioContext.initialState = 'running';
		FakeAudioContext.starts = 0;
		globalThis.Notification = FakeNotification as unknown as typeof Notification;
		(window as unknown as { AudioContext: unknown }).AudioContext = FakeAudioContext;
	});

	afterEach(() => {
		globalThis.Notification = origNotif;
		(window as unknown as { AudioContext?: unknown }).AudioContext = origAudio;
	});

	it('hides badge when unreadCount is 0 and shows empty state in non-dialog popover', async () => {
		const store = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false })
		});
		store.start();
		await Promise.resolve();

		render(NotificationBell, { props: { store } });
		expect(screen.queryByTestId('notification-unread-badge')).toBeNull();

		await fireEvent.click(screen.getByTestId('notification-bell-trigger'));
		const popover = screen.getByTestId('notification-popover');
		expect(popover.getAttribute('role')).toBe('region');
		expect(screen.getByTestId('notification-empty-state')).toHaveTextContent(
			'All quiet — no recent alerts.'
		);

		// Escape closes popover.
		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(screen.queryByTestId('notification-popover')).toBeNull();

		store.stop();
	});

	it('renders unread badge, navigates on item click, and shows inline alert on mark-all error', async () => {
		const markReadFn = vi
			.fn()
			.mockRejectedValueOnce(new Error('Service unavailable'))
			.mockResolvedValue({ lastReadId: 5, unreadCount: 0 });
		const store = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({
				items: [makeItem(5)],
				unreadCount: 1,
				lastReadId: 0,
				hasMore: false
			}),
			markReadFn
		});
		store.start();
		await Promise.resolve();
		await Promise.resolve();

		render(NotificationBell, { props: { store } });
		expect(screen.getByTestId('notification-unread-badge')).toHaveTextContent('1');

		await fireEvent.click(screen.getByTestId('notification-bell-trigger'));
		await fireEvent.click(screen.getByTestId('notification-mark-all-read'));
		await Promise.resolve();
		expect(screen.getByTestId('notification-mark-read-error')).toHaveAttribute('role', 'alert');

		await fireEvent.click(screen.getByTestId('notification-item'));
		await Promise.resolve();
		expect(markReadFn).toHaveBeenCalledWith({ lastReadId: 5 });
		expect(goto).toHaveBeenCalledWith('/servers/5?tab=telemetry');

		store.stop();
	});

	it('displays accurate Desktop Notification permission matrix states', async () => {
		// 1. Insecure HTTP LAN context -> disabled + "Requires HTTPS or localhost"
		Object.defineProperty(window, 'isSecureContext', { configurable: true, value: false });
		const storeInsecure = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false })
		});
		storeInsecure.start();
		const { unmount } = render(NotificationBell, { props: { store: storeInsecure } });
		await fireEvent.click(screen.getByTestId('notification-bell-trigger'));
		expect(screen.getByTestId('desktop-notif-status')).toHaveTextContent('Requires HTTPS or localhost');
		expect(screen.getByTestId('desktop-notif-toggle')).toBeDisabled();
		unmount();
		storeInsecure.stop();

		// 2. Denied permission -> disabled + "Blocked in browser site settings"
		Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true });
		FakeNotification.permission = 'denied';
		const storeDenied = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false })
		});
		storeDenied.start();
		const r2 = render(NotificationBell, { props: { store: storeDenied } });
		await fireEvent.click(screen.getByTestId('notification-bell-trigger'));
		expect(screen.getByTestId('desktop-notif-status')).toHaveTextContent('Blocked in browser site settings');
		expect(screen.getByTestId('desktop-notif-toggle')).toBeDisabled();
		r2.unmount();
		storeDenied.stop();

		// 3. Default permission -> clicking calls requestPermission() -> granted
		FakeNotification.permission = 'default';
		const storeDefault = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false })
		});
		storeDefault.start();
		const r3 = render(NotificationBell, { props: { store: storeDefault } });
		await fireEvent.click(screen.getByTestId('notification-bell-trigger'));
		expect(screen.getByTestId('desktop-notif-status')).toHaveTextContent('Show OS alerts when tab is hidden');
		await fireEvent.click(screen.getByTestId('desktop-notif-toggle'));
		await Promise.resolve();
		expect(FakeNotification.requestPermission).toHaveBeenCalledTimes(1);
		expect(screen.getByTestId('desktop-notif-status')).toHaveTextContent('Active for critical & firing alerts');
		r3.unmount();
		storeDefault.stop();
	});

	it('handles alert sound toggle, Test button, and suspended arm badge', async () => {
		localStorage.setItem(ALERT_SOUND_STORAGE_KEY, 'true');
		FakeAudioContext.initialState = 'suspended';

		const store = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false })
		});
		store.start();
		render(NotificationBell, { props: { store } });
		await fireEvent.click(screen.getByTestId('notification-bell-trigger'));

		// Suspended state shows "Click anywhere to arm".
		const armBadge = screen.getByTestId('sound-arm-badge');
		expect(armBadge).toHaveTextContent('Click anywhere to arm');

		await fireEvent.click(armBadge);
		await Promise.resolve();
		await Promise.resolve();

		// Armed state shows Test button.
		const testBtn = screen.getByTestId('sound-test-button');
		await fireEvent.click(testBtn);
		expect(FakeAudioContext.starts).toBe(1);

		store.stop();
	});
});
