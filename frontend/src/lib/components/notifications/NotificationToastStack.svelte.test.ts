import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { tick } from 'svelte';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { goto } from '$app/navigation';
import type { InAppNotification } from '$lib/api/notifications';
import { createNotificationsStore } from '$lib/stores/notifications.svelte';
import NotificationToastStack from './NotificationToastStack.svelte';

vi.mock('$app/navigation', () => ({
	goto: vi.fn()
}));

class FakeEventSource {
	static latest: FakeEventSource | null = null;
	private listeners = new Map<string, Set<(ev: Event) => void>>();
	constructor() {
		FakeEventSource.latest = this;
	}
	addEventListener(type: string, cb: (ev: Event) => void) {
		let set = this.listeners.get(type);
		if (!set) {
			set = new Set();
			this.listeners.set(type, set);
		}
		set.add(cb);
	}
	emit(type: string, data: unknown) {
		const ev = new MessageEvent(type, { data: JSON.stringify(data) });
		for (const cb of this.listeners.get(type) ?? []) cb(ev);
	}
	close() {}
}

function makeNotif(id: number, overrides: Partial<InAppNotification> = {}): InAppNotification {
	return {
		id,
		kind: 'alert.firing',
		severity: 'critical',
		title: `Incident ${id}`,
		body: `Detail ${id}`,
		linkPath: `/servers/${id}?tab=telemetry`,
		createdAt: new Date().toISOString(),
		...overrides
	};
}

describe('NotificationToastStack', () => {
	const origES = globalThis.EventSource;

	beforeEach(() => {
		vi.useFakeTimers();
		vi.mocked(goto).mockReset();
		Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
		FakeEventSource.latest = null;
		globalThis.EventSource = FakeEventSource as unknown as typeof EventSource;
	});

	afterEach(() => {
		vi.useRealTimers();
		globalThis.EventSource = origES;
	});

	it('uses role="alert" for firing, role="status" for resolved, and pauses dismiss on hover', async () => {
		const store = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false })
		});
		store.start();
		await Promise.resolve();

		render(NotificationToastStack, { props: { store } });

		FakeEventSource.latest?.emit('notification', makeNotif(1));
		FakeEventSource.latest?.emit(
			'notification',
			makeNotif(2, { kind: 'alert.resolved', severity: 'resolved', title: 'Recovered 2' })
		);
		await tick();

		const toasts = screen.getAllByTestId('notification-toast');
		expect(toasts.length).toBe(2);
		expect(toasts[0]).toHaveAttribute('role', 'status');
		expect(toasts[1]).toHaveAttribute('role', 'alert');

		// Hover pauses dismissal of toast 1.
		vi.advanceTimersByTime(3000);
		await fireEvent.mouseEnter(toasts[1]);
		vi.advanceTimersByTime(10_000);
		await tick();
		// Toast 2 dismissed, toast 1 remains because hovered!
		expect(screen.getAllByTestId('notification-toast').length).toBe(1);

		// Mouse leave resumes remaining ~4s TTL.
		await fireEvent.mouseLeave(screen.getByTestId('notification-toast'));
		vi.advanceTimersByTime(4500);
		await tick();
		expect(screen.queryByTestId('notification-toast')).toBeNull();

		store.stop();
	});

	it('respects compact mode (max 1 toast) and supports click-to-navigate and manual dismiss', async () => {
		const markReadFn = vi.fn().mockResolvedValue({ lastReadId: 10, unreadCount: 0 });
		const store = createNotificationsStore({
			listFn: vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false }),
			markReadFn
		});
		store.start();
		store.setRadarFullscreen(true);
		await Promise.resolve();

		render(NotificationToastStack, { props: { store, compact: true } });

		FakeEventSource.latest?.emit('notification', makeNotif(9));
		FakeEventSource.latest?.emit('notification', makeNotif(10));
		await tick();

		// Compact mode renders at most 1 toast (the newest).
		const toasts = screen.getAllByTestId('notification-toast');
		expect(toasts.length).toBe(1);
		expect(toasts[0]).toHaveTextContent('Incident 10');

		await fireEvent.click(screen.getByTestId('notification-toast-open'));
		await tick();
		expect(goto).toHaveBeenCalledWith('/servers/10?tab=telemetry');
		expect(markReadFn).toHaveBeenCalledWith({ lastReadId: 10 });

		// Manual dismiss button works.
		FakeEventSource.latest?.emit('notification', makeNotif(11));
		await tick();
		await fireEvent.click(screen.getByTestId('notification-toast-dismiss'));
		await tick();
		expect(screen.queryByTestId('notification-toast')).toBeNull();

		store.stop();
	});
});
