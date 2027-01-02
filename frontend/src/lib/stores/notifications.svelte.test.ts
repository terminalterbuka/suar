import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { InAppNotification } from '$lib/api/notifications';
import {
	ALERT_SOUND_STORAGE_KEY
} from '$lib/notifications/alertSound';
import {
	createNotificationsStore,
	DESKTOP_NOTIF_STORAGE_KEY,
	isSafeInternalLink
} from './notifications.svelte';

vi.mock('$app/navigation', () => ({
	goto: vi.fn()
}));

class FakeEventSource {
	static instances: FakeEventSource[] = [];
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSED = 2;

	readonly CONNECTING = 0;
	readonly OPEN = 1;
	readonly CLOSED = 2;

	url: string;
	readyState = FakeEventSource.OPEN;
	onerror: ((ev: Event) => void) | null = null;
	private listeners = new Map<string, Set<(ev: Event) => void>>();

	constructor(url: string) {
		this.url = url;
		FakeEventSource.instances.push(this);
	}

	addEventListener(type: string, cb: (ev: Event) => void): void {
		let set = this.listeners.get(type);
		if (!set) {
			set = new Set();
			this.listeners.set(type, set);
		}
		set.add(cb);
	}

	emit(type: string, data: unknown): void {
		const ev = new MessageEvent(type, { data: JSON.stringify(data) });
		for (const cb of this.listeners.get(type) ?? []) {
			cb(ev);
		}
	}

	triggerError(closed = false): void {
		if (closed) {
			this.readyState = FakeEventSource.CLOSED;
		}
		this.onerror?.(new Event('error'));
	}

	close(): void {
		this.readyState = FakeEventSource.CLOSED;
	}
}

class FakeBroadcastChannel {
	static channels = new Map<string, Set<FakeBroadcastChannel>>();

	name: string;
	onmessage: ((ev: MessageEvent) => void) | null = null;

	constructor(name: string) {
		this.name = name;
		let set = FakeBroadcastChannel.channels.get(name);
		if (!set) {
			set = new Set();
			FakeBroadcastChannel.channels.set(name, set);
		}
		set.add(this);
	}

	postMessage(data: unknown): void {
		for (const peer of FakeBroadcastChannel.channels.get(this.name) ?? []) {
			if (peer === this) continue;
			peer.onmessage?.(new MessageEvent('message', { data }));
		}
	}

	close(): void {
		FakeBroadcastChannel.channels.get(this.name)?.delete(this);
	}
}

class FakeNotification {
	static permission: NotificationPermission = 'granted';
	static instances: FakeNotification[] = [];
	static requestPermission = vi.fn(async () => FakeNotification.permission);

	title: string;
	options?: NotificationOptions;
	onclick: (() => void) | null = null;
	close = vi.fn();

	constructor(title: string, options?: NotificationOptions) {
		this.title = title;
		this.options = options;
		FakeNotification.instances.push(this);
	}
}

class FakeAudioContext {
	static starts = 0;
	state: AudioContextState = 'running';
	currentTime = 0;
	destination = {} as AudioDestinationNode;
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
			gain: {
				setValueAtTime: vi.fn(),
				exponentialRampToValueAtTime: vi.fn()
			},
			connect: vi.fn()
		};
	}
}

function makeNotif(id: number, overrides: Partial<InAppNotification> = {}): InAppNotification {
	return {
		id,
		kind: 'alert.firing',
		severity: 'critical',
		title: `Alert ${id}`,
		body: `Body ${id}`,
		linkPath: `/servers/${id}?tab=telemetry`,
		createdAt: new Date().toISOString(),
		...overrides
	};
}

function setDocumentHidden(hidden: boolean) {
	Object.defineProperty(document, 'hidden', {
		configurable: true,
		get: () => hidden
	});
}

describe('notificationsStore', () => {
	const origES = globalThis.EventSource;
	const origBC = globalThis.BroadcastChannel;
	const origNotif = globalThis.Notification;
	const origAudio = (window as unknown as { AudioContext?: unknown }).AudioContext;

	beforeEach(() => {
		vi.useFakeTimers();
		localStorage.clear();
		document.title = 'Fleet — Suar';
		setDocumentHidden(false);
		Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true });

		FakeEventSource.instances = [];
		FakeBroadcastChannel.channels.clear();
		FakeNotification.instances = [];
		FakeNotification.permission = 'granted';
		FakeNotification.requestPermission.mockClear();
		FakeAudioContext.starts = 0;

		globalThis.EventSource = FakeEventSource as unknown as typeof EventSource;
		globalThis.BroadcastChannel = FakeBroadcastChannel as unknown as typeof BroadcastChannel;
		globalThis.Notification = FakeNotification as unknown as typeof Notification;
		(window as unknown as { AudioContext: unknown }).AudioContext = FakeAudioContext;
	});

	afterEach(() => {
		vi.useRealTimers();
		globalThis.EventSource = origES;
		globalThis.BroadcastChannel = origBC;
		globalThis.Notification = origNotif;
		(window as unknown as { AudioContext?: unknown }).AudioContext = origAudio;
	});

	it('loads initial list, processes SSE connected/notification, syncs title, and marks all read', async () => {
		const listFn = vi.fn().mockResolvedValue({
			items: [makeNotif(1)],
			unreadCount: 1,
			lastReadId: 0,
			hasMore: false
		});
		const markReadFn = vi.fn().mockResolvedValue({ lastReadId: 2, unreadCount: 0 });
		const store = createNotificationsStore({ listFn, markReadFn });

		store.start();
		await Promise.resolve();
		await Promise.resolve();

		expect(FakeEventSource.instances.length).toBe(1);
		expect(FakeEventSource.instances[0].url).toBe('/api/v1/events');
		expect(store.unreadCount).toBe(1);
		expect(document.title).toBe('(1) Fleet — Suar');

		FakeEventSource.instances[0].emit('connected', { unreadCount: 1, lastReadId: 0 });
		FakeEventSource.instances[0].emit('notification', makeNotif(2));
		// Duplicate ID is ignored.
		FakeEventSource.instances[0].emit('notification', makeNotif(2));

		expect(store.items.map((i) => i.id)).toEqual([2, 1]);
		expect(store.unreadCount).toBe(2);
		expect(document.title).toBe('(2) Fleet — Suar');

		await store.markAllRead();
		expect(store.unreadCount).toBe(0);
		expect(store.lastReadId).toBe(2);
		expect(document.title).toBe('Fleet — Suar');

		store.stop();
	});

	it('deduplicates alert delivery and syncs markRead across tabs via BroadcastChannel', async () => {
		localStorage.setItem(DESKTOP_NOTIF_STORAGE_KEY, 'true');
		localStorage.setItem(ALERT_SOUND_STORAGE_KEY, 'true');

		const listFn = vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false });
		const markReadFn = vi.fn().mockResolvedValue({ lastReadId: 10, unreadCount: 0 });

		const tab1 = createNotificationsStore({ listFn, markReadFn });
		const tab2 = createNotificationsStore({ listFn, markReadFn });
		tab1.start();
		tab2.start();
		await tab1.armSound();
		await tab2.armSound();
		await Promise.resolve();

		// Tab 1 receives notification while visible -> claims & plays 1 chime.
		// Tab 2 receives same notification -> sees claim from tab1, plays 0 chimes.
		const n10 = makeNotif(10);
		FakeEventSource.instances[0].emit('notification', n10);
		FakeEventSource.instances[1].emit('notification', n10);
		vi.advanceTimersByTime(50);

		expect(FakeAudioContext.starts).toBe(1);
		expect(tab1.unreadCount).toBe(1);
		expect(tab2.unreadCount).toBe(1);

		// Mark read on tab 1 -> broadcasts to tab 2, clearing unreadCount on both.
		await tab1.markReadUpTo(10);
		expect(tab1.unreadCount).toBe(0);
		expect(tab2.unreadCount).toBe(0);
		expect(tab2.lastReadId).toBe(10);

		tab1.stop();
		tab2.stop();
	});

	it('triggers OS Desktop Notification only when document.hidden and firing/critical', async () => {
		localStorage.setItem(DESKTOP_NOTIF_STORAGE_KEY, 'true');
		const navigate = vi.fn();
		const focusSpy = vi.spyOn(window, 'focus').mockImplementation(() => {});
		const listFn = vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false });
		const store = createNotificationsStore({ listFn, navigate });
		store.start();
		await Promise.resolve();

		// Visible tab -> no OS Notification, toast enqueued.
		setDocumentHidden(false);
		FakeEventSource.instances[0].emit('notification', makeNotif(1));
		expect(FakeNotification.instances.length).toBe(0);
		expect(store.toasts.length).toBe(1);

		// Hidden tab + resolved -> no OS Notification, no toast.
		setDocumentHidden(true);
		FakeEventSource.instances[0].emit(
			'notification',
			makeNotif(2, { kind: 'alert.resolved', severity: 'resolved' })
		);
		vi.advanceTimersByTime(50);
		expect(FakeNotification.instances.length).toBe(0);
		expect(store.toasts.length).toBe(1);

		// Hidden tab + firing -> OS Notification triggered after claim window; click focuses & navigates.
		FakeEventSource.instances[0].emit('notification', makeNotif(3));
		vi.advanceTimersByTime(50);
		expect(FakeNotification.instances.length).toBe(1);
		expect(FakeNotification.instances[0].title).toBe('Alert 3');
		FakeNotification.instances[0].onclick?.();
		expect(focusSpy).toHaveBeenCalled();
		expect(navigate).toHaveBeenCalledWith('/servers/3?tab=telemetry');

		focusSpy.mockRestore();
		store.stop();
	});

	it('caps toasts to 3 normally and 1 in radarFullscreen, and flags reconnecting only after >10s', async () => {
		const listFn = vi.fn().mockResolvedValue({ items: [], unreadCount: 0, lastReadId: 0, hasMore: false });
		const store = createNotificationsStore({ listFn });
		store.start();
		await Promise.resolve();

		for (let i = 1; i <= 5; i++) {
			FakeEventSource.instances[0].emit('notification', makeNotif(i));
		}
		expect(store.toasts.length).toBe(3);

		store.setRadarFullscreen(true);
		expect(store.toasts.length).toBe(1);

		// Brief disconnect (<10s) must NOT flip reconnecting to true.
		FakeEventSource.instances[0].triggerError(false);
		vi.advanceTimersByTime(5000);
		expect(store.reconnecting).toBe(false);

		// Connected resets indicator timer.
		FakeEventSource.instances[0].emit('connected', { unreadCount: 5, lastReadId: 0 });
		vi.advanceTimersByTime(10_000);
		expect(store.reconnecting).toBe(false);

		// Sustained disconnect (>10s) sets reconnecting=true and schedules reconnect when CLOSED.
		FakeEventSource.instances[0].triggerError(true);
		vi.advanceTimersByTime(10_500);
		expect(store.reconnecting).toBe(true);
		expect(FakeEventSource.instances.length).toBeGreaterThanOrEqual(2);

		// Reconnected clears reconnecting flag.
		FakeEventSource.instances[FakeEventSource.instances.length - 1].emit('connected', {
			unreadCount: 5,
			lastReadId: 0
		});
		expect(store.reconnecting).toBe(false);

		store.stop();
	});

	it('isSafeInternalLink rejects protocol-relative, backslash, and control-character links', () => {
		expect(isSafeInternalLink('/servers/42')).toBe(true);
		expect(isSafeInternalLink('/security?tab=approvals&request=9')).toBe(true);
		expect(isSafeInternalLink('//evil.com')).toBe(false);
		expect(isSafeInternalLink('/\\evil.com')).toBe(false);
		expect(isSafeInternalLink('/servers/1\nLocation: https://evil.com')).toBe(false);
		expect(isSafeInternalLink('/servers/\u00001')).toBe(false);
		expect(isSafeInternalLink('https://evil.com')).toBe(false);
		expect(isSafeInternalLink('')).toBe(false);
		expect(isSafeInternalLink(null)).toBe(false);
	});
});
