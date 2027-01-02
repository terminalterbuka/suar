import { goto } from '$app/navigation';
import {
	getNotificationEventsUrl,
	listNotifications,
	markNotificationsRead,
	type ConnectedSSEPayload,
	type InAppNotification
} from '$lib/api/notifications';
import {
	AlertSoundController,
	type AlertSoundSnapshot
} from '$lib/notifications/alertSound';

export const DESKTOP_NOTIF_STORAGE_KEY = 'suar.notifications.desktopEnabled';
export const BROADCAST_CHANNEL_NAME = 'suar-notifications';

const MAX_MEMORY_ITEMS = 50;
const MAX_CLAIMED_IDS = 100;
const MAX_TOASTS_NORMAL = 3;
const MAX_TOASTS_COMPACT = 1;
const TOAST_TTL_NORMAL_MS = 7000;
const TOAST_TTL_COMPACT_MS = 8000;
const RECONNECT_INDICATOR_DELAY_MS = 10_000;
const RECONNECT_BASE_DELAY_MS = 2000;
const RECONNECT_MAX_DELAY_MS = 30_000;
const HIDDEN_TAB_CLAIM_DELAY_MS = 25;

export type DesktopPermissionState = 'default' | 'granted' | 'denied' | 'unsupported' | 'insecure';

export interface NotificationToast {
	notification: InAppNotification;
	createdAtMs: number;
	remainingMs: number;
	paused: boolean;
}

interface BroadcastMessage {
	type: 'claimed' | 'read';
	tabId: string;
	id?: number;
	lastReadId?: number;
}

export interface NotificationsStoreDeps {
	navigate?: (path: string) => void | Promise<void>;
	listFn?: typeof listNotifications;
	markReadFn?: typeof markNotificationsRead;
	nowFn?: () => number;
}

const TITLE_PREFIX_RE = /^\(\d+\+?\)\s+/;

const UNSAFE_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function isSafeInternalLink(linkPath: string | undefined | null): boolean {
	if (!linkPath) return false;
	if (!linkPath.startsWith('/') || linkPath.startsWith('//')) return false;
	if (linkPath.includes('\\') || UNSAFE_CONTROL_CHAR_RE.test(linkPath)) return false;
	return true;
}

function readStoredDesktopEnabled(): boolean {
	if (typeof window === 'undefined') return false;
	try {
		return window.localStorage?.getItem(DESKTOP_NOTIF_STORAGE_KEY) === 'true';
	} catch {
		return false;
	}
}

function writeStoredDesktopEnabled(enabled: boolean): void {
	if (typeof window === 'undefined') return;
	try {
		window.localStorage?.setItem(DESKTOP_NOTIF_STORAGE_KEY, enabled ? 'true' : 'false');
	} catch {
		// Ignore storage errors.
	}
}

function computeDesktopPermission(): DesktopPermissionState {
	if (typeof window === 'undefined') return 'unsupported';
	if (window.isSecureContext === false) return 'insecure';
	if (typeof Notification === 'undefined') return 'unsupported';
	const perm = Notification.permission;
	if (perm === 'granted' || perm === 'denied' || perm === 'default') {
		return perm;
	}
	return 'unsupported';
}

let fallbackTabSeq = 0;

function generateTabId(): string {
	if (typeof crypto !== 'undefined') {
		if (typeof crypto.randomUUID === 'function') {
			return crypto.randomUUID();
		}
		if (typeof crypto.getRandomValues === 'function') {
			const buf = new Uint32Array(2);
			crypto.getRandomValues(buf);
			return `tab-${buf[0].toString(36)}-${buf[1].toString(36)}`;
		}
	}
	fallbackTabSeq += 1;
	return `tab-${Date.now()}-${fallbackTabSeq}`;
}

export function createNotificationsStore(deps: NotificationsStoreDeps = {}) {
	const navigate = deps.navigate ?? ((path: string) => goto(path));
	const listFn = deps.listFn ?? listNotifications;
	const markReadFn = deps.markReadFn ?? markNotificationsRead;
	const nowFn = deps.nowFn ?? (() => Date.now());

	let items = $state<InAppNotification[]>([]);
	let unreadCount = $state(0);
	let lastReadId = $state(0);
	let hasMore = $state(false);
	let loading = $state(false);
	let markingRead = $state(false);
	let markReadError = $state<string | null>(null);
	let reconnecting = $state(false);
	let radarFullscreen = $state(false);
	let toasts = $state<NotificationToast[]>([]);
	let desktopEnabled = $state(false);
	let desktopPermission = $state<DesktopPermissionState>('unsupported');
	let sound = $state<AlertSoundSnapshot>({
		enabled: false,
		supported: false,
		audioState: 'idle',
		needsArming: false
	});

	let started = false;
	let eventSource: EventSource | null = null;
	let channel: BroadcastChannel | null = null;
	let soundCtrl: AlertSoundController | null = null;
	let fetchAbort: AbortController | null = null;
	let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	let reconnectIndicatorTimer: ReturnType<typeof setTimeout> | null = null;
	let reconnectAttempt = 0;

	const tabId = generateTabId();
	const claimedIds: number[] = [];
	const claimedSet = new Set<number>();
	const pendingClaimTimers = new Map<number, ReturnType<typeof setTimeout>>();
	const toastTimers = new Map<number, ReturnType<typeof setTimeout>>();

	const highestUnreadSeverity = $derived.by<'critical' | 'warning' | 'info' | null>(() => {
		if (unreadCount <= 0) return null;
		let hasWarning = false;
		for (const item of items) {
			if (item.id <= lastReadId) continue;
			if (item.severity === 'critical' || item.kind === 'alert.firing') {
				if (item.severity === 'warning') {
					hasWarning = true;
				} else {
					return 'critical';
				}
			} else if (item.severity === 'warning') {
				hasWarning = true;
			}
		}
		return hasWarning ? 'warning' : 'info';
	});

	function rememberClaim(id: number): void {
		if (claimedSet.has(id)) return;
		claimedSet.add(id);
		claimedIds.push(id);
		if (claimedIds.length > MAX_CLAIMED_IDS) {
			const evicted = claimedIds.shift();
			if (evicted !== undefined) {
				claimedSet.delete(evicted);
			}
		}
	}

	function postBroadcast(msg: BroadcastMessage): void {
		if (!channel) return;
		try {
			channel.postMessage(msg);
		} catch {
			// Ignore closed or unsupported channel errors.
		}
	}

	function syncDocumentTitle(): void {
		if (typeof document === 'undefined') return;
		const base = document.title.replace(TITLE_PREFIX_RE, '');
		if (unreadCount > 0) {
			const badge = unreadCount > 99 ? '99+' : String(unreadCount);
			document.title = `(${badge}) ${base}`;
		} else {
			document.title = base;
		}
	}

	function clearReconnectTimers(): void {
		if (reconnectTimer !== null) {
			clearTimeout(reconnectTimer);
			reconnectTimer = null;
		}
		if (reconnectIndicatorTimer !== null) {
			clearTimeout(reconnectIndicatorTimer);
			reconnectIndicatorTimer = null;
		}
	}

	function clearAllToastTimers(): void {
		for (const timer of toastTimers.values()) {
			clearTimeout(timer);
		}
		toastTimers.clear();
	}

	function clearAllClaimTimers(): void {
		for (const timer of pendingClaimTimers.values()) {
			clearTimeout(timer);
		}
		pendingClaimTimers.clear();
	}

	function scheduleToastDismiss(id: number, delayMs: number): void {
		const existing = toastTimers.get(id);
		if (existing !== undefined) {
			clearTimeout(existing);
		}
		const timer = setTimeout(() => {
			toastTimers.delete(id);
			toasts = toasts.filter((t) => t.notification.id !== id);
		}, Math.max(0, delayMs));
		toastTimers.set(id, timer);
	}

	function enqueueToast(notification: InAppNotification): void {
		if (typeof document !== 'undefined' && document.hidden) return;
		if (toasts.some((t) => t.notification.id === notification.id)) return;

		const ttl = radarFullscreen ? TOAST_TTL_COMPACT_MS : TOAST_TTL_NORMAL_MS;
		const maxCount = radarFullscreen ? MAX_TOASTS_COMPACT : MAX_TOASTS_NORMAL;
		const entry: NotificationToast = {
			notification,
			createdAtMs: nowFn(),
			remainingMs: ttl,
			paused: false
		};

		const next = [entry, ...toasts];
		if (next.length > maxCount) {
			const dropped = next.slice(maxCount);
			for (const d of dropped) {
				const t = toastTimers.get(d.notification.id);
				if (t !== undefined) {
					clearTimeout(t);
					toastTimers.delete(d.notification.id);
				}
			}
		}
		toasts = next.slice(0, maxCount);
		scheduleToastDismiss(notification.id, ttl);
	}

	function dismissToast(id: number): void {
		const existing = toastTimers.get(id);
		if (existing !== undefined) {
			clearTimeout(existing);
			toastTimers.delete(id);
		}
		toasts = toasts.filter((t) => t.notification.id !== id);
	}

	function pauseToast(id: number): void {
		const idx = toasts.findIndex((t) => t.notification.id === id);
		if (idx < 0) return;
		const entry = toasts[idx];
		if (entry.paused) return;

		const existing = toastTimers.get(id);
		if (existing !== undefined) {
			clearTimeout(existing);
			toastTimers.delete(id);
		}
		const elapsed = Math.max(0, nowFn() - entry.createdAtMs);
		const remaining = Math.max(500, entry.remainingMs - elapsed);
		toasts = toasts.map((t) =>
			t.notification.id === id ? { ...t, paused: true, remainingMs: remaining } : t
		);
	}

	function resumeToast(id: number): void {
		const idx = toasts.findIndex((t) => t.notification.id === id);
		if (idx < 0) return;
		const entry = toasts[idx];
		if (!entry.paused) return;

		const resumedAt = nowFn();
		toasts = toasts.map((t) =>
			t.notification.id === id ? { ...t, paused: false, createdAtMs: resumedAt } : t
		);
		scheduleToastDismiss(id, entry.remainingMs);
	}

	function deliverAlertMedia(n: InAppNotification): void {
		soundCtrl?.playAlert(nowFn());

		const isHidden = typeof document !== 'undefined' && document.hidden;
		if (!isHidden) return;
		if (!desktopEnabled || desktopPermission !== 'granted') return;
		if (typeof Notification === 'undefined') return;
		if (n.kind !== 'alert.firing' && n.severity !== 'critical') return;

		try {
			const osNotif = new Notification(n.title, {
				body: n.body,
				tag: `suar-notif-${n.id}`
			});
			osNotif.onclick = () => {
				if (typeof window !== 'undefined' && typeof window.focus === 'function') {
					window.focus();
				}
				if (isSafeInternalLink(n.linkPath)) {
					void navigate(n.linkPath);
				}
				osNotif.close?.();
			};
		} catch {
			// Ignore browser Notification constructor errors.
		}
	}

	function handleAlertDeliveryClaim(n: InAppNotification): void {
		const isAlertworthy = n.kind === 'alert.firing' || n.severity === 'critical';
		if (!isAlertworthy) return;
		if (claimedSet.has(n.id)) return;

		const isHidden = typeof document !== 'undefined' && document.hidden;
		if (!isHidden) {
			rememberClaim(n.id);
			postBroadcast({ type: 'claimed', id: n.id, tabId });
			deliverAlertMedia(n);
			return;
		}

		if (pendingClaimTimers.has(n.id)) return;
		const timer = setTimeout(() => {
			pendingClaimTimers.delete(n.id);
			if (!started || claimedSet.has(n.id)) return;
			rememberClaim(n.id);
			postBroadcast({ type: 'claimed', id: n.id, tabId });
			deliverAlertMedia(n);
		}, HIDDEN_TAB_CLAIM_DELAY_MS);
		pendingClaimTimers.set(n.id, timer);
	}

	function handleIncomingNotification(n: InAppNotification): void {
		if (!n || typeof n.id !== 'number') return;
		if (items.some((existing) => existing.id === n.id)) return;

		items = [n, ...items].slice(0, MAX_MEMORY_ITEMS);
		if (n.id > lastReadId) {
			unreadCount += 1;
			syncDocumentTitle();
		}

		enqueueToast(n);
		handleAlertDeliveryClaim(n);
	}

	function applyReadCursor(nextLastReadId: number): void {
		if (nextLastReadId <= lastReadId) return;
		lastReadId = nextLastReadId;
		unreadCount = items.reduce((acc, item) => (item.id > lastReadId ? acc + 1 : acc), 0);
		syncDocumentTitle();
	}

	function openEventSource(): void {
		if (!started || typeof EventSource === 'undefined') return;
		if (eventSource) {
			eventSource.close();
			eventSource = null;
		}

		const es = new EventSource(getNotificationEventsUrl());
		eventSource = es;

		es.addEventListener('connected', (event: Event) => {
			if (!started || eventSource !== es) return;
			reconnectAttempt = 0;
			reconnecting = false;
			clearReconnectTimers();
			try {
				const msg = event as MessageEvent<string>;
				const payload = JSON.parse(msg.data) as Partial<ConnectedSSEPayload>;
				if (typeof payload.lastReadId === 'number' && payload.lastReadId > lastReadId) {
					lastReadId = payload.lastReadId;
				}
				if (typeof payload.unreadCount === 'number' && payload.unreadCount >= 0) {
					unreadCount = payload.unreadCount;
				}
				syncDocumentTitle();
			} catch {
				// Ignore malformed connected frame.
			}
		});

		es.addEventListener('notification', (event: Event) => {
			if (!started || eventSource !== es) return;
			try {
				const msg = event as MessageEvent<string>;
				const notif = JSON.parse(msg.data) as InAppNotification;
				handleIncomingNotification(notif);
			} catch {
				// Ignore malformed notification frame.
			}
		});

		es.onerror = () => {
			if (!started || eventSource !== es) return;

			if (reconnectIndicatorTimer === null && !reconnecting) {
				reconnectIndicatorTimer = setTimeout(() => {
					reconnectIndicatorTimer = null;
					if (started) {
						reconnecting = true;
					}
				}, RECONNECT_INDICATOR_DELAY_MS);
			}

			if (es.readyState === EventSource.CLOSED && reconnectTimer === null) {
				const delay = Math.min(
					RECONNECT_MAX_DELAY_MS,
					RECONNECT_BASE_DELAY_MS * Math.pow(2, reconnectAttempt)
				);
				reconnectAttempt += 1;
				reconnectTimer = setTimeout(() => {
					reconnectTimer = null;
					if (started) {
						openEventSource();
					}
				}, delay);
			}
		};
	}

	function setupBroadcastChannel(): void {
		if (typeof BroadcastChannel === 'undefined') return;
		try {
			const bc = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
			bc.onmessage = (event: MessageEvent<BroadcastMessage>) => {
				const msg = event.data;
				if (!msg || msg.tabId === tabId) return;
				if (msg.type === 'claimed' && typeof msg.id === 'number') {
					rememberClaim(msg.id);
					const pending = pendingClaimTimers.get(msg.id);
					if (pending !== undefined) {
						clearTimeout(pending);
						pendingClaimTimers.delete(msg.id);
					}
				} else if (msg.type === 'read' && typeof msg.lastReadId === 'number') {
					applyReadCursor(msg.lastReadId);
				}
			};
			channel = bc;
		} catch {
			channel = null;
		}
	}

	async function refresh(limit = 30): Promise<void> {
		if (fetchAbort) {
			fetchAbort.abort();
		}
		const controller = new AbortController();
		fetchAbort = controller;
		loading = true;
		try {
			const page = await listFn({ limit }, { signal: controller.signal, background: true });
			if (controller.signal.aborted || !started) return;
			items = Array.isArray(page.items) ? page.items.slice(0, MAX_MEMORY_ITEMS) : [];
			unreadCount = typeof page.unreadCount === 'number' ? page.unreadCount : 0;
			lastReadId = typeof page.lastReadId === 'number' ? page.lastReadId : 0;
			hasMore = Boolean(page.hasMore);
			syncDocumentTitle();
		} catch {
			// Best-effort initial load; never surface unhandled rejections.
		} finally {
			if (fetchAbort === controller) {
				fetchAbort = null;
			}
			loading = false;
		}
	}

	async function markReadUpTo(id: number): Promise<boolean> {
		if (id <= 0 || id <= lastReadId) return true;
		markingRead = true;
		markReadError = null;
		try {
			const res = await markReadFn({ lastReadId: id });
			lastReadId = Math.max(lastReadId, res.lastReadId);
			unreadCount = res.unreadCount;
			syncDocumentTitle();
			postBroadcast({ type: 'read', lastReadId, tabId });
			return true;
		} catch (err) {
			markReadError = err instanceof Error ? err.message : 'Unable to mark notifications as read.';
			return false;
		} finally {
			markingRead = false;
		}
	}

	async function markAllRead(): Promise<boolean> {
		markingRead = true;
		markReadError = null;
		try {
			const res = await markReadFn({ markAll: true });
			lastReadId = Math.max(lastReadId, res.lastReadId);
			unreadCount = res.unreadCount;
			syncDocumentTitle();
			postBroadcast({ type: 'read', lastReadId, tabId });
			return true;
		} catch (err) {
			markReadError = err instanceof Error ? err.message : 'Unable to mark all notifications as read.';
			return false;
		} finally {
			markingRead = false;
		}
	}

	async function setDesktopEnabled(next: boolean): Promise<boolean> {
		desktopPermission = computeDesktopPermission();
		if (!next) {
			desktopEnabled = false;
			writeStoredDesktopEnabled(false);
			return false;
		}
		if (desktopPermission === 'insecure' || desktopPermission === 'unsupported' || desktopPermission === 'denied') {
			desktopEnabled = false;
			writeStoredDesktopEnabled(false);
			return false;
		}
		if (desktopPermission === 'default' && typeof Notification !== 'undefined') {
			try {
				const result = await Notification.requestPermission();
				desktopPermission = computeDesktopPermission();
				if (result !== 'granted') {
					desktopEnabled = false;
					writeStoredDesktopEnabled(false);
					return false;
				}
			} catch {
				desktopPermission = computeDesktopPermission();
				desktopEnabled = false;
				writeStoredDesktopEnabled(false);
				return false;
			}
		}
		desktopEnabled = true;
		writeStoredDesktopEnabled(true);
		return true;
	}

	async function setSoundEnabled(next: boolean): Promise<AlertSoundSnapshot> {
		if (!soundCtrl) {
			soundCtrl = new AlertSoundController((snap) => {
				sound = snap;
			});
		}
		const snap = await soundCtrl.setEnabled(next);
		sound = snap;
		return snap;
	}

	async function armSound(): Promise<boolean> {
		if (!soundCtrl) return false;
		const ok = await soundCtrl.arm();
		sound = soundCtrl.getSnapshot();
		return ok;
	}

	function testSound(): boolean {
		return soundCtrl?.playPreview() ?? false;
	}

	function setRadarFullscreen(active: boolean): void {
		radarFullscreen = active;
		const maxCount = active ? MAX_TOASTS_COMPACT : MAX_TOASTS_NORMAL;
		if (toasts.length > maxCount) {
			const dropped = toasts.slice(maxCount);
			for (const d of dropped) {
				const t = toastTimers.get(d.notification.id);
				if (t !== undefined) {
					clearTimeout(t);
					toastTimers.delete(d.notification.id);
				}
			}
			toasts = toasts.slice(0, maxCount);
		}
	}

	function start(): void {
		if (started) return;
		started = true;
		markReadError = null;
		reconnecting = false;
		reconnectAttempt = 0;

		desktopPermission = computeDesktopPermission();
		desktopEnabled = desktopPermission === 'granted' && readStoredDesktopEnabled();

		soundCtrl = new AlertSoundController((snap) => {
			sound = snap;
		});
		sound = soundCtrl.getSnapshot();

		setupBroadcastChannel();
		openEventSource();
		void refresh();
	}

	function stop(): void {
		if (!started) return;
		started = false;

		if (fetchAbort) {
			fetchAbort.abort();
			fetchAbort = null;
		}
		if (eventSource) {
			eventSource.close();
			eventSource = null;
		}
		if (channel) {
			try {
				channel.close();
			} catch {
				// Ignore close errors.
			}
			channel = null;
		}
		if (soundCtrl) {
			soundCtrl.dispose();
			soundCtrl = null;
		}

		clearReconnectTimers();
		clearAllToastTimers();
		clearAllClaimTimers();
		claimedIds.length = 0;
		claimedSet.clear();

		items = [];
		unreadCount = 0;
		lastReadId = 0;
		hasMore = false;
		loading = false;
		markingRead = false;
		markReadError = null;
		reconnecting = false;
		radarFullscreen = false;
		toasts = [];
		syncDocumentTitle();
	}

	return {
		get items() {
			return items;
		},
		get unreadCount() {
			return unreadCount;
		},
		get lastReadId() {
			return lastReadId;
		},
		get hasMore() {
			return hasMore;
		},
		get loading() {
			return loading;
		},
		get markingRead() {
			return markingRead;
		},
		get markReadError() {
			return markReadError;
		},
		get reconnecting() {
			return reconnecting;
		},
		get radarFullscreen() {
			return radarFullscreen;
		},
		get toasts() {
			return toasts;
		},
		get desktopEnabled() {
			return desktopEnabled;
		},
		get desktopPermission() {
			return desktopPermission;
		},
		get sound() {
			return sound;
		},
		get highestUnreadSeverity() {
			return highestUnreadSeverity;
		},
		start,
		stop,
		refresh,
		markReadUpTo,
		markAllRead,
		setDesktopEnabled,
		setSoundEnabled,
		armSound,
		testSound,
		setRadarFullscreen,
		dismissToast,
		pauseToast,
		resumeToast,
		syncDocumentTitle
	};
}

export type NotificationsStore = ReturnType<typeof createNotificationsStore>;

export const notificationsStore = createNotificationsStore();
