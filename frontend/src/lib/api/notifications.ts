import { API_BASE, fetchApi, initForOptions, type RequestOptions } from './client';

export type NotificationKind = 'alert.firing' | 'alert.resolved' | 'system.info';
export type NotificationSeverity = 'critical' | 'warning' | 'resolved' | 'info';

export interface InAppNotification {
	id: number;
	kind: NotificationKind;
	severity: NotificationSeverity;
	title: string;
	body: string;
	serverId?: number;
	probeId?: number;
	ruleId?: number;
	linkPath: string;
	createdAt: string;
}

export interface NotificationsListResponse {
	items: InAppNotification[];
	unreadCount: number;
	lastReadId: number;
	hasMore: boolean;
}

export interface MarkNotificationsReadResponse {
	lastReadId: number;
	unreadCount: number;
}

export interface ConnectedSSEPayload {
	unreadCount: number;
	lastReadId: number;
}

export function getNotificationEventsUrl(): string {
	return `${API_BASE}/events`;
}

export async function listNotifications(
	params: { limit?: number; beforeId?: number } = {},
	options?: RequestOptions
): Promise<NotificationsListResponse> {
	const query = new URLSearchParams();
	if (typeof params.limit === 'number' && Number.isFinite(params.limit) && params.limit > 0) {
		query.set('limit', String(Math.floor(params.limit)));
	}
	if (
		typeof params.beforeId === 'number' &&
		Number.isFinite(params.beforeId) &&
		params.beforeId > 0
	) {
		query.set('beforeId', String(Math.floor(params.beforeId)));
	}
	const qs = query.toString();
	const path = qs ? `/notifications?${qs}` : '/notifications';
	return fetchApi<NotificationsListResponse>(path, fetch, { init: initForOptions(options) });
}

export async function markNotificationsRead(
	payload: { lastReadId?: number; markAll?: boolean },
	options?: RequestOptions
): Promise<MarkNotificationsReadResponse> {
	const baseInit = initForOptions(options) ?? {};
	return fetchApi<MarkNotificationsReadResponse>('/notifications/read', fetch, {
		init: {
			...baseInit,
			method: 'POST',
			body: JSON.stringify(payload)
		}
	});
}
