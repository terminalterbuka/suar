import { fetchApi, type RequestOptions } from '$lib/api/client';

type Fetch = typeof fetch;

export interface ActiveSession {
	id: number;
	is_current: boolean;
	ip_address: string;
	user_agent: string;
	created_at: string;
	last_activity_at: string;
	expires_at: string;
}

export interface ActiveSessionsResponse {
	sessions: ActiveSession[];
	idle_timeout_seconds: number;
}

export interface KeepaliveResponse {
	session_id: number;
	last_activity_at: string;
	session_expires_at: string;
	idle_timeout_seconds: number;
}

export interface UserAgentSummary {
	browser: string;
	os: string;
	label: string;
}

export function keepaliveSession(fetchFn: Fetch = fetch): Promise<KeepaliveResponse> {
	return fetchApi<KeepaliveResponse>('/auth/session/keepalive', fetchFn, {
		init: { method: 'POST' }
	});
}

export function listActiveSessions(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ActiveSessionsResponse> {
	return fetchApi<ActiveSessionsResponse>('/auth/sessions', fetchFn, {
		init: options?.signal ? { signal: options.signal } : undefined
	});
}

export async function revokeSession(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<{ ok: boolean }>(`/auth/sessions/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export async function revokeOtherSessions(
	fetchFn: Fetch = fetch
): Promise<{ ok: boolean; revoked_count: number }> {
	return fetchApi<{ ok: boolean; revoked_count: number }>('/auth/sessions', fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function parseUserAgentSummary(userAgent: string): UserAgentSummary {
	const ua = (userAgent ?? '').trim();
	if (!ua) {
		return { browser: 'Unknown browser', os: 'Unknown OS', label: 'Unknown device' };
	}

	let browser = 'Unknown browser';
	if (/\bEdg(?:A|iOS)?\//i.test(ua)) {
		browser = 'Microsoft Edge';
	} else if (/\bOPR\/|\bOpera\b/i.test(ua)) {
		browser = 'Opera';
	} else if (/\bFirefox\//i.test(ua) || /\bFxiOS\//i.test(ua)) {
		browser = 'Firefox';
	} else if (/\bCriOS\//i.test(ua) || (/\bChrome\//i.test(ua) && !/\bChromium\//i.test(ua))) {
		browser = 'Chrome';
	} else if (/\bChromium\//i.test(ua)) {
		browser = 'Chromium';
	} else if (/\bSafari\//i.test(ua) && /\bVersion\//i.test(ua)) {
		browser = 'Safari';
	} else if (/^curl\//i.test(ua)) {
		browser = 'curl';
	}

	let os = 'Unknown OS';
	if (/\bAndroid\b/i.test(ua)) {
		os = 'Android';
	} else if (/\biPhone\b|\biPad\b|\biPod\b/i.test(ua)) {
		os = 'iOS';
	} else if (/\bWindows NT\b|\bWindows\b/i.test(ua)) {
		os = 'Windows';
	} else if (/\bMac OS X\b|\bMacintosh\b/i.test(ua)) {
		os = 'macOS';
	} else if (/\bLinux\b|\bX11\b/i.test(ua)) {
		os = 'Linux';
	}

	const label =
		browser !== 'Unknown browser' && os !== 'Unknown OS'
			? `${browser} on ${os}`
			: browser !== 'Unknown browser'
				? browser
				: os !== 'Unknown OS'
					? os
					: 'Unknown device';

	return { browser, os, label };
}
