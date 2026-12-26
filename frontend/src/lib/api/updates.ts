import { fetchApi, initForOptions, type RequestOptions } from './client';

export interface ReleaseHighlight {
	category: string;
	text: string;
}

export interface ReleaseEntry {
	version: string;
	date: string;
	title: string;
	highlights: ReleaseHighlight[];
}

export interface ReleaseNotesResponse {
	currentVersion: string;
	lastSeenVersion: string;
	hasUnseen: boolean;
	current?: ReleaseEntry;
	releases: ReleaseEntry[];
}

export interface AckReleaseNotesResponse {
	lastSeenVersion: string;
	hasUnseen: boolean;
}

export type UpdateCheckState = 'up_to_date' | 'update_available' | 'disabled' | 'error';

export interface UpdateStatusResponse {
	enabled: boolean;
	status: UpdateCheckState;
	currentVersion: string;
	latestVersion?: string;
	releaseUrl?: string;
	publishedAt?: string;
	updateAvailable: boolean;
	checkedAt?: string;
	error?: string;
}

export const DEFAULT_RELEASES_URL = 'https://github.com/terminalterbuka/suar/releases';

/**
 * Validates that an external release URL is an HTTPS link under https://github.com/.
 */
export function isSafeGitHubReleaseUrl(url?: string | null): boolean {
	if (!url) return false;
	const trimmed = url.trim();
	if (!trimmed.startsWith('https://github.com/')) return false;
	try {
		const parsed = new URL(trimmed);
		return parsed.protocol === 'https:' && parsed.hostname === 'github.com';
	} catch {
		return false;
	}
}

export async function getReleaseNotes(options?: RequestOptions): Promise<ReleaseNotesResponse> {
	return fetchApi<ReleaseNotesResponse>('/system/release-notes', fetch, {
		init: initForOptions(options)
	});
}

export async function ackReleaseNotes(options?: RequestOptions): Promise<AckReleaseNotesResponse> {
	const baseInit = initForOptions(options) ?? {};
	return fetchApi<AckReleaseNotesResponse>('/system/release-notes/ack', fetch, {
		init: {
			...baseInit,
			method: 'POST',
			body: JSON.stringify({})
		}
	});
}

export async function getUpdateStatus(options?: RequestOptions): Promise<UpdateStatusResponse> {
	return fetchApi<UpdateStatusResponse>('/system/update-status', fetch, {
		init: initForOptions(options)
	});
}
