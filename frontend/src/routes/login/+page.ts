// The login page is the only public route: a signed-in visitor goes straight
// to the application shell.
export const ssr = false;
export const prerender = false;

import { redirect } from '@sveltejs/kit';
import { ApiError, getCurrentUser } from '$lib/api/client';
import { markAuthenticatedSession } from '$lib/auth/session-marker';

export type LoginBootstrapIssue = 'network' | 'service' | 'unexpected';

export interface LoginPageData {
	bootstrapIssue: LoginBootstrapIssue | null;
}

// The bootstrap check distinguishes anonymous visitors from infrastructure
// problems. A 401 is normal for a fresh visitor; a network failure or 5xx is
// reported to the user instead of being silently treated as "not logged in".
export const load = async (): Promise<LoginPageData> => {
	try {
		await getCurrentUser(fetch, { force: true });
		// A valid session proves prior authentication, so a later 401 may
		// legitimately be labelled as expired. The marker is UX-only.
		markAuthenticatedSession();
		redirect(302, '/');
	} catch (err) {
		if (err instanceof ApiError) {
			if (err.status === 401 || err.code === 'aborted') return { bootstrapIssue: null };
			if (err.status === 0 && err.code === 'network_error') return { bootstrapIssue: 'network' };
			if (err.status >= 500) return { bootstrapIssue: 'service' };
			return { bootstrapIssue: 'unexpected' };
		}
		// SvelteKit's redirect is thrown as a non-ApiError; never swallow it.
		throw err;
	}
};
