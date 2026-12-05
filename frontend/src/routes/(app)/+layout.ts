// Suar is a client-rendered SPA served by the Go backend.
export const ssr = false;
export const prerender = false;

import { redirect } from '@sveltejs/kit';
import { ApiError, getCurrentUser, type CurrentUserWithPermissions } from '$lib/api/client';
import { hadAuthenticatedSession } from '$lib/auth/session-marker';

export type AppBootstrapIssue = 'network' | 'service' | 'unexpected';

export interface AppLayoutData {
	user: CurrentUserWithPermissions | null;
	bootstrapIssue: AppBootstrapIssue | null;
}

// Every route in this group requires an authenticated session. The backend
// remains the authority: identity comes from GET /auth/me on each navigation.
// A 401 alone does not prove that a session ever existed: a first-time visitor
// also gets 401. Only when this tab previously authenticated do we label the
// redirect as an expired session; otherwise it is a plain sign-in.
export const load = async (): Promise<AppLayoutData> => {
	try {
		const user = await getCurrentUser();
		return { user, bootstrapIssue: null };
	} catch (err) {
		if (err instanceof ApiError) {
			if (err.status === 401) {
				if (hadAuthenticatedSession()) {
					redirect(302, '/login?reason=expired');
				}
				redirect(302, '/login');
			}
			if (err.status === 0) return { user: null, bootstrapIssue: 'network' };
			if (err.status >= 500) return { user: null, bootstrapIssue: 'service' };
			return { user: null, bootstrapIssue: 'unexpected' };
		}
		throw err;
	}
};
