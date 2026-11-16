// Suar is a client-rendered SPA served by the Go backend.
export const ssr = false;
export const prerender = false;

import { redirect } from '@sveltejs/kit';
import { ApiError, getCurrentUser, type CurrentUserWithPermissions } from '$lib/api/client';

// Every route in this group requires an authenticated session. The backend
// remains the authority: the identity comes from GET /auth/me on each
// navigation, and an expired session (401) sends the user back to login.
export const load = async (): Promise<{ user: CurrentUserWithPermissions }> => {
	let user: CurrentUserWithPermissions;
	try {
		user = await getCurrentUser();
	} catch (err) {
		if (err instanceof ApiError && err.status === 401) {
			redirect(302, '/login?reason=expired');
		}
		throw err;
	}
	return { user };
};
