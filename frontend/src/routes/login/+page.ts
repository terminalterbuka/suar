// The login page is the only public route: a signed-in visitor goes straight
// to the application shell.
export const ssr = false;
export const prerender = false;

import { redirect } from '@sveltejs/kit';
import { getCurrentUser } from '$lib/api/client';

export const load = async (): Promise<Record<string, never>> => {
	const authenticated = await getCurrentUser()
		.then(() => true)
		.catch(() => false);
	if (authenticated) {
		redirect(302, '/');
	}
	return {};
};
