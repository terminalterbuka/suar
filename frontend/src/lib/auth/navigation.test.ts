import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	hardRedirect,
	reloadPage,
	resetNavigationAdapters,
	setNavigationAdapters
} from './navigation';
import { invalidateCurrentUserCache, registerUnauthorizedHandler } from '$lib/api/client';

describe('auth navigation helpers & 401 dedup', () => {
	afterEach(() => {
		resetNavigationAdapters();
		invalidateCurrentUserCache();
	});

	it('delegates hardRedirect and reloadPage to injected adapters', () => {
		const assign = vi.fn();
		const reload = vi.fn();
		setNavigationAdapters({ assign, reload });

		hardRedirect('/login?reason=expired');
		reloadPage();

		expect(assign).toHaveBeenCalledWith('/login?reason=expired');
		expect(reload).toHaveBeenCalledTimes(1);
	});

	it('deduplicates concurrent unauthorized notifications until cache reset', async () => {
		const onUnauth = vi.fn();
		const unregister = registerUnauthorizedHandler(onUnauth);
		try {
			const { notifyUnauthorizedIfSessionExpired } = await import('$lib/api/client');
			notifyUnauthorizedIfSessionExpired('/auth/me', 401, 'unauthorized');
			notifyUnauthorizedIfSessionExpired('/fleet/overview', 401, 'unauthorized');
			notifyUnauthorizedIfSessionExpired('/storage/summary', 401, 'unauthorized');
			expect(onUnauth).toHaveBeenCalledTimes(1);

			invalidateCurrentUserCache();
			notifyUnauthorizedIfSessionExpired('/auth/me', 401, 'unauthorized');
			expect(onUnauth).toHaveBeenCalledTimes(2);
		} finally {
			unregister();
		}
	});
});
