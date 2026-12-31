import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet } from 'svelte';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import {
	ApiError,
	fetchApi,
	getCurrentUser,
	getVersion,
	logout,
	type CurrentUserWithPermissions,
	type VersionInfo
} from '$lib/api/client';
import AppShell from './+layout.svelte';
import Fleet from './+page.svelte';
import { load, type AppBootstrapIssue } from './+layout';
import { resetNavigationAdapters, setNavigationAdapters } from '$lib/auth/navigation';
import { markAuthenticatedSession } from '$lib/auth/session-marker';
import { goto, invalidateAll } from '$app/navigation';
import { resetThemeForTesting } from '$lib/theme.svelte';
import { getReleaseNotes, getUpdateStatus, ackReleaseNotes } from '$lib/api/updates';
import { notificationsStore } from '$lib/stores/notifications.svelte';
import { updatesStore } from '$lib/stores/updates.svelte';

let testUrl = new URL('http://suar.test/');
vi.mock('$app/state', () => ({
	page: { get url() { return testUrl; } }
}));
vi.mock('$app/navigation', () => ({
	goto: vi.fn(),
	afterNavigate: vi.fn(),
	invalidateAll: vi.fn()
}));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		logout: vi.fn(),
		getVersion: vi.fn(),
		getCurrentUser: vi.fn()
	};
});
vi.mock('$lib/api/updates', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/updates')>();
	return {
		...actual,
		getReleaseNotes: vi.fn(),
		ackReleaseNotes: vi.fn(),
		getUpdateStatus: vi.fn()
	};
});

const user: CurrentUserWithPermissions = {
	id: 1,
	username: 'admin',
	role: 'admin',
	createdAt: '2026-01-01T00:00:00Z',
	permissions: [
		'servers.read',
		'servers.create',
		'servers.update',
		'servers.delete',
		'servers.connect',
		'alerts.read',
		'alerts.manage',
		'runbooks.read',
		'runbooks.execute',
		'runbooks.manage',
		'users.manage',
		'ssh_keys.read',
		'ssh_keys.manage',
		'audit.read',
		'settings.manage'
	]
};

const children = createRawSnippet(() => ({
	render: () => '<p data-testid="shell-content">shell content</p>',
	setup: () => {}
}));

function renderShell(
	pathname = '/',
	permissions = user.permissions,
	bootstrapIssue: AppBootstrapIssue | null = null
) {
	testUrl = new URL('http://suar.test' + pathname);
	return render(AppShell, {
		data: { user: { ...user, permissions }, bootstrapIssue },
		children
	});
}

function mainNav() {
	return screen.getByRole('navigation', { name: 'Main' });
}

beforeEach(() => {
	vi.mocked(goto).mockReset();
	vi.mocked(invalidateAll).mockReset().mockResolvedValue(undefined);
	vi.mocked(logout).mockReset();
	vi.mocked(getVersion).mockReset();
	vi.mocked(getCurrentUser).mockReset();
	vi.mocked(getVersion).mockResolvedValue({ version: '9.9.9' } as VersionInfo);
	vi.mocked(getReleaseNotes).mockReset().mockResolvedValue({
		currentVersion: '2.8.1',
		lastSeenVersion: '2.8.1',
		hasUnseen: false,
		releases: []
	});
	vi.mocked(ackReleaseNotes).mockReset().mockResolvedValue({
		lastSeenVersion: '2.8.1',
		hasUnseen: false
	});
	vi.mocked(getUpdateStatus).mockReset().mockResolvedValue({
		enabled: true,
		status: 'up_to_date',
		currentVersion: '2.8.1',
		latestVersion: '2.8.1',
		updateAvailable: false
	});
	updatesStore.stop();
	notificationsStore.setRadarFullscreen(false);
	sessionStorage.clear();
	localStorage.clear();
	resetThemeForTesting();
	testUrl = new URL('http://suar.test/');
});

describe('authenticated application shell', () => {
	it('renders the username and role with the page content', () => {
		renderShell();
		expect(screen.getAllByTestId('user-username').length).toBeGreaterThan(0);
		expect(screen.getByTestId('user-role')).toHaveTextContent('admin');
		expect(screen.getByTestId('shell-content')).toBeTruthy();
	});

	it('links Fleet, Servers, Alerts and Settings to their routes', () => {
		renderShell();
		const nav = mainNav();
		expect(within(nav).getByRole('link', { name: /Fleet/i })).toHaveAttribute('href', '/');
		expect(within(nav).getByRole('link', { name: /Servers/i })).toHaveAttribute('href', '/servers');
		expect(within(nav).getByRole('link', { name: /Security/i })).toHaveAttribute('href', '/security');
		expect(within(nav).getByRole('link', { name: /Alerts/i })).toHaveAttribute('href', '/alerts');
		expect(within(nav).getByRole('link', { name: /Terminal/i })).toHaveAttribute('href', '/terminal');
		expect(within(nav).getByRole('link', { name: /Radar/i })).toHaveAttribute('href', '/radar');
		expect(within(nav).getByRole('link', { name: /Probes/i })).toHaveAttribute('href', '/probes');
		expect(within(nav).getByRole('link', { name: /Runbooks/i })).toHaveAttribute('href', '/runbooks');
		expect(within(nav).getByRole('link', { name: /Users/i })).toHaveAttribute('href', '/users');
		expect(within(nav).getByRole('link', { name: /SSH Keys/i })).toHaveAttribute('href', '/ssh-keys');
		expect(within(nav).getByRole('link', { name: /Audit Events/i })).toHaveAttribute('href', '/audit');
		expect(within(nav).getByRole('link', { name: /Settings/i })).toHaveAttribute('href', '/settings');
	});

	it('hides Users and Audit Events for operator and viewer roles without those permissions', () => {
		renderShell('/', ['servers.read', 'servers.connect', 'alerts.read', 'logs.read', 'files.read', 'ssh_keys.read']);
		const nav = mainNav();
		expect(within(nav).getByRole('link', { name: /Alerts/i })).toHaveAttribute('href', '/alerts');
		expect(within(nav).getByRole('link', { name: /Terminal/i })).toHaveAttribute('href', '/terminal');
		expect(within(nav).getByRole('link', { name: /Radar/i })).toHaveAttribute('href', '/radar');
		expect(within(nav).getByRole('link', { name: /SSH Keys/i })).toHaveAttribute('href', '/ssh-keys');
		expect(within(nav).queryByRole('link', { name: /Users/i })).toBeNull();
		expect(within(nav).queryByRole('link', { name: /Audit Events/i })).toBeNull();
		expect(within(nav).getByRole('link', { name: /Settings/i })).toBeTruthy();
	});

	it('hides SSH Keys without ssh_keys.read permission', () => {
		renderShell('/', ['servers.read', 'alerts.read']);
		const nav = mainNav();
		expect(within(nav).queryByRole('link', { name: /SSH Keys/i })).toBeNull();
	});

	it('omits tagline from brand header and keeps sticky NetBird sidebar with bottom-pinned system links', () => {
		const { container } = renderShell();
		expect(screen.queryByText(/Observe\. Access\. Operate\./i)).toBeNull();

		const aside = container.querySelector('aside');
		expect(aside).toBeTruthy();
		expect(aside?.className).toContain('sticky');
		expect(aside?.className).toContain('h-[calc(100vh-3.5rem)]');

		const bottomNav = screen.getByTestId('sidebar-bottom-nav');
		expect(within(bottomNav).getByRole('link', { name: /Audit Events/i })).toHaveAttribute('href', '/audit');
		expect(within(bottomNav).getByRole('link', { name: /Settings/i })).toHaveAttribute('href', '/settings');
	});

	it('hides Access group header when neither users.manage nor ssh_keys.read is granted', () => {
		renderShell('/', ['servers.read', 'alerts.read']);
		const nav = mainNav();
		expect(within(nav).queryByText('Access')).toBeNull();
		const bottomNav = screen.getByTestId('sidebar-bottom-nav');
		expect(within(bottomNav).queryByRole('link', { name: /Audit Events/i })).toBeNull();
		expect(within(bottomNav).getByRole('link', { name: /Settings/i })).toBeTruthy();
	});

	it('hides Servers, Alerts and Runbooks without read permissions', () => {
		renderShell('/', []);
		const nav = mainNav();
		expect(within(nav).queryByRole('link', { name: /Radar/i })).toBeNull();
		expect(within(nav).queryByRole('link', { name: /Terminal/i })).toBeNull();
		expect(within(nav).queryByRole('link', { name: /Servers/i })).toBeNull();
		expect(within(nav).queryByRole('link', { name: /Alerts/i })).toBeNull();
		expect(within(nav).queryByRole('link', { name: /Probes/i })).toBeNull();
		expect(within(nav).queryByRole('link', { name: /Runbooks/i })).toBeNull();
		expect(within(nav).getByRole('link', { name: /Fleet/i })).toBeTruthy();
		expect(within(nav).getByRole('link', { name: /Settings/i })).toBeTruthy();
	});

	it('shows the running version in the sidebar', async () => {
		renderShell();
		await waitFor(() => {
			expect(screen.getByTestId('app-version')).toHaveTextContent('v9.9.9');
		});
	});

	it('signs out and returns to the login page', async () => {
		vi.mocked(logout).mockResolvedValue(undefined);
		renderShell();
		fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]);
		await waitFor(() => expect(vi.mocked(logout)).toHaveBeenCalled());
		expect(sessionStorage.getItem('suar:had-session')).toBeNull();
		await waitFor(() =>
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/login', { replaceState: true })
		);
	});

	it('returns to the login page even when the logout request fails', async () => {
		vi.mocked(logout).mockRejectedValue(new ApiError(0, 'network_error', 'offline'));
		renderShell();
		fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]);
		await waitFor(() =>
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/login', { replaceState: true })
		);
	});

	it('collapses and expands the sidebar and persists state', async () => {
		renderShell();
		const collapseBtn = screen.getByRole('button', { name: 'Collapse sidebar' });
		expect(collapseBtn).toHaveAttribute('aria-expanded', 'true');

		await fireEvent.click(collapseBtn);
		expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute('aria-expanded', 'false');
		expect(localStorage.getItem('suar-sidebar-collapsed')).toBe('1');
		const alertsLink = within(mainNav()).getByRole('link', { name: 'Alerts' });
		expect(alertsLink).toHaveAttribute('title', 'Alerts');
		expect(alertsLink).toHaveAttribute('aria-label', 'Alerts');

		await fireEvent.click(screen.getByRole('button', { name: 'Expand sidebar' }));
		expect(screen.getByRole('button', { name: 'Collapse sidebar' })).toHaveAttribute('aria-expanded', 'true');
		expect(localStorage.getItem('suar-sidebar-collapsed')).toBe('0');
	});

	it('switches theme from the top bar theme group', async () => {
		renderShell();
		const group = screen.getByRole('group', { name: 'Theme' });
		await fireEvent.click(within(group).getByRole('button', { name: 'Dark' }));
		expect(document.documentElement.classList.contains('dark')).toBe(true);
		expect(localStorage.getItem('suar-theme')).toBe('dark');

		await fireEvent.click(within(group).getByRole('button', { name: 'Light' }));
		expect(document.documentElement.classList.contains('dark')).toBe(false);
		expect(localStorage.getItem('suar-theme')).toBe('light');
	});

	it('renders the help menu trigger button in the topbar', () => {
		renderShell();
		const helpButton = screen.getByRole('button', { name: 'Help and support' });
		expect(helpButton).toBeTruthy();
		expect(helpButton).toHaveAttribute('aria-haspopup', 'menu');
		expect(helpButton).toHaveAttribute('aria-expanded', 'false');
	});
});

describe('active navigation state', () => {
	const currentLabel = () => {
		const nav = mainNav();
		return Array.from(nav.querySelectorAll('[aria-current="page"]'))
			.map((el) => el.textContent?.trim())
			.join(',');
	};

	it('activates only Fleet on /', () => {
		renderShell('/');
		expect(currentLabel()).toBe('Fleet');
	});

	it('activates Servers on /servers', () => {
		renderShell('/servers');
		expect(currentLabel()).toBe('Servers');
	});

	it('activates Servers on a server detail route', () => {
		renderShell('/servers/42');
		expect(currentLabel()).toBe('Servers');
	});

	it('activates Settings on its route', () => {
		renderShell('/settings');
		expect(currentLabel()).toBe('Settings');
	});

	it('activates Alerts on /alerts', () => {
		renderShell('/alerts');
		expect(currentLabel()).toBe('Alerts');
	});

	it('activates Runbooks on /runbooks', () => {
		renderShell('/runbooks');
		expect(currentLabel()).toBe('Runbooks');
	});

	it('activates Users on /users', () => {
		renderShell('/users');
		expect(currentLabel()).toBe('Users');
	});

	it('activates SSH Keys on /ssh-keys', () => {
		renderShell('/ssh-keys');
		expect(currentLabel()).toBe('SSH Keys');
	});

	it('activates Audit Events on /audit', () => {
		renderShell('/audit');
		expect(currentLabel()).toBe('Audit Events');
	});

	it('does not match unrelated paths by substring', () => {
		renderShell('/server-tools');
		expect(currentLabel()).toBe('');
	});

	it('does not mark any link active on an unknown route', () => {
		renderShell('/unknown');
		expect(currentLabel()).toBe('');
	});
});

describe('fleet placeholder', () => {
	it('renders the Fleet heading without service health content', () => {
		render(Fleet);
		expect(screen.getByRole('heading', { name: 'Fleet' })).toBeTruthy();
		expect(screen.queryByText('Service health')).toBeNull();
	});

	it('does not call the API just to fill the shell', () => {
		render(Fleet);
		expect(vi.mocked(getVersion)).not.toHaveBeenCalled();
	});
});

describe('route-group guard (load)', () => {
	it('returns the user with backend-computed permissions from /auth/me', async () => {
		vi.mocked(getCurrentUser).mockResolvedValue(user);
		await expect(load()).resolves.toEqual({ user, bootstrapIssue: null });
		expect(getCurrentUser).toHaveBeenCalledTimes(1);
	});

	it('redirects an anonymous 401 to plain login without an expired reason', async () => {
		sessionStorage.clear();
		vi.mocked(getCurrentUser).mockRejectedValue(
			new ApiError(401, 'unauthorized', 'authentication required')
		);
		await expect(load()).rejects.toMatchObject({
			status: 302,
			location: '/login'
		});
	});

	it('redirects a previously authenticated 401 to login with the expired reason', async () => {
		vi.mocked(getCurrentUser).mockResolvedValue(user);
		markAuthenticatedSession(); // this tab authenticated earlier
		vi.mocked(getCurrentUser).mockRejectedValue(
			new ApiError(401, 'unauthorized', 'authentication required')
		);
		await expect(load()).rejects.toMatchObject({
			status: 302,
			location: '/login?reason=expired'
		});
	});

	it('returns a controlled network bootstrap issue instead of redirecting or throwing', async () => {
		sessionStorage.clear();
		vi.mocked(getCurrentUser).mockRejectedValue(
			new ApiError(0, 'network_error', 'Unable to reach the Suar API')
		);
		await expect(load()).resolves.toEqual({ user: null, bootstrapIssue: 'network' });
	});

	it('returns a controlled service bootstrap issue on 5xx errors', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(
			new ApiError(503, 'service_unavailable', 'database down')
		);
		await expect(load()).resolves.toEqual({ user: null, bootstrapIssue: 'service' });
	});

	it('returns an unexpected bootstrap issue on non-401 4xx errors', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(
			new ApiError(403, 'forbidden', 'access denied')
		);
		await expect(load()).resolves.toEqual({ user: null, bootstrapIssue: 'unexpected' });
	});

	it('re-throws non-ApiError errors to preserve SvelteKit redirects', async () => {
		const boom = new Error('redirect or unexpected');
		vi.mocked(getCurrentUser).mockRejectedValue(boom);
		await expect(load()).rejects.toBe(boom);
	});

	it('keeps permission state in memory only', async () => {
		const setItem = vi.spyOn(Storage.prototype, 'setItem');
		vi.mocked(getCurrentUser).mockResolvedValue(user);
		await load();
		expect(setItem).not.toHaveBeenCalled();
		setItem.mockRestore();
	});
});

describe('bootstrap recovery card', () => {
	it.each([
		['network', /Connection unavailable/],
		['service', /temporarily unavailable/],
		['unexpected', /Unable to verify your session/]
	] as const)('renders safe recovery UI for %s issue without shell content or version probe', async (issue, pattern) => {
		render(AppShell, { data: { user: null, bootstrapIssue: issue }, children });

		const alert = screen.getByTestId('app-bootstrap-error');
		expect(alert.getAttribute('role')).toBe('alert');
		expect(alert.textContent).toMatch(pattern);
		expect(alert.textContent).not.toMatch(/503|403|\/api\/v1/);
		expect(screen.queryByTestId('shell-content')).toBeNull();
		expect(vi.mocked(getVersion)).not.toHaveBeenCalled();

		expect(screen.getByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/login');
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(vi.mocked(invalidateAll)).toHaveBeenCalledTimes(1);
	});
});

describe('global 401 session expiry handling', () => {
	it('clears session marker and redirects to /login?reason=expired when an API call returns 401 unauthorized', async () => {
		const assign = vi.fn();
		setNavigationAdapters({ assign });
		try {
			markAuthenticatedSession();
			renderShell('/');

			const fetch401 = vi.fn(async () =>
				new Response(
					JSON.stringify({ error: { code: 'unauthorized', message: 'authentication required' } }),
					{ status: 401, headers: { 'Content-Type': 'application/json' } }
				)
			);
			await expect(fetchApi('/servers', fetch401)).rejects.toMatchObject({ status: 401 });

			await waitFor(() => {
				expect(assign).toHaveBeenCalledWith('/login?reason=expired');
			});
			expect(sessionStorage.getItem('suar:had-session')).toBeNull();
		} finally {
			resetNavigationAdapters();
		}
	});

	it('does NOT redirect with ?reason=expired when manual Sign out is clicked even if an in-flight request returns 401', async () => {
		markAuthenticatedSession();
		let resolveLogout!: () => void;
		vi.mocked(logout).mockImplementation(
			() =>
				new Promise<void>((resolve) => {
					resolveLogout = resolve;
				})
		);
		const expiredEvents: Event[] = [];
		const onExpired = (e: Event) => expiredEvents.push(e);
		window.addEventListener('suar:session-expired', onExpired);

		try {
			renderShell('/');
			fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]);

			const fetch401 = vi.fn(async () =>
				new Response(
					JSON.stringify({ error: { code: 'unauthorized', message: 'authentication required' } }),
					{ status: 401, headers: { 'Content-Type': 'application/json' } }
				)
			);
			await expect(fetchApi('/fleet/overview', fetch401)).rejects.toMatchObject({ status: 401 });

			resolveLogout();
			await waitFor(() => {
				expect(vi.mocked(goto)).toHaveBeenCalledWith('/login', { replaceState: true });
			});
			expect(vi.mocked(goto)).not.toHaveBeenCalledWith('/login?reason=expired', expect.anything());
			expect(expiredEvents).toHaveLength(0);
		} finally {
			window.removeEventListener('suar:session-expired', onExpired);
		}
	});

	it('shows What\'s new indicator when unseen, admin-only update pill, and suppresses both in fullscreen Radar', async () => {
		vi.mocked(getReleaseNotes).mockResolvedValue({
			currentVersion: '2.8.1',
			lastSeenVersion: '2.8.0',
			hasUnseen: true,
			current: {
				version: '2.8.1',
				date: '2026-12-25',
				title: 'Hardening',
				highlights: [{ category: 'Security', text: 'Hardened RBAC' }]
			},
			releases: []
		});
		vi.mocked(getUpdateStatus).mockResolvedValue({
			enabled: true,
			status: 'update_available',
			currentVersion: '2.8.1',
			latestVersion: '2.9.0',
			releaseUrl: 'https://github.com/terminalterbuka/suar/releases/tag/v2.9.0',
			updateAvailable: true
		});

		// 1. Admin sees both What's new indicator and update-available pill.
		const rAdmin = renderShell('/');
		await waitFor(() => {
			expect(screen.getByTestId('sidebar-whats-new-indicator')).toBeTruthy();
			expect(screen.getByTestId('sidebar-update-available')).toHaveTextContent('v2.9.0 available');
		});

		// 2. Fullscreen Radar suppresses both indicators.
		notificationsStore.setRadarFullscreen(true);
		await waitFor(() => {
			expect(screen.queryByTestId('sidebar-whats-new-indicator')).toBeNull();
			expect(screen.queryByTestId('sidebar-update-available')).toBeNull();
		});
		notificationsStore.setRadarFullscreen(false);
		rAdmin.unmount();

		// 3. Viewer sees What's new indicator, NEVER sees admin update pill, and triggers 0 update-status calls.
		updatesStore.stop();
		vi.mocked(getUpdateStatus).mockClear();
		const rViewer = render(AppShell, {
			data: {
				user: { ...user, id: 2, username: 'viewer', role: 'viewer' },
				bootstrapIssue: null
			},
			children
		});
		await waitFor(() => {
			expect(screen.getByTestId('sidebar-whats-new-indicator')).toBeTruthy();
		});
		expect(screen.queryByTestId('sidebar-update-available')).toBeNull();
		expect(getUpdateStatus).not.toHaveBeenCalled();
		rViewer.unmount();
	});

	it('renders the external Documentation link in both expanded and collapsed sidebar states', async () => {
		renderShell('/');
		const docsLink = screen.getByTestId('sidebar-docs-link');
		expect(docsLink).toHaveAttribute('href', 'https://suar.terminalterbuka.com/docs/');
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
		expect(docsLink).toHaveAttribute('title', 'Documentation');

		await fireEvent.click(screen.getByRole('button', { name: 'Collapse sidebar' }));
		expect(screen.getByTestId('sidebar-docs-link')).toHaveAttribute('aria-label', 'Documentation');
	});
});
