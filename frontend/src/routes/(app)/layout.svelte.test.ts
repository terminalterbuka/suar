import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet } from 'svelte';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import {
	ApiError,
	getCurrentUser,
	getVersion,
	logout,
	type CurrentUserWithPermissions,
	type VersionInfo
} from '$lib/api/client';
import AppShell from './+layout.svelte';
import Fleet from './+page.svelte';
import { load } from './+layout';
import { goto } from '$app/navigation';

let testUrl = new URL('http://suar.test/');
vi.mock('$app/state', () => ({
	page: { get url() { return testUrl; } }
}));
vi.mock('$app/navigation', () => ({ goto: vi.fn(), afterNavigate: vi.fn() }));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		logout: vi.fn(),
		getVersion: vi.fn(),
		getCurrentUser: vi.fn()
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
		'users.manage',
		'settings.manage'
	]
};

const children = createRawSnippet(() => ({
	render: () => '<p data-testid="shell-content">shell content</p>',
	setup: () => {}
}));

function renderShell(pathname = '/', permissions = user.permissions) {
	testUrl = new URL('http://suar.test' + pathname);
	return render(AppShell, { data: { user: { ...user, permissions } }, children });
}

function mainNav() {
	return screen.getByRole('navigation', { name: 'Main' });
}

beforeEach(() => {
	vi.mocked(goto).mockReset();
	vi.mocked(logout).mockReset();
	vi.mocked(getVersion).mockReset();
	vi.mocked(getCurrentUser).mockReset();
	vi.mocked(getVersion).mockResolvedValue({ version: '9.9.9' } as VersionInfo);
	testUrl = new URL('http://suar.test/');
});

describe('authenticated application shell', () => {
	it('renders the username and role with the page content', () => {
		renderShell();
		expect(screen.getAllByTestId('user-username').length).toBeGreaterThan(0);
		expect(screen.getByTestId('user-role')).toHaveTextContent('admin');
		expect(screen.getByTestId('shell-content')).toBeTruthy();
	});

	it('links Fleet, Servers and Settings to their routes', () => {
		renderShell();
		const nav = mainNav();
		expect(within(nav).getByRole('link', { name: /Fleet/i })).toHaveAttribute('href', '/');
		expect(within(nav).getByRole('link', { name: /Servers/i })).toHaveAttribute('href', '/servers');
		expect(within(nav).getByRole('link', { name: /Settings/i })).toHaveAttribute('href', '/settings');
	});

	it('hides Servers but keeps Fleet and Settings without servers.read', () => {
		renderShell('/', []);
		const nav = mainNav();
		expect(within(nav).queryByRole('link', { name: /Servers/i })).toBeNull();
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
		await expect(load()).resolves.toEqual({ user });
		expect(getCurrentUser).toHaveBeenCalledTimes(1);
	});

	it('redirects to login with the expired reason on 401', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(
			new ApiError(401, 'unauthorized', 'authentication required')
		);
		await expect(load()).rejects.toMatchObject({
			status: 302,
			location: '/login?reason=expired'
		});
	});

	it('keeps permission state in memory only', async () => {
		const setItem = vi.spyOn(Storage.prototype, 'setItem');
		vi.mocked(getCurrentUser).mockResolvedValue(user);
		await load();
		expect(setItem).not.toHaveBeenCalled();
		setItem.mockRestore();
	});
});
