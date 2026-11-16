import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet } from 'svelte';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import {
	ApiError,
	getCurrentUser,
	getHealth,
	getVersion,
	logout,
	type CurrentUserWithPermissions,
	type HealthReport,
	type VersionInfo
} from '$lib/api/client';
import AppShell from './+layout.svelte';
import Dashboard from './+page.svelte';
import { load } from './+layout';
import { goto } from '$app/navigation';

vi.mock('$app/state', () => ({
	page: { get url() { return testUrl; } }
}));
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		logout: vi.fn(),
		getHealth: vi.fn(),
		getVersion: vi.fn(),
		getCurrentUser: vi.fn()
	};
});

const testUrl = new URL('http://suar.test/');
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
	// createRawSnippet expects a render() that returns one root element.
	render: () => '<p data-testid="shell-content">shell content</p>',
	setup: () => {}
}));

beforeEach(() => {
	vi.mocked(goto).mockReset();
	vi.mocked(logout).mockReset();
	vi.mocked(getVersion).mockReset();
	vi.mocked(getHealth).mockReset();
	vi.mocked(getCurrentUser).mockReset();
	// Default so shell tests without explicit version mocks still resolve.
	vi.mocked(getVersion).mockResolvedValue({ version: '9.9.9' } as VersionInfo);
});

describe('authenticated application shell', () => {
	it('renders the username and role with the page content', () => {
		render(AppShell, { data: { user }, children });
		expect(screen.getAllByTestId('user-username').length).toBeGreaterThan(0);
		expect(screen.getByTestId('user-role')).toHaveTextContent('admin');
		expect(screen.getByTestId('shell-content')).toBeTruthy();
	});

	it('renders Servers nav link when user has servers.read permission', () => {
		render(AppShell, { data: { user }, children });
		expect(screen.getByRole('link', { name: /Servers/i })).toBeTruthy();
	});

	it('hides Servers nav link when user lacks servers.read permission', () => {
		const viewerWithoutServers = { ...user, permissions: [] };
		render(AppShell, { data: { user: viewerWithoutServers }, children });
		expect(screen.queryByRole('link', { name: /Servers/i })).toBeNull();
	});

	it('shows the running version in the sidebar', async () => {
		vi.mocked(getVersion).mockResolvedValue({ version: '9.9.9' } as VersionInfo);
		render(AppShell, { data: { user }, children });
		await waitFor(() => {
			expect(screen.getByTestId('app-version')).toHaveTextContent('v9.9.9');
		});
	});

	it('signs out and returns to the login page', async () => {
		vi.mocked(logout).mockResolvedValue(undefined);
		render(AppShell, { data: { user }, children });

		fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]);
		await waitFor(() => {
			expect(vi.mocked(logout)).toHaveBeenCalled();
		});
		await waitFor(() => {
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/login', { replaceState: true });
		});
	});

	it('returns to the login page even when the logout request fails', async () => {
		vi.mocked(logout).mockRejectedValue(new ApiError(0, 'network_error', 'offline'));
		render(AppShell, { data: { user }, children });

		fireEvent.click(screen.getAllByRole('button', { name: 'Sign out' })[0]);
		await waitFor(() => {
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/login', { replaceState: true });
		});
	});
});

describe('dashboard', () => {
	it('renders service health once loaded', async () => {
		vi.mocked(getVersion).mockResolvedValue({
			name: 'Suar', version: '9.9.9', commit: 'abc', buildDate: 'x', goVersion: 'go'
		});
		const report: HealthReport = {
			status: 'ok',
			checks: { database: { status: 'ok' } },
			time: '2026-01-01T00:00:00Z'
		};
		vi.mocked(getHealth).mockResolvedValue(report);
		render(Dashboard);

		await waitFor(() => {
			expect(screen.getByRole('heading', { name: 'Dashboard' })).toBeTruthy();
		});
		await waitFor(() => {
			expect(screen.getByText('database')).toBeTruthy();
		});
	});

	it('shows an error state when the API fails', async () => {
		vi.mocked(getHealth).mockRejectedValue(new ApiError(503, 'unavailable', 'database down'));
		vi.mocked(getVersion).mockRejectedValue(new ApiError(0, 'network_error', 'offline'));
		render(Dashboard);

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('database down');
		});
	});

	it('redirects to the login page when the session has expired', async () => {
		vi.mocked(getHealth).mockRejectedValue(new ApiError(401, 'unauthorized', 'authentication required'));
		vi.mocked(getVersion).mockRejectedValue(new ApiError(401, 'unauthorized', 'authentication required'));
		render(Dashboard);

		await waitFor(() => {
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/login?reason=expired');
		});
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
		// Permissions are display state derived from the backend on every
		// navigation; nothing about them may be written to browser storage.
		const setItem = vi.spyOn(Storage.prototype, 'setItem');
		vi.mocked(getCurrentUser).mockResolvedValue(user);

		await load();

		expect(setItem).not.toHaveBeenCalled();
		setItem.mockRestore();
	});
});
