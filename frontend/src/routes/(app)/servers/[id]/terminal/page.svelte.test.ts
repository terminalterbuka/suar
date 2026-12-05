import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import TerminalPage from './+page.svelte';
import { getServer, type ServerResponse } from '$lib/api/client';
import { goto } from '$app/navigation';

const mockUser = {
	id: 1,
	username: 'admin',
	role: 'admin',
	permissions: ['servers.read', 'servers.connect']
};

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$app/state', () => ({
	page: {
		get params() {
			return { id: '42' };
		},
		get data() {
			return { user: mockUser };
		}
	}
}));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, getServer: vi.fn() };
});

vi.mock('$lib/terminal/TerminalTabs.svelte', async () => ({
	default: (await import('./terminal-tabs-stub.svelte')).default
}));

const sampleServer: ServerResponse = {
	id: 42,
	name: 'web-prod-01',
	hostname: '10.0.0.10',
	port: 22,
	username: 'root',
	authMethod: 'ssh_key',
	credentialStatus: 'ok',
	hostKeyStatus: 'trusted',
	hostKeyAddedAt: '2026-11-15T00:00:00Z',
	os: 'Debian 13',
	kernel: '6.12.0',
	architecture: 'x86_64',
	remoteHostname: 'web-prod-01',
	status: 'reachable',
	lastTestedAt: '2026-11-15T01:00:00Z',
	createdAt: '2026-11-15T00:00:00Z',
	updatedAt: '2026-11-15T00:00:00Z'
};

beforeEach(() => {
	vi.mocked(goto).mockReset();
	vi.mocked(getServer).mockReset().mockResolvedValue(sampleServer);
});

describe('terminal page', () => {
	it('renders the heading, navigation and the terminal tab workspace', async () => {
		render(TerminalPage);

		await waitFor(() => {
			expect(screen.getByRole('heading', { level: 1, name: 'Interactive terminal' })).toBeTruthy();
			expect(screen.getByRole('button', { name: 'Back to server' })).toBeTruthy();
			expect(screen.getByTestId('terminal-tabs')).toHaveAttribute('data-server-id', '42');
		});
		expect(screen.queryByTestId('terminal-preflight-blocked')).toBeNull();
	});

	it('blocks terminal when host key is untrusted and links to server configuration', async () => {
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, hostKeyStatus: 'untrusted' });
		render(TerminalPage);

		const notice = await screen.findByTestId('terminal-preflight-blocked');
		expect(notice.textContent).toContain('Host key not trusted');
		expect(notice.textContent).toContain('untrusted');
		expect(screen.queryByTestId('terminal-tabs')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Go to server configuration' }));
		expect(goto).toHaveBeenCalledWith('/servers/42');
	});

	it('blocks terminal when host key has changed', async () => {
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, hostKeyStatus: 'changed' });
		render(TerminalPage);

		const notice = await screen.findByTestId('terminal-preflight-blocked');
		expect(notice.textContent).toContain('Host key changed');
		expect(notice.textContent).toContain('changed');
		expect(screen.queryByTestId('terminal-tabs')).toBeNull();
	});

	it('blocks terminal when credentials are unset', async () => {
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, credentialStatus: 'unset' });
		render(TerminalPage);

		const notice = await screen.findByTestId('terminal-preflight-blocked');
		expect(notice.textContent).toContain('Credentials not configured');
		expect(notice.textContent).toContain('unset');
		expect(screen.queryByTestId('terminal-tabs')).toBeNull();
	});

	it('blocks terminal when credentials are unavailable', async () => {
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, credentialStatus: 'unavailable' });
		render(TerminalPage);

		const notice = await screen.findByTestId('terminal-preflight-blocked');
		expect(notice.textContent).toContain('Credentials unavailable');
		expect(notice.textContent).toContain('vault encryption key');
		expect(screen.queryByTestId('terminal-tabs')).toBeNull();
	});
});
