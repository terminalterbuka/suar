import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import TerminalPage from './+page.svelte';
import { getServer, type ServerResponse } from '$lib/api/client';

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
	});
});
