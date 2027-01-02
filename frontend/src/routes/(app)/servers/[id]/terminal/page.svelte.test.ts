import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import TerminalPage from './+page.svelte';
import { getServer, type ServerResponse } from '$lib/api/client';
import { listApprovals } from '$lib/api/approvals';
import { goto } from '$app/navigation';

let mockUser = $state({
	id: 1,
	username: 'admin',
	role: 'admin',
	permissions: ['servers.read', 'servers.connect']
});
const mockParams = $state({ id: '42' });

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$app/state', () => ({
	page: {
		get params() {
			return mockParams;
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

vi.mock('$lib/api/approvals', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/approvals')>();
	return { ...actual, listApprovals: vi.fn() };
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
	mockParams.id = '42';
	mockUser = {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'servers.connect']
	};
	vi.mocked(goto).mockReset();
	vi.mocked(getServer).mockReset().mockResolvedValue(sampleServer);
	vi.mocked(listApprovals)
		.mockReset()
		.mockResolvedValue({ requests: [], summary: { pending_count: 0, active_grants_count: 0 } });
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

	it('shows JIT Approval Required banner when enforced for admin without grant and opens RequestJITModal', async () => {
		vi.mocked(getServer).mockResolvedValue({
			...sampleServer,
			jit_approval_required: true,
			jit_max_duration_minutes: 45,
			jit_enforce_for_admins: true
		});
		render(TerminalPage);

		const banner = await screen.findByTestId('terminal-jit-required-banner');
		expect(banner).toHaveTextContent('up to 45 minutes');
		expect(screen.queryByTestId('terminal-tabs')).toBeNull();

		await fireEvent.click(screen.getByTestId('terminal-request-jit-btn'));
		expect(await screen.findByTestId('request-jit-modal')).toBeTruthy();
	});

	it('unlocks terminal when an active webssh JIT grant exists for the current user', async () => {
		vi.mocked(getServer).mockResolvedValue({
			...sampleServer,
			jit_approval_required: true,
			jit_max_duration_minutes: 60,
			jit_enforce_for_admins: true
		});
		vi.mocked(listApprovals).mockResolvedValue({
			requests: [
				{
					id: 88,
					kind: 'jit_access',
					status: 'approved',
					requester_user_id: 1,
					target_server_ids: [42],
					capabilities: ['webssh'],
					reason: 'Approved break-glass',
					payload_summary: {},
					payload_digest: '',
					requested_duration_minutes: 30,
					pending_expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
					grant_expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
					created_at: new Date().toISOString(),
					updated_at: new Date().toISOString()
				}
			],
			summary: { pending_count: 0, active_grants_count: 1 }
		});
		render(TerminalPage);

		await waitFor(() => {
			expect(screen.getByTestId('terminal-tabs')).toHaveAttribute('data-server-id', '42');
		});
		expect(screen.queryByTestId('terminal-jit-required-banner')).toBeNull();
	});

	it('blocks viewer before calling getServer and reloads reactively when params.id changes', async () => {
		mockUser = {
			id: 9,
			username: 'viewer',
			role: 'viewer',
			permissions: ['servers.read']
		};
		const viewerView = render(TerminalPage);
		expect(await screen.findByTestId('terminal-access-denied')).toBeTruthy();
		expect(vi.mocked(getServer)).not.toHaveBeenCalled();
		viewerView.unmount();

		// Switching server ID reloads cleanly for authorized user.
		mockUser = {
			id: 1,
			username: 'admin',
			role: 'admin',
			permissions: ['servers.read', 'servers.connect']
		};
		vi.mocked(getServer)
			.mockResolvedValueOnce(sampleServer)
			.mockResolvedValueOnce({ ...sampleServer, id: 77, name: 'edge-77' });
		render(TerminalPage);
		await waitFor(() => {
			expect(screen.getByTestId('terminal-tabs')).toHaveAttribute('data-server-id', '42');
		});

		mockParams.id = '77';
		await waitFor(() => {
			expect(screen.getByTestId('terminal-tabs')).toHaveAttribute('data-server-id', '77');
		});
	});
});
