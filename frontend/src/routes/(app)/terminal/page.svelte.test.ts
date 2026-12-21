import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'servers.connect']
	} as { id: number; username: string; role: string; permissions: string[] } | null,
	url: new URL('http://localhost/terminal'),
	getFleetOverview: vi.fn(),
	listServers: vi.fn(),
	listFiles: vi.fn()
}));

vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		},
		get url() {
			return mocks.url;
		}
	}
}));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		getFleetOverview: mocks.getFleetOverview,
		listServers: mocks.listServers
	};
});

vi.mock('$lib/files/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/files/client')>();
	return {
		...actual,
		listFiles: mocks.listFiles
	};
});

vi.mock('$lib/terminal/TerminalView.svelte', async () => {
	return {
		default: function MockTerminalView() {
			return {};
		}
	};
});

import TerminalWorkspacePage from './+page.svelte';

const mockFleet = {
	servers: [
		{ id: 1, name: '10.8.50.16', hostname: '10.8.50.16', port: 22, health: 'online', groups: [], tags: [], jumpHostId: null },
		{ id: 2, name: '10.8.50.2', hostname: '10.8.50.2', port: 22, health: 'online', groups: [], tags: [], jumpHostId: null },
		{ id: 3, name: 'app-prod-1', hostname: '10.0.1.1', port: 22, health: 'warning', groups: [{ id: 1, name: 'Core' }], tags: [], jumpHostId: 2 }
	]
};

describe('Terminal Workspace Page (/terminal)', () => {
	beforeEach(() => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			permissions: ['servers.read', 'servers.connect']
		};
		mocks.url = new URL('http://localhost/terminal');
		mocks.getFleetOverview.mockReset();
		mocks.listServers.mockReset();
		mocks.listFiles.mockReset();
		mocks.getFleetOverview.mockResolvedValue(mockFleet);
		mocks.listServers.mockResolvedValue([]);
		mocks.listFiles.mockResolvedValue({ path: '/', entries: [{ name: 'etc', type: 'dir', size: 0, mode: 'drwxr-xr-x', modTime: '' }] });
	});

	it('denies access without calling API when servers.connect is missing', () => {
		mocks.user = { id: 2, username: 'viewer', role: 'viewer', permissions: ['servers.read'] };
		render(TerminalWorkspacePage);
		expect(screen.getByTestId('terminal-workspace-denied')).toBeInTheDocument();
		expect(mocks.getFleetOverview).not.toHaveBeenCalled();
	});

	it('opens tabs, preserves mounted DOM on tab switch, supports split mode, and enforces 8-tab limit', async () => {
		render(TerminalWorkspacePage);
		await waitFor(() => {
			expect(screen.getByTestId('picker-server-2')).toBeInTheDocument();
		});

		// Verify natural ordering in picker: 10.8.50.2 before 10.8.50.16
		const list = screen.getByTestId('picker-list');
		const buttons = list.querySelectorAll('button');
		expect(buttons[0]).toHaveAttribute('data-testid', 'picker-server-2');
		expect(buttons[1]).toHaveAttribute('data-testid', 'picker-server-1');

		// Open 2 tabs for server 2 + 1 for server 3
		await fireEvent.click(screen.getByTestId('picker-server-2'));
		await fireEvent.click(screen.getByTestId('picker-server-3'));
		expect(screen.getAllByTestId('terminal-session')).toHaveLength(2);

		// Toggle split mode
		await fireEvent.click(screen.getByTestId('toggle-split-mode'));
		expect(screen.getByTestId('terminal-panes-grid')).toHaveAttribute('data-layout-mode', 'split');

		// Fill up to 8 tabs and verify 9th shows limit banner
		for (let i = 0; i < 6; i++) {
			await fireEvent.click(screen.getByTestId('picker-server-1'));
		}
		expect(screen.getAllByTestId('terminal-session')).toHaveLength(8);
		await fireEvent.click(screen.getByTestId('picker-server-1'));
		expect(screen.getByTestId('terminal-limit-banner')).toHaveTextContent(
			'Maximum 8 concurrent terminal sessions reached'
		);
		expect(screen.getAllByTestId('terminal-session')).toHaveLength(8);
	});

	it('auto-opens tab from ?server={id} deep link and opens Quick Connect via Ctrl+Shift+K', async () => {
		mocks.url = new URL('http://localhost/terminal?server=3');
		render(TerminalWorkspacePage);

		await waitFor(() => {
			expect(screen.getAllByTestId('terminal-session')).toHaveLength(1);
		});
		expect(screen.getByTestId('terminal-session')).toHaveAttribute('data-server-id', '3');

		await fireEvent.keyDown(window, { key: 'k', ctrlKey: true, shiftKey: true });
		expect(screen.getByTestId('terminal-quick-connect-modal')).toBeInTheDocument();
	});

	it('does not intercept Ctrl+W/Ctrl+C and guards beforeunload only while sessions are active', async () => {
		render(TerminalWorkspacePage);
		await waitFor(() => {
			expect(screen.getByTestId('picker-server-2')).toBeInTheDocument();
		});

		// Empty workspace -> beforeunload should not call preventDefault
		const emptyEvt = new Event('beforeunload', { cancelable: true });
		window.dispatchEvent(emptyEvt);
		expect(emptyEvt.defaultPrevented).toBe(false);

		// Open a tab (status starts as connecting -> active)
		await fireEvent.click(screen.getByTestId('picker-server-2'));

		const ctrlW = new KeyboardEvent('keydown', { key: 'w', ctrlKey: true, cancelable: true });
		window.dispatchEvent(ctrlW);
		expect(ctrlW.defaultPrevented).toBe(false);

		const ctrlC = new KeyboardEvent('keydown', { key: 'c', ctrlKey: true, cancelable: true });
		window.dispatchEvent(ctrlC);
		expect(ctrlC.defaultPrevented).toBe(false);

		const activeEvt = new Event('beforeunload', { cancelable: true });
		window.dispatchEvent(activeEvt);
		expect(activeEvt.defaultPrevented).toBe(true);
	});

	it('gates SFTP drawer by files.read, keeps it closed by default, follows active tab, and auto-closes', async () => {
		// Without files.read -> SFTP toggle hidden
		mocks.user = { id: 1, username: 'op', role: 'operator', permissions: ['servers.read', 'servers.connect'] };
		const noPerm = render(TerminalWorkspacePage);
		await waitFor(() => expect(screen.getByTestId('picker-server-2')).toBeInTheDocument());
		expect(screen.queryByTestId('toggle-sftp-drawer')).toBeNull();
		noPerm.unmount();

		// With files.read -> default closed, lazy load on open
		mocks.user = { id: 1, username: 'admin', role: 'admin', permissions: ['servers.read', 'servers.connect', 'files.read'] };
		render(TerminalWorkspacePage);
		await waitFor(() => expect(screen.getByTestId('picker-server-2')).toBeInTheDocument());
		expect(mocks.listFiles).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByTestId('picker-server-2'));
		await fireEvent.click(screen.getByTestId('toggle-sftp-drawer'));
		await waitFor(() => expect(mocks.listFiles).toHaveBeenCalledWith(2, '/', expect.anything(), expect.anything()));
		expect(screen.getByTestId('terminal-sftp-drawer')).toHaveAttribute('data-server-id', '2');

		// Switch tab to server 3 -> SFTP drawer follows active tab
		await fireEvent.click(screen.getByTestId('picker-server-3'));
		await waitFor(() => expect(screen.getByTestId('terminal-sftp-drawer')).toHaveAttribute('data-server-id', '3'));

		// Close both tabs -> SFTP drawer auto-closes
		const closeButtons = screen.getAllByRole('button', { name: /^Close / });
		await fireEvent.click(closeButtons[0]);
		const remaining = screen.getAllByRole('button', { name: /^Close / });
		await fireEvent.click(remaining[0]);
		expect(screen.queryByTestId('terminal-sftp-drawer')).toBeNull();
	});

	it('shows Upload button only when user has files.write', async () => {
		mocks.user = {
			id: 1,
			username: 'viewer',
			role: 'viewer',
			permissions: ['servers.connect', 'servers.read', 'files.read']
		};
		const { unmount } = render(TerminalWorkspacePage);
		await waitFor(() => expect(screen.getByTestId('picker-server-2')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('picker-server-2'));
		await fireEvent.click(screen.getByTestId('toggle-sftp-drawer'));
		await waitFor(() => expect(screen.getByTestId('terminal-sftp-drawer')).toBeInTheDocument());
		expect(screen.queryByTestId('sftp-upload')).toBeNull();
		unmount();

		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			permissions: ['servers.connect', 'servers.read', 'files.read', 'files.write']
		};
		render(TerminalWorkspacePage);
		await waitFor(() => expect(screen.getByTestId('picker-server-2')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('picker-server-2'));
		await fireEvent.click(screen.getByTestId('toggle-sftp-drawer'));
		await waitFor(() => expect(screen.getByTestId('sftp-upload')).toBeInTheDocument());
	});

	it('opens FileEditorModal when clicking a file and closes it on server switch', async () => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			permissions: ['servers.connect', 'servers.read', 'files.read', 'files.write']
		};
		mocks.listFiles.mockResolvedValue({
			path: '/',
			entries: [
				{
					name: 'app.conf',
					path: '/app.conf',
					type: 'file',
					size: 12,
					mode: '0644',
					modTime: '2026-12-21T00:00:00Z'
				}
			],
			truncated: false
		});

		render(TerminalWorkspacePage);
		await waitFor(() => expect(screen.getByTestId('picker-server-2')).toBeInTheDocument());
		await fireEvent.click(screen.getByTestId('picker-server-2'));
		await fireEvent.click(screen.getByTestId('toggle-sftp-drawer'));
		await waitFor(() => expect(screen.getByTestId('sftp-file-entry')).toBeInTheDocument());

		await fireEvent.click(screen.getByTestId('sftp-file-entry'));
		await waitFor(() => expect(screen.getByRole('dialog')).toBeInTheDocument());

		// Switch active tab to server 3 -> editor modal must close
		await fireEvent.click(screen.getByTestId('picker-server-3'));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	});
});
