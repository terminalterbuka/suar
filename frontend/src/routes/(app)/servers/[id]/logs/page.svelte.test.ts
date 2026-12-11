import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import LogsPage from './+page.svelte';
import {
	getServer,
	getServerCapabilities,
	type Capability,
	type ServerResponse
} from '$lib/api/client';
import { getLogSnapshot, listLogTargets } from '$lib/logs/client';
import type { LogSnapshotResponse, LogTargetsResponse } from '$lib/logs/types';
import { goto } from '$app/navigation';

class FakeWebSocket extends EventTarget {
	static instances: FakeWebSocket[] = [];

	readyState = 0;
	sent: string[] = [];
	closeCalls: Array<{ code?: number; reason?: string }> = [];

	constructor(readonly url: string) {
		super();
		FakeWebSocket.instances.push(this);
	}

	send(data: string): void {
		this.sent.push(data);
	}

	close(code?: number, reason?: string): void {
		this.closeCalls.push({ code, reason });
		this.readyState = 3;
	}

	emitOpen(): void {
		this.readyState = 1;
		this.dispatchEvent(new Event('open'));
	}

	emitMessage(payload: unknown): void {
		this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(payload) }));
	}

	emitClose(code: number, reason = ''): void {
		this.readyState = 3;
		this.dispatchEvent(new CloseEvent('close', { code, reason }));
	}
}

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'logs.read']
	},
	url: new URL('http://suar.test/servers/42/logs')
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$app/state', () => ({
	page: {
		get params() {
			return { id: '42' };
		},
		get url() {
			return mocks.url;
		},
		get data() {
			return { user: mocks.user };
		}
	}
}));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		getServer: vi.fn(),
		getServerCapabilities: vi.fn()
	};
});

vi.mock('$lib/logs/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/logs/client')>();
	return {
		...actual,
		listLogTargets: vi.fn(),
		getLogSnapshot: vi.fn()
	};
});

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

const sampleCapabilities: Capability[] = [
	{ capability: 'journalctl', available: true, version: 'systemd 255' },
	{ capability: 'docker', available: true, version: '27.1.1' },
	{ capability: 'podman', available: false, version: null }
];

function makeTargets(overrides: Partial<LogTargetsResponse> = {}): LogTargetsResponse {
	return {
		source: 'journald',
		available: true,
		unavailableReason: '',
		message: '',
		targets: [
			{ id: 'nginx.service', name: 'nginx.service', state: 'running', status: 'active', detail: '' }
		],
		truncated: false,
		...overrides
	};
}

function makeSnapshot(overrides: Partial<LogSnapshotResponse> = {}): LogSnapshotResponse {
	return {
		source: 'journald',
		target: '',
		available: true,
		unavailableReason: '',
		message: '',
		lines: [
			{ timestamp: '2026-12-10T01:00:00Z', stream: 'stdout', text: 'Nginx worker started' },
			{ timestamp: '2026-12-10T01:00:01Z', stream: 'stderr', text: 'Upstream timeout warning' },
			{ timestamp: '2026-12-10T01:00:02Z', stream: 'stdout', text: 'Healthcheck OK' }
		],
		truncated: false,
		fetchedAt: '2026-12-10T01:00:03Z',
		...overrides
	};
}

beforeEach(() => {
	FakeWebSocket.instances = [];
	vi.stubGlobal('WebSocket', FakeWebSocket);
	mocks.url = new URL('http://suar.test/servers/42/logs');
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'logs.read']
	};
	vi.mocked(goto).mockReset();
	vi.mocked(getServer).mockReset().mockResolvedValue(sampleServer);
	vi.mocked(getServerCapabilities).mockReset().mockResolvedValue(sampleCapabilities);
	vi.mocked(listLogTargets).mockReset().mockResolvedValue(makeTargets());
	vi.mocked(getLogSnapshot).mockReset().mockResolvedValue(makeSnapshot());
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('server logs page', () => {
	it('denies access for viewer without logs.read and never calls log endpoints', async () => {
		mocks.user = {
			id: 2,
			username: 'viewer',
			role: 'viewer',
			permissions: ['servers.read']
		};

		render(LogsPage);

		const denied = await screen.findByTestId('logs-access-denied');
		expect(denied.textContent).toContain('Access denied');
		expect(getServer).not.toHaveBeenCalled();
		expect(listLogTargets).not.toHaveBeenCalled();
		expect(getLogSnapshot).not.toHaveBeenCalled();
	});

	it('allows operator with logs.read to load targets and snapshot', async () => {
		mocks.user = {
			id: 3,
			username: 'op',
			role: 'operator',
			permissions: ['servers.read', 'logs.read']
		};

		render(LogsPage);

		await waitFor(() => {
			expect(screen.getByRole('heading', { level: 1, name: 'Server logs' })).toBeTruthy();
			expect(screen.getByText('Nginx worker started')).toBeTruthy();
			expect(screen.getByText('Upstream timeout warning')).toBeTruthy();
		});
		expect(listLogTargets).toHaveBeenCalledWith(42, 'journald', undefined, expect.anything());
		expect(getLogSnapshot).toHaveBeenCalledWith(
			42,
			expect.objectContaining({ source: 'journald', lines: 200 }),
			undefined,
			expect.anything()
		);
	});

	it('blocks logs when host key is untrusted', async () => {
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, hostKeyStatus: 'untrusted' });
		render(LogsPage);

		const notice = await screen.findByTestId('logs-preflight-blocked');
		expect(notice.textContent).toContain('Host key not trusted');
		expect(listLogTargets).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Go to server configuration' }));
		expect(goto).toHaveBeenCalledWith('/servers/42');
	});

	it('blocks logs when credentials are unset or unavailable', async () => {
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, credentialStatus: 'unset' });
		const first = render(LogsPage);

		const notice = await screen.findByTestId('logs-preflight-blocked');
		expect(notice.textContent).toContain('Credentials not configured');
		expect(listLogTargets).not.toHaveBeenCalled();
		first.unmount();

		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, credentialStatus: 'unavailable' });
		render(LogsPage);

		const unavailNotice = await screen.findByTestId('logs-preflight-blocked');
		expect(unavailNotice.textContent).toContain('Credentials unavailable');
		expect(listLogTargets).not.toHaveBeenCalled();
	});

	it('switches sources, auto-selects container target, and skips snapshot when no containers exist', async () => {
		render(LogsPage);
		await waitFor(() => expect(screen.getByText('Nginx worker started')).toBeTruthy());

		vi.mocked(listLogTargets).mockResolvedValueOnce(
			makeTargets({
				source: 'docker',
				targets: [{ id: 'c1', name: 'api-server', state: 'running', status: 'Up 2h', detail: '' }]
			})
		);
		vi.mocked(getLogSnapshot).mockResolvedValueOnce(
			makeSnapshot({
				source: 'docker',
				target: 'c1',
				lines: [{ stream: 'stdout', text: 'Listening on :8080' }]
			})
		);

		const sourceTrigger = screen.getByLabelText('Source');
		await fireEvent.click(sourceTrigger);
		await fireEvent.click(screen.getByRole('option', { name: 'Docker' }));

		await waitFor(() => {
			expect(getLogSnapshot).toHaveBeenLastCalledWith(
				42,
				expect.objectContaining({ source: 'docker', target: 'c1' }),
				undefined,
				expect.anything()
			);
			expect(screen.getByText('Listening on :8080')).toBeTruthy();
		});
		expect(screen.queryByLabelText('Priority')).toBeNull();

		const snapshotCountBeforePodman = vi.mocked(getLogSnapshot).mock.calls.length;
		vi.mocked(listLogTargets).mockResolvedValueOnce(
			makeTargets({
				source: 'podman',
				targets: []
			})
		);

		await fireEvent.click(sourceTrigger);
		await fireEvent.click(screen.getByRole('option', { name: 'Podman' }));
		await waitFor(() => expect(screen.getByTestId('log-no-targets')).toBeTruthy());
		expect(vi.mocked(getLogSnapshot).mock.calls.length).toBe(snapshotCountBeforePodman);
	});

	it('renders capability-unavailable fallback when backend reports available: false', async () => {
		vi.mocked(listLogTargets).mockResolvedValueOnce(
			makeTargets({
				source: 'journald',
				available: false,
				unavailableReason: 'not_installed',
				message: 'journalctl was not found on this Alpine host.',
				targets: []
			})
		);

		render(LogsPage);

		const panel = await screen.findByTestId('log-source-unavailable');
		expect(panel.textContent).toContain('Not installed');
		expect(panel.textContent).toContain('journalctl was not found on this Alpine host.');
		expect(getLogSnapshot).not.toHaveBeenCalled();
	});

	it('supports Follow/Stop live WebSocket streaming and 1006 close fallback', async () => {
		render(LogsPage);
		await waitFor(() => expect(screen.getByText('Nginx worker started')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Follow' }));
		expect(FakeWebSocket.instances).toHaveLength(1);
		const ws = FakeWebSocket.instances[0];
		expect(ws.url).toContain('/api/v1/servers/42/logs/stream?source=journald&lines=200');

		ws.emitOpen();
		ws.emitMessage({ type: 'ready', source: 'journald', target: '' });
		await waitFor(() => expect(screen.getByTestId('log-live-badge')).toHaveTextContent('Live'));

		ws.emitMessage({
			type: 'lines',
			lines: [{ timestamp: '2026-12-10T01:00:05Z', stream: 'stdout', text: 'Reloaded config' }]
		});
		await waitFor(() => expect(screen.getByText('Reloaded config')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Stop' }));
		expect(ws.sent).toEqual([JSON.stringify({ type: 'stop' })]);
		expect(ws.closeCalls).toEqual([{ code: 1000, reason: 'client_stop' }]);
		expect(screen.queryByTestId('log-live-badge')).toBeNull();

		// Now verify unexpected 1006 close displays actionable fallback message.
		await fireEvent.click(screen.getByRole('button', { name: 'Follow' }));
		const ws2 = FakeWebSocket.instances[1];
		ws2.emitClose(1006, '');
		await waitFor(() => {
			expect(screen.getByRole('alert').textContent).toMatch(/session limit|reverse-proxy|unreachable/i);
		});
	});

	it('filters displayed lines client-side case-insensitively with match counter', async () => {
		render(LogsPage);
		await waitFor(() => expect(screen.getByTestId('log-line-count')).toHaveTextContent('3 lines'));

		const filterInput = screen.getByLabelText('Filter logs');
		await fireEvent.input(filterInput, { target: { value: 'TIMEOUT' } });

		expect(screen.getByTestId('log-line-count')).toHaveTextContent('1 / 3 lines');
		expect(screen.getByText('Upstream timeout warning')).toBeTruthy();
		expect(screen.queryByText('Nginx worker started')).toBeNull();
	});

	it('wraps log lines on word boundaries by default and toggles to pre', async () => {
		render(LogsPage);
		const lineText = await screen.findByText('Nginx worker started');
		expect(lineText.className).toContain('break-words');
		expect(lineText.className).not.toContain('break-all');

		await fireEvent.click(screen.getByRole('button', { name: 'Wrap lines' }));
		expect(lineText.className).toContain('whitespace-pre');
		expect(lineText.className).not.toContain('break-words');
	});

	it('pre-populates journald unit target and loads logs from ?unit= deep-link', async () => {
		mocks.url = new URL('http://suar.test/servers/42/logs?unit=nginx.service');
		vi.mocked(listLogTargets).mockResolvedValueOnce(
			makeTargets({
				source: 'journald',
				targets: [
					{ id: 'sshd.service', name: 'sshd.service', state: 'running', status: 'active', detail: '' }
				]
			})
		);
		vi.mocked(getLogSnapshot).mockResolvedValueOnce(
			makeSnapshot({
				source: 'journald',
				target: 'nginx.service',
				lines: [{ stream: 'stdout', text: 'nginx unit log line' }]
			})
		);

		render(LogsPage);

		await waitFor(() =>
			expect(getLogSnapshot).toHaveBeenCalledWith(
				42,
				expect.objectContaining({ source: 'journald', target: 'nginx.service' }),
				undefined,
				expect.anything()
			)
		);
		expect(await screen.findByText('nginx unit log line')).toBeTruthy();
		expect(screen.getByLabelText('Target').textContent).toContain('nginx.service');
	});
});
