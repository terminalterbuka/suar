import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import LogsPage from './+page.svelte';
import {
	getServer,
	getServerCapabilities,
	type Capability,
	type ServerResponse
} from '$lib/api/client';
import { getLogSnapshot, listLogArchives, listLogTargets } from '$lib/logs/client';
import type {
	LogArchivesResponse,
	LogSnapshotResponse,
	LogTargetsResponse
} from '$lib/logs/types';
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
		listLogArchives: vi.fn(),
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

function makeArchives(overrides: Partial<LogArchivesResponse> = {}): LogArchivesResponse {
	return {
		target: '/var/log/syslog',
		available: true,
		unavailableReason: '',
		message: '',
		archives: [],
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
	vi.mocked(listLogArchives).mockReset().mockResolvedValue(makeArchives());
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

	it('switches to Log Files, loads rotated archives, switches archive, applies server filter, and disables Follow', async () => {
		render(LogsPage);
		await waitFor(() => expect(screen.getByText('Nginx worker started')).toBeTruthy());

		vi.mocked(listLogTargets).mockResolvedValueOnce(
			makeTargets({
				source: 'file',
				targets: [
					{
						id: '/var/log/syslog',
						name: '/var/log/syslog',
						state: '',
						status: '',
						detail: '12400 bytes'
					}
				]
			})
		);
		vi.mocked(listLogArchives).mockResolvedValueOnce(
			makeArchives({
				target: '/var/log/syslog',
				archives: [
					{
						name: 'syslog',
						sizeBytes: 12288,
						modifiedAt: '2026-12-16T04:00:00Z',
						isGzip: false,
						isActive: true
					},
					{
						name: 'syslog.1',
						sizeBytes: 8192,
						modifiedAt: '2026-12-15T00:00:00Z',
						isGzip: false,
						isActive: false
					},
					{
						name: 'syslog.2.gz',
						sizeBytes: 4198,
						modifiedAt: '2026-12-12T08:30:00Z',
						isGzip: true,
						isActive: false
					}
				]
			})
		);
		vi.mocked(getLogSnapshot).mockResolvedValueOnce(
			makeSnapshot({
				source: 'file',
				target: '/var/log/syslog',
				archive: 'syslog',
				lines: [{ stream: 'stdout', text: 'Active syslog entry' }]
			})
		);

		await fireEvent.click(screen.getByLabelText('Source'));
		await fireEvent.click(screen.getByRole('option', { name: 'Log Files' }));

		await waitFor(() => {
			expect(listLogTargets).toHaveBeenLastCalledWith(42, 'file', undefined, expect.anything());
			expect(listLogArchives).toHaveBeenCalledWith(
				42,
				'/var/log/syslog',
				undefined,
				expect.anything()
			);
			expect(getLogSnapshot).toHaveBeenLastCalledWith(
				42,
				expect.objectContaining({
					source: 'file',
					target: '/var/log/syslog',
					archive: 'syslog',
					lines: 200
				}),
				undefined,
				expect.anything()
			);
			expect(screen.getByText('Active syslog entry')).toBeTruthy();
		});

		expect(screen.getByRole('button', { name: 'Follow' })).toBeDisabled();

		vi.mocked(getLogSnapshot).mockResolvedValueOnce(
			makeSnapshot({
				source: 'file',
				target: '/var/log/syslog',
				archive: 'syslog.2.gz',
				lines: [{ stream: 'stdout', text: 'Archived gzipped line' }]
			})
		);

		const archiveSelect = screen.getByLabelText('Archive');
		await fireEvent.click(archiveSelect);
		await fireEvent.click(screen.getByRole('option', { name: /syslog\.2\.gz.*gzip/i }));

		await waitFor(() => {
			expect(getLogSnapshot).toHaveBeenLastCalledWith(
				42,
				expect.objectContaining({
					source: 'file',
					target: '/var/log/syslog',
					archive: 'syslog.2.gz',
					lines: 200
				}),
				undefined,
				expect.anything()
			);
			expect(screen.getByText('Archived gzipped line')).toBeTruthy();
		});

		vi.mocked(getLogSnapshot).mockResolvedValueOnce(
			makeSnapshot({
				source: 'file',
				target: '/var/log/syslog',
				archive: 'syslog.2.gz',
				lines: [{ stream: 'stdout', text: 'Archived gzipped error line' }]
			})
		);

		const filterInput = screen.getByLabelText('Filter logs');
		await fireEvent.input(filterInput, { target: { value: 'error' } });
		await fireEvent.click(screen.getByTestId('logs-apply-filter-btn'));

		await waitFor(() => {
			expect(getLogSnapshot).toHaveBeenLastCalledWith(
				42,
				expect.objectContaining({
					source: 'file',
					target: '/var/log/syslog',
					archive: 'syslog.2.gz',
					filter: 'error'
				}),
				undefined,
				expect.anything()
			);
		});
	});

	it('supports journald 14d/30d presets, custom since/until range validation, and disables Follow when until is set', async () => {
		render(LogsPage);
		await waitFor(() => expect(screen.getByText('Nginx worker started')).toBeTruthy());

		await fireEvent.click(screen.getByLabelText('Since'));
		expect(screen.getByRole('option', { name: 'Last 14d' })).toBeTruthy();
		expect(screen.getByRole('option', { name: 'Last 30d' })).toBeTruthy();
		await fireEvent.click(screen.getByRole('option', { name: 'Last 30d' }));

		await waitFor(() => {
			expect(getLogSnapshot).toHaveBeenLastCalledWith(
				42,
				expect.objectContaining({ source: 'journald', since: '30d' }),
				undefined,
				expect.anything()
			);
		});

		await fireEvent.click(screen.getByTestId('journald-custom-range-btn'));
		const sinceInput = screen.getByTestId('logs-since-input') as HTMLInputElement;
		const untilInput = screen.getByTestId('logs-until-input') as HTMLInputElement;

		// Inverted range triggers inline validation without calling getLogSnapshot.
		const snapshotCallsBeforeInvalid = vi.mocked(getLogSnapshot).mock.calls.length;
		await fireEvent.input(sinceInput, { target: { value: '2026-12-10T12:00' } });
		await fireEvent.input(untilInput, { target: { value: '2026-12-10T10:00' } });
		await fireEvent.click(screen.getByTestId('logs-apply-range-btn'));

		expect(screen.getByTestId('logs-range-error')).toBeTruthy();
		expect(vi.mocked(getLogSnapshot).mock.calls.length).toBe(snapshotCallsBeforeInvalid);

		// Valid range converts local datetime-local values to ISO strings and disables Follow.
		const validSinceLocal = '2026-12-10T08:00';
		const validUntilLocal = '2026-12-10T10:00';
		await fireEvent.input(sinceInput, { target: { value: validSinceLocal } });
		await fireEvent.input(untilInput, { target: { value: validUntilLocal } });
		await fireEvent.click(screen.getByTestId('logs-apply-range-btn'));

		await waitFor(() => {
			expect(getLogSnapshot).toHaveBeenLastCalledWith(
				42,
				expect.objectContaining({
					source: 'journald',
					since: new Date(validSinceLocal).toISOString(),
					until: new Date(validUntilLocal).toISOString()
				}),
				undefined,
				expect.anything()
			);
		});
		expect(screen.queryByTestId('logs-range-error')).toBeNull();
		expect(screen.getByRole('button', { name: 'Follow' })).toBeDisabled();
	});

	it('renders prominent truncation banner when snapshot returns truncated: true', async () => {
		vi.mocked(getLogSnapshot).mockResolvedValueOnce(
			makeSnapshot({
				truncated: true,
				lines: [{ stream: 'stdout', text: 'Truncated sample line' }]
			})
		);

		render(LogsPage);

		const banner = await screen.findByTestId('logs-truncated-banner');
		expect(banner.textContent).toContain('Output truncated — showing the most recent bounded lines.');
		expect(screen.getByText('Truncated')).toBeTruthy();
	});
});

describe('logs client helpers', () => {
	it('serializes journald until and file archive/filter query params in buildLogQuery', async () => {
		const client = await vi.importActual<typeof import('$lib/logs/client')>('$lib/logs/client');

		const journaldQuery = client.buildLogQuery({
			source: 'journald',
			target: 'nginx.service',
			lines: 200,
			since: '2026-12-10T08:00:00.000Z',
			until: '2026-12-10T10:00:00.000Z',
			priority: 'err',
			archive: 'ignored.gz',
			filter: 'ignored'
		});
		const journaldParams = new URLSearchParams(journaldQuery);
		expect(journaldParams.get('source')).toBe('journald');
		expect(journaldParams.get('until')).toBe('2026-12-10T10:00:00.000Z');
		expect(journaldParams.get('priority')).toBe('err');
		expect(journaldParams.has('archive')).toBe(false);
		expect(journaldParams.has('filter')).toBe(false);

		const fileQuery = client.buildLogQuery({
			source: 'file',
			target: '/var/log/syslog',
			lines: 100,
			until: '2026-12-10T10:00:00.000Z',
			archive: 'syslog.2.gz',
			filter: 'timeout'
		});
		const fileParams = new URLSearchParams(fileQuery);
		expect(fileParams.get('source')).toBe('file');
		expect(fileParams.get('target')).toBe('/var/log/syslog');
		expect(fileParams.get('archive')).toBe('syslog.2.gz');
		expect(fileParams.get('filter')).toBe('timeout');
		expect(fileParams.has('until')).toBe(false);
	});

	it('calls /logs/archives and forwards X-Suar-Background: 1 when background option is true', async () => {
		const client = await vi.importActual<typeof import('$lib/logs/client')>('$lib/logs/client');
		const fetchSpy = vi.fn<typeof fetch>().mockResolvedValue(
			new Response(
				JSON.stringify({
					target: '/var/log/syslog',
					available: true,
					unavailableReason: '',
					message: '',
					archives: [],
					truncated: false
				}),
				{ status: 200, headers: { 'Content-Type': 'application/json' } }
			)
		);

		await client.listLogArchives(42, '/var/log/syslog', fetchSpy, { background: true });

		expect(fetchSpy).toHaveBeenCalledTimes(1);
		const [url, init] = fetchSpy.mock.calls[0];
		expect(url).toBe('/api/v1/servers/42/logs/archives?target=%2Fvar%2Flog%2Fsyslog');
		expect(init?.headers).toEqual(
			expect.objectContaining({
				Accept: 'application/json',
				'X-Suar-Background': '1'
			})
		);
	});
});
