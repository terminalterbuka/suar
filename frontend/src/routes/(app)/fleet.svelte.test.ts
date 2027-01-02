import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import {
	ApiError,
	createGroup,
	createTag,
	deleteGroup,
	deleteTag,
	getFleetOverview,
	listGroups,
	listTags,
	updateGroup,
	updateTag,
	type FleetOverviewResponse
} from '$lib/api/client';
import { listActiveAlertSnoozes } from '$lib/api/snooze';
import { getStorageSummary } from '$lib/api/storage';
import type { FleetQueryParams } from '$lib/fleet/types';
import { formatLocalTime, formatUtcTime } from '$lib/utils/datetime';
import Fleet from './+page.svelte';

function expectedSlotTitle(recordedAt: string, status: string): string {
	const local = formatLocalTime(recordedAt) ?? recordedAt;
	const utc = formatUtcTime(recordedAt);
	const timePart = utc && utc !== local ? `${local} (${utc})` : local;
	return `${timePart} — ${status}`;
}
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
	url: new URL('http://suar.test/'),
	afterNavigate: null as null | (() => void | Promise<void>),
	user: undefined as undefined | {
		permissions: string[];
		accessScope?: 'all' | 'restricted';
		allowedGroups?: Array<{ id: number; name: string }>;
		allowedTags?: Array<{ id: number; name: string }>;
	}
}));

vi.mock('$app/state', () => ({
	page: {
		get url() { return mocks.url; },
		get data() { return mocks.user ? { user: mocks.user } : undefined; }
	}
}));
vi.mock('$app/navigation', () => ({
	goto: vi.fn(),
	afterNavigate: vi.fn((cb: () => void | Promise<void>) => { mocks.afterNavigate = cb; })
}));
vi.mock('$lib/api/snooze', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/snooze')>();
	return {
		...actual,
		listActiveAlertSnoozes: vi.fn().mockResolvedValue([])
	};
});
vi.mock('$lib/api/storage', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/storage')>();
	return {
		...actual,
		getStorageSummary: vi.fn().mockResolvedValue({ items: [] })
	};
});
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		getFleetOverview: vi.fn(),
		listGroups: vi.fn(),
		listTags: vi.fn(),
		createGroup: vi.fn(),
		updateGroup: vi.fn(),
		deleteGroup: vi.fn(),
		createTag: vi.fn(),
		updateTag: vi.fn(),
		deleteTag: vi.fn()
	};
});

function makeResponse(overrides: Partial<FleetOverviewResponse> = {}): FleetOverviewResponse {
	return {
		summary: { total: 1, online: 1, degraded: 0, offline: 0, unknown: 0, stale: 0 },
		servers: [{
			id: 7,
			name: 'web-01',
			hostname: '10.0.0.1',
			port: 22,
			username: 'root',
			authMethod: 'password',
			status: 'reachable',
			hostKeyStatus: 'trusted',
			os: 'Ubuntu',
			architecture: 'x86_64',
			remoteHostname: null,
			groups: [{ id: 1, name: 'prod' }],
			tags: [],
			health: 'online',
			freshness: 'fresh',
			checkedAt: '2026-11-20T11:59:00Z',
			lastSuccessAt: null,
			latencyMs: 42,
			cpuPercent: 12.5,
			memoryUsedPercent: 55.5,
			load1: 0.4,
			diskUsedPercent: 60,
			errorCode: null
		}],
		pagination: { page: 1, pageSize: 25, total: 1, totalPages: 1 },
		filters: {
			q: '', groupId: null, tagId: null, health: 'all', freshness: 'all',
			sort: 'name', dir: 'asc', page: 1, pageSize: 25
		},
		...overrides
	};
}

async function navigateTo(search = '') {
	mocks.url = new URL('http://suar.test/' + search);
	mocks.afterNavigate?.();
	await tick();
}

function lastFleetParams(): FleetQueryParams {
	const call = vi.mocked(getFleetOverview).mock.calls.at(-1);
	return call?.[0] ?? {};
}

function lastGotoUrl(): URL {
	const call = vi.mocked(goto).mock.calls.at(-1);
	if (!call) throw new Error('goto was not called');
	return new URL(String(call[0]), 'http://suar.test');
}

beforeEach(() => {
	vi.mocked(goto).mockReset();
	vi.mocked(getFleetOverview).mockReset();
	vi.mocked(listGroups).mockReset();
	vi.mocked(listTags).mockReset();
	vi.mocked(createGroup).mockReset();
	vi.mocked(updateGroup).mockReset();
	vi.mocked(deleteGroup).mockReset();
	vi.mocked(createTag).mockReset();
	vi.mocked(updateTag).mockReset();
	vi.mocked(deleteTag).mockReset();
	mocks.afterNavigate = null;
	mocks.url = new URL('http://suar.test/');
	mocks.user = undefined;
	vi.mocked(listGroups).mockResolvedValue([{ id: 1, name: 'prod', description: null, createdAt: 't', updatedAt: 't' }]);
	vi.mocked(listTags).mockResolvedValue([{ id: 2, name: 'linux', createdAt: 't' }]);
	vi.mocked(getFleetOverview).mockResolvedValue(makeResponse());
	vi.mocked(listActiveAlertSnoozes).mockReset().mockResolvedValue([]);
	vi.mocked(getStorageSummary).mockReset().mockResolvedValue({ items: [] } as never);
});

describe('fleet loading states', () => {
	it('shows a loading state while the first request is in flight', async () => {
		let resolve!: (value: FleetOverviewResponse) => void;
		vi.mocked(getFleetOverview).mockReturnValue(new Promise((r) => { resolve = r; }));
		render(Fleet);
		await navigateTo();
		expect(screen.getByText(/Loading fleet overview/)).toBeTruthy();
		resolve(makeResponse());
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
	});

	it('renders summary, row and a real server detail link', async () => {
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		expect(screen.getByLabelText('Fleet summary')).toHaveTextContent('Online');
		expect(screen.getByLabelText('Health: Online')).toBeTruthy();
		expect(screen.queryByTestId('fleet-stale-badge')).toBeNull();
		expect(screen.getAllByRole('link', { name: 'web-01' })[0]).toHaveAttribute('href', '/servers/7');
	});

	it('shows a distinct empty fleet state for creators, read-only users, and restricted scope', async () => {
		mocks.user = { permissions: ['servers.read', 'servers.create', 'ssh_keys.read'] };
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			summary: { total: 0, online: 0, degraded: 0, offline: 0, unknown: 0, stale: 0 },
			servers: []
		}));
		const creatorView = render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('No servers registered')).toBeTruthy());
		expect(screen.getByRole('button', { name: '+ Add Server' })).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Configure SSH Key Vault' })).toBeTruthy();
		creatorView.unmount();

		mocks.user = { permissions: ['servers.read'], accessScope: 'all' };
		const viewerView = render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('No servers registered yet.')).toBeTruthy());
		expect(screen.queryByRole('button', { name: '+ Add Server' })).toBeNull();
		viewerView.unmount();

		mocks.user = {
			permissions: ['servers.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('No servers assigned to your scope')).toBeTruthy());
		expect(
			screen.getByText(
				'Your account has restricted server access and currently matches no servers. Contact an administrator to assign server groups or tags.'
			)
		).toBeTruthy();
	});

	it('shows a filter-specific empty state with reset', async () => {
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			summary: { total: 0, online: 0, degraded: 0, offline: 0, unknown: 0, stale: 0 },
			servers: [],
			filters: { q: 'missing', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc', page: 1, pageSize: 25 }
		}));
		render(Fleet);
		await navigateTo('?q=missing');
		await waitFor(() => expect(screen.getByText('No servers match these filters')).toBeTruthy());
		fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[0]);
		expect(lastGotoUrl().search).toBe('');
	});

	it('shows an API error and retries with the same GET', async () => {
		vi.mocked(getFleetOverview).mockRejectedValueOnce(new ApiError(503, 'unavailable', 'database down'));
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('database down'));
		fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(vi.mocked(getFleetOverview)).toHaveBeenCalledTimes(2));
		expect(listGroups).toHaveBeenCalledTimes(1);
	});

	it('reload calls only the fleet GET', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.click(screen.getByRole('button', { name: 'Reload' }));
		await waitFor(() => expect(vi.mocked(getFleetOverview)).toHaveBeenCalledTimes(2));
		expect(listGroups).toHaveBeenCalledTimes(1);
		expect(listTags).toHaveBeenCalledTimes(1);
	});
});

describe('fleet URL contract', () => {
	it('trims search and caps it at 128 Unicode code points', async () => {
		render(Fleet);
		await navigateTo();
		const input = screen.getByLabelText('Search servers') as HTMLInputElement;
		fireEvent.input(input, { target: { value: '  ' + '😀'.repeat(130) + '  ' } });
		expect(Array.from(input.value).length).toBe(128);
		fireEvent.submit(screen.getByRole('search'));
		const url = lastGotoUrl();
		expect(Array.from(url.searchParams.get('q') ?? '').length).toBe(126);
		expect(url.searchParams.get('q')?.startsWith('😀')).toBe(true);
	});

	async function chooseSelectOption(label: string, optionText: string): Promise<void> {
		await fireEvent.click(screen.getByLabelText(label));
		await fireEvent.click(screen.getByRole('option', { name: optionText }));
	}

	it('serializes group and health filters in the URL', async () => {
		vi.mocked(listGroups).mockResolvedValue([
			{ id: 1, name: 'production', description: null, createdAt: 't', updatedAt: 't' }
		]);
		render(Fleet);
		await navigateTo();
		await fireEvent.click(screen.getByLabelText('Group'));
		await fireEvent.click(await screen.findByRole('option', { name: 'production' }));
		expect(lastGotoUrl().searchParams.get('groupId')).toBe('1');
		await chooseSelectOption('Health', 'Online');
		expect(lastGotoUrl().searchParams.get('health')).toBe('online');
	});

	it('serializes sort and direction with normal history', async () => {
		render(Fleet);
		await navigateTo();
		await chooseSelectOption('Sort by', 'Last checked');
		expect(lastGotoUrl().searchParams.get('sort')).toBe('checkedAt');
		await chooseSelectOption('Direction', 'Descending');
		expect(lastGotoUrl().searchParams.get('dir')).toBe('desc');
		const call = vi.mocked(goto).mock.calls.at(-1);
		expect(call?.[1]).toEqual({ reset: false });
	});

	it('resets pagination when a filter changes', async () => {
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			filters: { q: '', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc', page: 3, pageSize: 25 }
		}));
		render(Fleet);
		await navigateTo('?page=3');
		await chooseSelectOption('Health', 'Degraded');
		const url = lastGotoUrl();
		expect(url.searchParams.get('health')).toBe('degraded');
		expect(url.searchParams.has('page')).toBe(false);
	});

	it('uses backend pagination metadata', async () => {
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			pagination: { page: 1, pageSize: 25, total: 60, totalPages: 3 }
		}));
		render(Fleet);
		await navigateTo();
		expect(screen.getByText('Page 1 of 3')).toBeTruthy();
		fireEvent.click(screen.getByRole('button', { name: 'Next' }));
		expect(lastGotoUrl().searchParams.get('page')).toBe('2');
		await chooseSelectOption('Rows per page', '50');
		expect(lastGotoUrl().searchParams.get('pageSize')).toBe('50');
	});
});

describe('request lifecycle', () => {
	it('does not let a stale response overwrite a newer one', async () => {
		let first!: (value: FleetOverviewResponse) => void;
		let second!: (value: FleetOverviewResponse) => void;
		vi.mocked(getFleetOverview)
			.mockReturnValueOnce(new Promise((r) => { first = r; }))
			.mockReturnValueOnce(new Promise((r) => { second = r; }));
		render(Fleet);
		await navigateTo();
		const oldSignal = vi.mocked(getFleetOverview).mock.calls[0]?.[2]?.signal;
		await navigateTo('?q=newer');
		expect(oldSignal?.aborted).toBe(true);
		second(makeResponse({
			servers: [{ ...makeResponse().servers[0], id: 9, name: 'newer-host' }]
		}));
		await waitFor(() => expect(screen.getByText('newer-host')).toBeTruthy());
		first(makeResponse());
		await waitFor(() => expect(screen.queryByText('web-01')).toBeNull());
		expect(screen.getByText('newer-host')).toBeTruthy();
	});

	it('aborts pending work when the route is destroyed', async () => {
		let pending!: (value: FleetOverviewResponse) => void;
		vi.mocked(getFleetOverview).mockReturnValue(new Promise((r) => { pending = r; }));
		const view = render(Fleet);
		await navigateTo();
		const signal = vi.mocked(getFleetOverview).mock.calls[0]?.[2]?.signal;
		view.unmount();
		expect(signal?.aborted).toBe(true);
		pending(makeResponse());
	});
});

describe('D-1 search submission', () => {
	it('prevents native form submission and commits through goto only once', async () => {
		render(Fleet);
		await navigateTo();
		const submitSpy = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {});
		fireEvent.input(screen.getByLabelText('Search servers'), { target: { value: 'typed' } });
		const form = screen.getByRole('search');
		let prevented = false;
		form.addEventListener('submit', (event) => { prevented = event.defaultPrevented; });
		await fireEvent.submit(form);
		expect(prevented).toBe(true);
		expect(submitSpy).not.toHaveBeenCalled();
		expect(vi.mocked(goto)).toHaveBeenCalledTimes(1);
		expect(lastGotoUrl().searchParams.has('q')).toBe(true);
		submitSpy.mockRestore();
	});
});

describe('D-2 debounce lifecycle', () => {
	beforeEach(() => vi.useFakeTimers());
	afterEach(() => vi.useRealTimers());

	it('a filter change cancels the pending search timer', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.input(screen.getByLabelText('Search servers'), { target: { value: 'pending' } });
		await fireEvent.click(screen.getByLabelText('Health'));
		await fireEvent.click(screen.getByRole('option', { name: 'Online' }));
		const before = vi.mocked(goto).mock.calls.length;
		vi.advanceTimersByTime(400);
		expect(vi.mocked(goto).mock.calls.length).toBe(before);
		expect(lastGotoUrl().searchParams.get('health')).toBe('online');
		expect(lastGotoUrl().searchParams.has('q')).toBe(false);
	});

	it('back/forward navigation cancels the pending search timer', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.input(screen.getByLabelText('Search servers'), { target: { value: 'stale-search' } });
		await navigateTo('?health=offline');
		vi.advanceTimersByTime(400);
		expect(vi.mocked(goto)).not.toHaveBeenCalled();
		expect(lastFleetParams().health).toBe('offline');
		expect(lastFleetParams().q).toBeUndefined();
	});

	it('explicit search submit cancels the pending debounce', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.input(screen.getByLabelText('Search servers'), { target: { value: 'one' } });
		fireEvent.submit(screen.getByRole('search'));
		vi.advanceTimersByTime(400);
		expect(vi.mocked(goto)).toHaveBeenCalledTimes(1);
		expect(lastGotoUrl().searchParams.get('q')).toBe('one');
	});

	it('the debounce timer still performs its own single navigation with keepFocus', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.input(screen.getByLabelText('Search servers'), { target: { value: 'debounced' } });
		vi.advanceTimersByTime(300);
		expect(vi.mocked(goto)).toHaveBeenCalledTimes(1);
		expect(vi.mocked(goto)).toHaveBeenLastCalledWith(expect.any(URL), {
			replace: true,
			reset: false
		});
		expect(lastGotoUrl().searchParams.get('q')).toBe('debounced');
	});

	it('preserves search input element, focus, and typed value across debounced reload and auto-refresh', async () => {
		render(Fleet);
		await navigateTo();

		const input = screen.getByLabelText('Search servers') as HTMLInputElement;
		input.focus();
		expect(document.activeElement).toBe(input);

		fireEvent.input(input, { target: { value: 'web' } });
		vi.advanceTimersByTime(300);
		expect(vi.mocked(goto)).toHaveBeenCalledWith(expect.any(URL), {
			replace: true,
			reset: false
		});

		// Simulate SvelteKit afterNavigate reload while fetch is in flight and user keeps typing
		let resolveReload!: (value: FleetOverviewResponse) => void;
		vi.mocked(getFleetOverview).mockReturnValueOnce(new Promise((r) => { resolveReload = r; }));
		await navigateTo('?q=web');
		expect(screen.getByLabelText('Search servers')).toBe(input);
		expect(document.activeElement).toBe(input);

		fireEvent.input(input, { target: { value: 'web-01' } });
		resolveReload(makeResponse({ filters: { q: 'web', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc', page: 1, pageSize: 25 } }));
		await tick();
		await Promise.resolve();
		expect(input.value).toBe('web-01');
		expect(document.activeElement).toBe(input);

		// Flush pending debounce and verify background auto-refresh also preserves focus & input
		await vi.advanceTimersByTimeAsync(300);
		await navigateTo('?q=web-01');
		await vi.advanceTimersByTimeAsync(30_000);
		expect(screen.getByLabelText('Search servers')).toBe(input);
		expect(document.activeElement).toBe(input);
		expect(input.value).toBe('web-01');
	});
});

describe('D-3 strict URL numeric validation', () => {
	const invalid: Array<{ url: string; key: keyof FleetQueryParams }> = [
		{ url: '?page=1.5', key: 'page' },
		{ url: '?page=0', key: 'page' },
		{ url: '?page=-1', key: 'page' },
		{ url: '?page=9007199254740992', key: 'page' },
		{ url: '?groupId=2.7', key: 'groupId' },
		{ url: '?tagId=0', key: 'tagId' },
		{ url: '?pageSize=12', key: 'pageSize' },
		{ url: '?pageSize=1000', key: 'pageSize' }
	];

	for (const tc of invalid) {
		it(`drops ${tc.url}`, async () => {
			render(Fleet);
			await navigateTo(tc.url);
			expect(lastFleetParams()[tc.key]).toBeUndefined();
		});
	}

	for (const size of [25, 50, 100]) {
		it(`keeps pageSize=${size}`, async () => {
			render(Fleet);
			await navigateTo(`?pageSize=${size}`);
			expect(lastFleetParams().pageSize).toBe(size);
		});
	}

	it('keeps valid page, group and tag values together', async () => {
		render(Fleet);
		await navigateTo('?page=2&groupId=3&tagId=4&pageSize=50');
		const params = lastFleetParams();
		expect(params.page).toBe(2);
		expect(params.groupId).toBe(3);
		expect(params.tagId).toBe(4);
		expect(params.pageSize).toBe(50);
	});
});

describe('Gate F accessibility and responsive hardening', () => {
	it('declares reduced-motion overrides for spinners and transitions', () => {
		const css = readFileSync('src/routes/layout.css', 'utf8');
		expect(css).toContain('@media (prefers-reduced-motion: reduce)');
		expect(css).toContain('.animate-spin');
		expect(css).toContain('.transition-colors');
		expect(css).toContain('transition: none');
	});

	it('announces a concise fleet summary politely', async () => {
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		const announcement = screen.getByTestId('fleet-summary-announcement');
		expect(announcement.getAttribute('role')).toBe('status');
		expect(announcement.getAttribute('aria-live')).toBe('polite');
		expect(announcement.textContent).toContain('Fleet summary: 1 servers');
		expect(announcement.textContent).toContain('1 online');
	});

	it('exposes a readable loading status', async () => {
		let resolve!: (value: FleetOverviewResponse) => void;
		vi.mocked(getFleetOverview).mockReturnValue(new Promise((r) => { resolve = r; }));
		render(Fleet);
		await navigateTo();
		const status = screen.getByRole('status');
		expect(status.textContent).toContain('Loading fleet overview');
		expect(status.getAttribute('aria-busy')).toBe('true');
		resolve(makeResponse());
	});

	it('renders connectivity and last check in mobile row metadata', async () => {
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		const meta = screen.getByTestId('row-mobile-meta');
		expect(meta.className).toContain('md:hidden');
		expect(meta.textContent).toContain('Connectivity');
		expect(meta.textContent).toContain('Reachable');
		expect(meta.textContent).toContain('Last check');
		expect(meta.querySelector('time')).toBeTruthy();
		expect(meta.querySelector('.sm\\:hidden')).toBeTruthy();
		expect(meta.querySelector('.inline.sm\\:hidden')).toBeTruthy();
	});

	it('F2-T1: updates the live announcement when a reload returns new summary data', async () => {
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		const first = screen.getByTestId('fleet-summary-announcement');
		expect(first.textContent).toContain('Fleet summary: 1 servers');
		expect(first.textContent).toContain('1 online');

		vi.mocked(getFleetOverview).mockResolvedValueOnce(makeResponse({
			summary: { total: 2, online: 0, degraded: 0, offline: 2, unknown: 0, stale: 1 }
		}));
		await navigateTo('?health=offline');
		await waitFor(() => expect(screen.getByTestId('fleet-summary-announcement').textContent).toContain('Fleet summary: 2 servers'));
		const updated = screen.getByTestId('fleet-summary-announcement');
		expect(updated.textContent).toContain('2 offline');
		expect(updated.textContent).not.toContain('Fleet summary: 1 servers');
	});

	it('F2-T2: does not present stale summary data after a failed reload', async () => {
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByTestId('fleet-summary-announcement')).toBeTruthy());
		expect(screen.getByTestId('fleet-summary-announcement').textContent).toContain('Fleet summary: 1 servers');

		vi.mocked(getFleetOverview).mockRejectedValueOnce(new ApiError(503, 'unavailable', 'database down'));
		await navigateTo('?health=offline');
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('database down'));
		expect(screen.queryByTestId('fleet-summary-announcement')).toBeNull();
		expect(screen.queryByText('Fleet summary: 1 servers')).toBeNull();
	});
});

describe('fleet metric validity', () => {
	it('renders valid and zero metrics as normal values', async () => {
		const response = makeResponse();
		response.servers[0].cpuPercent = 0;
		response.servers[0].metricValidity = {
			valid: true,
			criticalInvalid: false,
			metrics: {
				cpu: { available: true, valid: true, critical: true },
				memory: { available: true, valid: true, critical: true },
				disk: { available: true, valid: true, critical: true }
			}
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('0% CPU')).toBeTruthy());
		expect(screen.getByText('55.5% Memory')).toBeTruthy();
		expect(screen.getByText('60% Disk')).toBeTruthy();
		expect(screen.queryByText(/Invalid/)).toBeNull();
	});

	it('does not show unavailable as zero and exposes accessible status', async () => {
		const response = makeResponse();
		response.servers[0].cpuPercent = null;
		response.servers[0].metricValidity = {
			valid: true,
			criticalInvalid: false,
			metrics: { cpu: { available: false, valid: false, critical: true, reason: 'unavailable' } }
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— CPU')).toBeTruthy());
		const el = screen.getByText('— CPU');
		expect(el.getAttribute('data-metric-status')).toBe('unavailable');
		expect(el.getAttribute('aria-label')).toContain('data unavailable');
	});

	it('does not render an invalid critical metric as a number', async () => {
		const response = makeResponse();
		response.servers[0].memoryUsedPercent = 140;
		response.servers[0].metricValidity = {
			valid: false,
			criticalInvalid: true,
			metrics: { memory: { available: true, valid: false, critical: true, reason: 'byte values inconsistent' } }
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('Invalid Memory')).toBeTruthy());
		expect(screen.queryByText('140% Memory')).toBeNull();
		const el = screen.getByText('Invalid Memory');
		expect(el.getAttribute('data-metric-status')).toBe('invalid');
		expect(el.getAttribute('aria-label')).toContain('byte values inconsistent');
	});

	it('keeps long reasons out of the visible table text', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = {
			valid: false,
			criticalInvalid: true,
			metrics: { disk: { available: true, valid: false, critical: true, reason: 'x'.repeat(400) } }
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		const el = await screen.findByText('Invalid Disk');
		expect(el.textContent!.length).toBeLessThan(32);
		expect(el.getAttribute('aria-label')!.length).toBeGreaterThan(400);
	});

	it('falls back to legacy numeric rendering without metricValidity', async () => {
		vi.mocked(getFleetOverview).mockResolvedValueOnce(makeResponse());
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('12.5% CPU')).toBeTruthy());
		expect(screen.queryByText(/Invalid/)).toBeNull();
	});
});

describe('fleet validity fail-closed hardening', () => {
	it('does not fall back to numbers when validity exists but CPU entry is missing', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = { valid: true, criticalInvalid: false, metrics: {} };
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— CPU')).toBeTruthy());
		expect(screen.queryByText('12.5% CPU')).toBeNull();
		expect(screen.getByText('— CPU').getAttribute('data-metric-status')).toBe('unavailable');
	});

	it('fails closed for missing memory and disk entries', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = {
			valid: true, criticalInvalid: false,
			metrics: { cpu: { available: true, valid: true, critical: true } }
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— Memory')).toBeTruthy());
		expect(screen.getByText('— Disk')).toBeTruthy();
		expect(screen.queryByText('55.5% Memory')).toBeNull();
		expect(screen.queryByText('60% Disk')).toBeNull();
	});

	it('fails closed for null and malformed validity entries', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = {
			valid: true, criticalInvalid: false,
			metrics: {
				cpu: null as never,
				memory: { available: 'yes' } as never
			}
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— CPU')).toBeTruthy());
		expect(screen.getByText('— Memory')).toBeTruthy();
		expect(screen.queryByText('12.5% CPU')).toBeNull();
	});

	it('keeps valid zero, unavailable, invalid and long-reason behavior', async () => {
		const response = makeResponse();
		response.servers[0].cpuPercent = 0;
		response.servers[0].metricValidity = {
			valid: false, criticalInvalid: true,
			metrics: {
				cpu: { available: true, valid: true, critical: true },
				memory: { available: false, valid: false, critical: true, reason: 'unavailable' },
				disk: { available: true, valid: false, critical: true, reason: 'x'.repeat(400) }
			}
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('0% CPU')).toBeTruthy());
		expect(screen.getByText('— Memory')).toBeTruthy();
		const invalid = screen.getByText('Invalid Disk');
		expect(invalid.textContent!.length).toBeLessThan(32);
		expect(invalid.getAttribute('aria-label')).toContain('x'.repeat(400));
	});
});

describe('fleet metricValidity null contract', () => {
	it('fails closed when metricValidity is explicitly null', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = null as never;
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— CPU')).toBeTruthy());
		expect(screen.getByText('— Memory')).toBeTruthy();
		expect(screen.getByText('— Disk')).toBeTruthy();
		expect(screen.queryByText('12.5% CPU')).toBeNull();
		for (const label of ['— CPU', '— Memory', '— Disk']) {
			const el = screen.getByText(label);
			expect(el.getAttribute('data-metric-status')).toBe('unavailable');
			expect(el.getAttribute('aria-label')).toContain('status unavailable');
		}
	});

	it('fails closed when metrics is null', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = { valid: true, criticalInvalid: false, metrics: null as never };
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— CPU')).toBeTruthy());
		expect(screen.getByText('— Memory')).toBeTruthy();
		expect(screen.getByText('— Disk')).toBeTruthy();
		expect(screen.queryByText('55.5% Memory')).toBeNull();
		expect(screen.getByText('— CPU').getAttribute('aria-label')).toContain('status unavailable');
	});

	it('fails closed for an empty validity object', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = {} as never;
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('— CPU')).toBeTruthy());
		expect(screen.getByText('— Disk')).toBeTruthy();
		expect(screen.queryByText('60% Disk')).toBeNull();
	});
});

describe('fleet table metrics column & terminal quick action', () => {
	it('merges Freshness into Last check (showing Stale badge only when stale) and renders Load and Latency', async () => {
		const staleResponse = makeResponse();
		staleResponse.servers[0].freshness = 'stale';
		vi.mocked(getFleetOverview).mockResolvedValueOnce(staleResponse);
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		expect(screen.queryByRole('columnheader', { name: 'Freshness' })).toBeNull();
		expect(screen.getByRole('columnheader', { name: 'Last check' })).toBeTruthy();
		expect(screen.getByRole('columnheader', { name: 'Metrics' })).toBeTruthy();

		const staleBadge = screen.getByTestId('fleet-stale-badge');
		expect(staleBadge).toHaveTextContent('Stale');
		const lastCheckCell = staleBadge.closest('td');
		expect(lastCheckCell?.textContent).not.toContain('CPU');
		expect(screen.getByText('0.4 Load')).toBeTruthy();
		expect(screen.getByText('42 ms')).toBeTruthy();
	});

	it('gates Load by metricValidity and handles invalid load1', async () => {
		const response = makeResponse();
		response.servers[0].metricValidity = {
			valid: false,
			criticalInvalid: false,
			metrics: {
				cpu: { available: true, valid: true, critical: true },
				memory: { available: true, valid: true, critical: true },
				disk: { available: true, valid: true, critical: true },
				load1: { available: true, valid: false, reason: 'negative load' }
			}
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);
		render(Fleet);
		await navigateTo();
		const loadEl = await screen.findByText('Invalid Load');
		expect(loadEl.getAttribute('data-metric-status')).toBe('invalid');
		expect(loadEl.getAttribute('aria-label')).toContain('negative load');
	});

	it('shows Terminal quick link only when user has servers.connect and hides Actions column for read-only users', async () => {
		mocks.user = { permissions: ['servers.read'] };
		const view = render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		expect(screen.queryByRole('columnheader', { name: 'Actions' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Terminal' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Details' })).toBeNull();
		expect(screen.getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/servers/7');
		view.unmount();

		mocks.user = { permissions: ['servers.read', 'servers.connect'] };
		const withConnect = render(Fleet);
		await navigateTo();
		const terminalLink = await screen.findByRole('link', { name: 'Terminal' });
		expect(screen.getByRole('columnheader', { name: 'Actions' })).toBeTruthy();
		expect(terminalLink).toHaveAttribute('href', '/servers/7/terminal');
		expect(terminalLink).toHaveAttribute('title', 'Terminal');
		expect(screen.queryByRole('link', { name: 'Logs' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Files' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Details' })).toBeNull();
		expect(screen.getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/servers/7');
		withConnect.unmount();

		mocks.user = { permissions: ['servers.read', 'logs.read'] };
		render(Fleet);
		await navigateTo();
		const logsLink = await screen.findByRole('link', { name: 'Logs' });
		expect(logsLink).toHaveAttribute('href', '/servers/7/logs');
		expect(logsLink).toHaveAttribute('title', 'Logs');
		expect(screen.queryByRole('link', { name: 'Terminal' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Files' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Details' })).toBeNull();
	});

	it('shows Files quick link only when user has files.read', async () => {
		mocks.user = { permissions: ['servers.read', 'files.read'] };
		render(Fleet);
		await navigateTo();
		const filesLink = await screen.findByRole('link', { name: 'Files' });
		expect(filesLink).toHaveAttribute('href', '/servers/7/files');
		expect(filesLink).toHaveAttribute('title', 'Files');
		expect(screen.queryByRole('link', { name: 'Logs' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Terminal' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Details' })).toBeNull();
	});
});

describe('fleet tab-aware auto-refresh', () => {
	let hiddenState = false;

	beforeEach(() => {
		vi.useFakeTimers();
		hiddenState = false;
		Object.defineProperty(document, 'hidden', {
			configurable: true,
			get: () => hiddenState
		});
	});

	afterEach(() => {
		vi.useRealTimers();
		Object.defineProperty(document, 'hidden', {
			configurable: true,
			get: () => false
		});
	});

	it('refreshes in the background every 30s without clearing rows or search input', async () => {
		mocks.user = { permissions: ['servers.read', 'alerts.read'] };
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		const searchInput = screen.getByLabelText('Search servers') as HTMLInputElement;
		fireEvent.input(searchInput, { target: { value: 'draft' } });

		const updated = makeResponse({
			servers: [{ ...makeResponse().servers[0], id: 7, name: 'web-01-updated' }]
		});
		vi.mocked(getFleetOverview).mockResolvedValueOnce(updated);

		await vi.advanceTimersByTimeAsync(30_000);
		await waitFor(() => expect(screen.getByText('web-01-updated')).toBeTruthy());
		expect(searchInput.value).toBe('draft');
		expect(listGroups).toHaveBeenCalledTimes(1);
		expect(listTags).toHaveBeenCalledTimes(1);
		expect(vi.mocked(getFleetOverview)).toHaveBeenLastCalledWith(
			expect.anything(),
			undefined,
			expect.objectContaining({ background: true })
		);
		expect(vi.mocked(listActiveAlertSnoozes)).toHaveBeenLastCalledWith(
			expect.anything(),
			expect.objectContaining({ background: true })
		);
		expect(vi.mocked(getStorageSummary)).toHaveBeenLastCalledWith(
			expect.anything(),
			expect.objectContaining({ background: true })
		);
	});

	it('pauses when tab is hidden or Auto toggle is turned off', async () => {
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		hiddenState = true;
		document.dispatchEvent(new Event('visibilitychange'));
		await tick();
		expect(screen.getByText('Paused')).toBeTruthy();

		await vi.advanceTimersByTimeAsync(30_000);
		expect(vi.mocked(getFleetOverview)).toHaveBeenCalledTimes(1);

		hiddenState = false;
		document.dispatchEvent(new Event('visibilitychange'));
		await tick();
		expect(screen.queryByText('Paused')).toBeNull();

		const toggle = screen.getByRole('button', { name: /Auto 30s/ });
		expect(toggle.getAttribute('aria-pressed')).toBe('true');
		fireEvent.click(toggle);
		await tick();
		expect(screen.getByRole('button', { name: 'Auto off' }).getAttribute('aria-pressed')).toBe('false');

		await vi.advanceTimersByTimeAsync(60_000);
		expect(vi.mocked(getFleetOverview)).toHaveBeenCalledTimes(1);
	});

	it('cleans up interval and visibility listener on unmount', async () => {
		const removeSpy = vi.spyOn(document, 'removeEventListener');
		const view = render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		view.unmount();

		await vi.advanceTimersByTimeAsync(60_000);
		expect(vi.mocked(getFleetOverview)).toHaveBeenCalledTimes(1);
		expect(removeSpy).toHaveBeenCalledWith('visibilitychange', expect.any(Function));
		removeSpy.mockRestore();
	});
});

describe('fleet organization manager', () => {
	it('hides Manage groups & tags without servers.organize permission', async () => {
		mocks.user = { permissions: ['servers.read'] };
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		expect(screen.queryByRole('button', { name: /Manage groups/ })).toBeNull();
	});

	it('supports groups and tags CRUD, error display, and clears deleted active filter', async () => {
		mocks.user = { permissions: ['servers.read', 'servers.organize'] };
		vi.mocked(createGroup).mockResolvedValue({
			id: 10, name: 'db', description: 'Databases', createdAt: 't', updatedAt: 't'
		});
		vi.mocked(updateGroup).mockResolvedValue({
			id: 1, name: 'production', description: 'Primary', createdAt: 't', updatedAt: 't'
		});
		vi.mocked(deleteGroup).mockResolvedValue(undefined);
		vi.mocked(createTag).mockResolvedValue({ id: 20, name: 'arm64', createdAt: 't' });
		vi.mocked(updateTag).mockResolvedValue({ id: 2, name: 'ubuntu', createdAt: 't' });
		vi.mocked(deleteTag).mockResolvedValue(undefined);

		render(Fleet);
		await navigateTo('?groupId=1');
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		fireEvent.click(screen.getByRole('button', { name: /Manage groups/ }));
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveAttribute('aria-modal', 'true');

		// Create group
		vi.mocked(listGroups).mockResolvedValue([
			{ id: 1, name: 'prod', description: null, createdAt: 't', updatedAt: 't' },
			{ id: 10, name: 'db', description: 'Databases', createdAt: 't', updatedAt: 't' }
		]);
		await fireEvent.input(screen.getByLabelText('New group name'), { target: { value: 'db' } });
		await fireEvent.input(screen.getByLabelText('New group description'), { target: { value: 'Databases' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add group' }));
		await waitFor(() => expect(createGroup).toHaveBeenCalledWith({ name: 'db', description: 'Databases' }));
		await waitFor(() => expect(within(dialog).getByText('Databases')).toBeTruthy());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Edit group prod' })).not.toBeDisabled());

		// Edit group
		vi.mocked(listGroups).mockResolvedValue([
			{ id: 1, name: 'production', description: 'Primary', createdAt: 't', updatedAt: 't' },
			{ id: 10, name: 'db', description: 'Databases', createdAt: 't', updatedAt: 't' }
		]);
		await fireEvent.click(screen.getByRole('button', { name: 'Edit group prod' }));
		await fireEvent.input(screen.getByLabelText('Edit group name'), { target: { value: 'production' } });
		await fireEvent.input(screen.getByLabelText('Edit group description'), { target: { value: 'Primary' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(updateGroup).toHaveBeenCalledWith(1, { name: 'production', description: 'Primary' }));
		await waitFor(() => expect(within(dialog).getByText('production')).toBeTruthy());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Rename tag linux' })).not.toBeDisabled());

		// Create & rename tag
		vi.mocked(listTags).mockResolvedValue([
			{ id: 2, name: 'linux', createdAt: 't' },
			{ id: 20, name: 'arm64', createdAt: 't' }
		]);
		await fireEvent.input(screen.getByLabelText('New tag name'), { target: { value: 'arm64' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add tag' }));
		await waitFor(() => expect(createTag).toHaveBeenCalledWith({ name: 'arm64' }));
		await waitFor(() => expect(within(dialog).getByText('arm64')).toBeTruthy());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Rename tag linux' })).not.toBeDisabled());

		vi.mocked(listTags).mockResolvedValue([
			{ id: 2, name: 'ubuntu', createdAt: 't' },
			{ id: 20, name: 'arm64', createdAt: 't' }
		]);
		await fireEvent.click(screen.getByRole('button', { name: 'Rename tag linux' }));
		await fireEvent.input(screen.getByLabelText('Edit tag name'), { target: { value: 'ubuntu' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() => expect(updateTag).toHaveBeenCalledWith(2, { name: 'ubuntu' }));
		await waitFor(() => expect(within(dialog).getByText('ubuntu')).toBeTruthy());
		await waitFor(() => expect(screen.getByRole('button', { name: 'Delete tag ubuntu' })).not.toBeDisabled());

		// API error display on tag delete
		vi.mocked(deleteTag).mockRejectedValueOnce(new ApiError(409, 'conflict', 'tag in use'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete tag ubuntu' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('tag in use'));
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

		// Delete currently-filtered group (id=1) -> clears groupId from URL
		vi.mocked(listGroups).mockResolvedValue([
			{ id: 10, name: 'db', description: 'Databases', createdAt: 't', updatedAt: 't' }
		]);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete group production' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
		await waitFor(() => expect(deleteGroup).toHaveBeenCalledWith(1));
		await waitFor(() => expect(vi.mocked(goto)).toHaveBeenCalled());
		expect(lastGotoUrl().searchParams.has('groupId')).toBe(false);

		// Escape closes dialog
		await fireEvent.keyDown(window, { key: 'Escape' });
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	});
});

describe('fleet category dropdown synchronization', () => {
	it('displays active Group and Tag labels even when options resolve asynchronously after URL filters', async () => {
		let resolveGroups!: (value: Array<{ id: number; name: string; description: string | null; createdAt: string; updatedAt: string }>) => void;
		let resolveTags!: (value: Array<{ id: number; name: string; createdAt: string }>) => void;
		vi.mocked(listGroups).mockReturnValue(new Promise((r) => { resolveGroups = r; }));
		vi.mocked(listTags).mockReturnValue(new Promise((r) => { resolveTags = r; }));
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			filters: {
				q: '', groupId: 1, tagId: 2, health: 'all', freshness: 'all',
				sort: 'name', dir: 'asc', page: 1, pageSize: 25
			}
		}));

		render(Fleet);
		await navigateTo('?groupId=1&tagId=2');

		const groupTrigger = await screen.findByLabelText('Group');
		const tagTrigger = screen.getByLabelText('Tag');

		resolveGroups([{ id: 1, name: 'production', description: null, createdAt: 't', updatedAt: 't' }]);
		resolveTags([{ id: 2, name: 'alpine', createdAt: 't' }]);

		await waitFor(() => expect(groupTrigger.textContent?.trim()).toBe('production'));
		expect(tagTrigger.textContent?.trim()).toBe('alpine');
	});

	it('resets Group and Tag dropdowns cleanly back to All groups and All tags', async () => {
		vi.mocked(listGroups).mockResolvedValue([{ id: 1, name: 'production', description: null, createdAt: 't', updatedAt: 't' }]);
		vi.mocked(listTags).mockResolvedValue([{ id: 2, name: 'alpine', createdAt: 't' }]);
		vi.mocked(getFleetOverview)
			.mockResolvedValueOnce(makeResponse({
				filters: {
					q: '', groupId: 1, tagId: 2, health: 'all', freshness: 'all',
					sort: 'name', dir: 'asc', page: 1, pageSize: 25
				}
			}))
			.mockResolvedValueOnce(makeResponse());

		render(Fleet);
		await navigateTo('?groupId=1&tagId=2');

		const groupTrigger = await screen.findByLabelText('Group');
		const tagTrigger = screen.getByLabelText('Tag');
		await waitFor(() => expect(groupTrigger.textContent?.trim()).toBe('production'));
		expect(tagTrigger.textContent?.trim()).toBe('alpine');

		await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
		await navigateTo('');

		await waitFor(() => {
			expect(screen.getByLabelText('Group').textContent?.trim()).toBe('All groups');
			expect(screen.getByLabelText('Tag').textContent?.trim()).toBe('All tags');
		});
	});
});

describe('fleet uptime heartbeat strip', () => {
	it('renders the Uptime column adjacent to Metrics with 24 heartbeat bars and tooltips', async () => {
		const response = makeResponse();
		response.servers[0].uptimePercent = 99.8;
		response.servers[0].heartbeats = [
			{ recordedAt: '2026-11-20T11:57:00Z', status: 'online' },
			{ recordedAt: '2026-11-20T11:58:00Z', status: 'degraded' },
			{ recordedAt: '2026-11-20T11:59:00Z', status: 'offline' }
		];
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);

		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		const headers = screen.getAllByRole('columnheader').map((h) => h.textContent?.trim());
		const uptimeIdx = headers.indexOf('Uptime');
		const metricsIdx = headers.indexOf('Metrics');
		expect(uptimeIdx).toBeGreaterThan(-1);
		expect(metricsIdx).toBe(uptimeIdx + 1);

		const strip = screen.getByTestId('heartbeat-strip');
		const slots = within(strip).getAllByTestId('heartbeat-slot');
		expect(slots).toHaveLength(24);
		expect(slots[21].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:57:00Z', 'Online'));
		expect(slots[22].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:58:00Z', 'Degraded'));
		expect(slots[23].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:59:00Z', 'Offline'));

		const uptime = screen.getByTestId('heartbeat-uptime');
		expect(uptime).toHaveTextContent('99.8%');
		expect(uptime.className).toContain('tabular-nums');
	});

	it('renders muted slots and dash when server has no heartbeat history', async () => {
		const response = makeResponse();
		response.servers[0].uptimePercent = null;
		response.servers[0].heartbeats = [];
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);

		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		expect(screen.getByTestId('heartbeat-uptime')).toHaveTextContent('—');
		const slots = screen.getAllByTestId('heartbeat-slot');
		expect(slots).toHaveLength(24);
		expect(slots.every((slot) => slot.getAttribute('data-status') === 'empty')).toBe(true);
	});

	it('keeps the calm empty state without rendering heartbeat strips for view_empty', async () => {
		mocks.user = {
			permissions: ['servers.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		vi.mocked(getFleetOverview).mockResolvedValueOnce(
			makeResponse({
				summary: { total: 0, online: 0, degraded: 0, offline: 0, unknown: 0, stale: 0 },
				servers: []
			})
		);

		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('No servers assigned to your scope')).toBeTruthy());
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByTestId('heartbeat-strip')).toBeNull();
	});

	it('renders Reboot and pending updates badges only when flagged', async () => {
		const flagged = makeResponse();
		flagged.servers[0].pendingUpdates = 12;
		flagged.servers[0].securityUpdates = 3;
		flagged.servers[0].rebootRequired = true;
		vi.mocked(getFleetOverview).mockResolvedValueOnce(flagged);

		const first = render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());

		const rebootBadge = screen.getByTestId('fleet-reboot-badge');
		expect(rebootBadge).toHaveTextContent('Reboot');
		const updatesBadge = screen.getByTestId('fleet-updates-badge');
		expect(updatesBadge).toHaveTextContent('12 updates');
		expect(updatesBadge.getAttribute('title')).toBe('12 updates (3 security)');
		first.unmount();

		const clean = makeResponse();
		clean.servers[0].pendingUpdates = 0;
		clean.servers[0].securityUpdates = 0;
		clean.servers[0].rebootRequired = false;
		vi.mocked(getFleetOverview).mockResolvedValueOnce(clean);

		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('web-01')).toBeTruthy());
		expect(screen.queryByTestId('fleet-reboot-badge')).toBeNull();
		expect(screen.queryByTestId('fleet-updates-badge')).toBeNull();
	});

	it('renders temperature metric on bare metal rows and omits it on VPS rows', async () => {
		const mixed = makeResponse({
			servers: [
				{
					...makeResponse().servers[0],
					id: 1,
					name: 'baremetal-01',
					tempCpuC: 54.0,
					tempMaxC: 68.4
				},
				{
					...makeResponse().servers[0],
					id: 2,
					name: 'baremetal-hot',
					tempCpuC: 86.0,
					tempMaxC: 91.2
				},
				{
					...makeResponse().servers[0],
					id: 3,
					name: 'vps-01',
					tempCpuC: null,
					tempMaxC: null
				}
			]
		});
		vi.mocked(getFleetOverview).mockResolvedValueOnce(mixed);

		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('baremetal-01')).toBeTruthy());

		const rows = screen.getAllByRole('row');
		const bmRow = rows.find((r) => r.textContent?.includes('baremetal-01'))!;
		const bmTemp = within(bmRow).getByTestId('fleet-temp-reading');
		expect(bmTemp).toHaveTextContent('68.4°C Temp');
		expect(bmTemp.className).toContain('text-muted-foreground');

		const hotRow = rows.find((r) => r.textContent?.includes('baremetal-hot'))!;
		const hotTemp = within(hotRow).getByTestId('fleet-temp-reading');
		expect(hotTemp).toHaveTextContent('91.2°C Temp');
		expect(hotTemp.className).toContain('text-destructive');

		const vpsRow = rows.find((r) => r.textContent?.includes('vps-01'))!;
		expect(within(vpsRow).queryByTestId('fleet-temp-reading')).toBeNull();
	});

	it('renders Groups & Tags header and 2-row group/tag layout with relaxed tag limit and overflow tooltips', async () => {
		const response = makeResponse({
			servers: [
				{
					...makeResponse().servers[0],
					id: 11,
					name: 'edge-gateway-01',
					hostname: '10.10.0.11',
					groups: [{ id: 1, name: 'Production Core Infrastructure' }],
					tags: [
						{ id: 1, name: 'linux' },
						{ id: 2, name: 'baremetal' },
						{ id: 3, name: 'jakarta' },
						{ id: 4, name: 'nvme' },
						{ id: 5, name: 'critical' },
						{ id: 6, name: 'monitored' }
					]
				}
			]
		});
		vi.mocked(getFleetOverview).mockResolvedValueOnce(response);

		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('edge-gateway-01')).toBeTruthy());

		expect(screen.getByRole('columnheader', { name: 'Groups & Tags' })).toBeTruthy();
		expect(screen.queryByRole('columnheader', { name: 'Context' })).toBeNull();

		const groupsRow = screen.getByTestId('fleet-row-groups');
		expect(within(groupsRow).getByText('Production Core Infrastructure')).toHaveAttribute(
			'title',
			'Production Core Infrastructure'
		);

		const tagsRow = screen.getByTestId('fleet-row-tags');
		expect(within(tagsRow).getByText('#linux')).toBeTruthy();
		expect(within(tagsRow).getByText('#baremetal')).toBeTruthy();
		expect(within(tagsRow).getByText('#jakarta')).toBeTruthy();
		expect(within(tagsRow).getByText('#nvme')).toBeTruthy();
		expect(within(tagsRow).queryByText('#critical')).toBeNull();

		const overflowBadge = within(tagsRow).getByText('+2');
		expect(overflowBadge).toHaveAttribute('title', '#critical, #monitored');
	});
});
