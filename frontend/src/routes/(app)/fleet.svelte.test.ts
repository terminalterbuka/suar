import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { tick } from 'svelte';
import {
	ApiError,
	getFleetOverview,
	listGroups,
	listTags,
	type FleetOverviewResponse
} from '$lib/api/client';
import type { FleetQueryParams } from '$lib/fleet/types';
import Fleet from './+page.svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
	url: new URL('http://suar.test/'),
	afterNavigate: null as null | (() => void | Promise<void>)
}));

vi.mock('$app/state', () => ({
	page: { get url() { return mocks.url; } }
}));
vi.mock('$app/navigation', () => ({
	goto: vi.fn(),
	afterNavigate: vi.fn((cb: () => void | Promise<void>) => { mocks.afterNavigate = cb; })
}));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, getFleetOverview: vi.fn(), listGroups: vi.fn(), listTags: vi.fn() };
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
	mocks.afterNavigate = null;
	mocks.url = new URL('http://suar.test/');
	vi.mocked(listGroups).mockResolvedValue([{ id: 1, name: 'prod', description: null, createdAt: 't', updatedAt: 't' }]);
	vi.mocked(listTags).mockResolvedValue([{ id: 2, name: 'linux', createdAt: 't' }]);
	vi.mocked(getFleetOverview).mockResolvedValue(makeResponse());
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
		expect(screen.getByLabelText('Freshness: Fresh')).toBeTruthy();
		expect(screen.getAllByRole('link', { name: 'web-01' })[0]).toHaveAttribute('href', '/servers/7');
	});

	it('shows a distinct empty fleet state', async () => {
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			summary: { total: 0, online: 0, degraded: 0, offline: 0, unknown: 0, stale: 0 },
			servers: []
		}));
		render(Fleet);
		await navigateTo();
		await waitFor(() => expect(screen.getByText('No servers registered')).toBeTruthy());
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

	it('serializes group and health filters in the URL', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.change(screen.getByLabelText('Group'), { target: { value: '1' } });
		expect(lastGotoUrl().searchParams.get('groupId')).toBe('1');
		fireEvent.change(screen.getByLabelText('Health'), { target: { value: 'online' } });
		expect(lastGotoUrl().searchParams.get('health')).toBe('online');
	});

	it('serializes sort and direction with normal history', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.change(screen.getByLabelText('Sort by'), { target: { value: 'checkedAt' } });
		expect(lastGotoUrl().searchParams.get('sort')).toBe('checkedAt');
		fireEvent.change(screen.getByLabelText('Direction'), { target: { value: 'desc' } });
		expect(lastGotoUrl().searchParams.get('dir')).toBe('desc');
		const call = vi.mocked(goto).mock.calls.at(-1);
		expect(call?.[1]).toEqual({ noScroll: true });
	});

	it('resets pagination when a filter changes', async () => {
		vi.mocked(getFleetOverview).mockResolvedValue(makeResponse({
			filters: { q: '', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc', page: 3, pageSize: 25 }
		}));
		render(Fleet);
		await navigateTo('?page=3');
		fireEvent.change(screen.getByLabelText('Freshness'), { target: { value: 'stale' } });
		const url = lastGotoUrl();
		expect(url.searchParams.get('freshness')).toBe('stale');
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
		fireEvent.change(screen.getByLabelText('Rows per page'), { target: { value: '50' } });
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
		fireEvent.change(screen.getByLabelText('Health'), { target: { value: 'online' } });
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

	it('the debounce timer still performs its own single navigation', async () => {
		render(Fleet);
		await navigateTo();
		fireEvent.input(screen.getByLabelText('Search servers'), { target: { value: 'debounced' } });
		vi.advanceTimersByTime(300);
		expect(vi.mocked(goto)).toHaveBeenCalledTimes(1);
		expect(lastGotoUrl().searchParams.get('q')).toBe('debounced');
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
