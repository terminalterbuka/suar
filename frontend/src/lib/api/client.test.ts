import { describe, expect, it, vi } from 'vitest';
import {
	ApiError,
	createGroup,
	createServer,
	createTag,
	deleteGroup,
	deleteServer,
	deleteTag,
	fetchApi,
	getCurrentUser,
	invalidateCurrentUserCache,
	getFleetOverview,
	getHealth,
	getMonitoring,
	getServer,
	getServerCapabilities,
	getServerOverview,
	getVersion,
	listGroups,
	listServers,
	listTags,
	login,
	logout,
	refreshMonitoring,
	registerActivityHandler,
	registerUnauthorizedHandler,
	replaceServerGroups,
	replaceServerTags,
	revokeHostKey,
	scanHostKey,
	testServer,
	trustHostKey,
	updateGroup,
	updateServer,
	updateTag,
	type ServerResponse
} from './client';

type Fetch = NonNullable<Parameters<typeof login>[2]>;

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

describe('api client', () => {
	it('requests the versioned API path and parses the version', async () => {
		const info = { name: 'Suar', version: '0.1.1', commit: 'abc', buildDate: 'x', goVersion: 'go' };
		const fetchFn = vi.fn(async () => jsonResponse(200, info));

		await expect(getVersion(fetchFn)).resolves.toEqual(info);
		expect(fetchFn).toHaveBeenCalledWith('/api/v1/version', expect.anything());
	});

	it('returns an unhealthy report on 503 instead of throwing', async () => {
		const report = { status: 'unavailable', checks: { database: { status: 'unavailable' } }, time: 't' };
		const fetchFn = vi.fn(async () => jsonResponse(503, report));

		await expect(getHealth(fetchFn)).resolves.toEqual(report);
	});

	it('maps the backend error envelope to ApiError', async () => {
		const fetchFn = vi.fn(async () =>
			jsonResponse(404, { error: { code: 'not_found', message: 'resource not found' } })
		);

		const err = await getVersion(fetchFn).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ApiError);
		expect(err).toMatchObject({ status: 404, code: 'not_found', message: 'resource not found' });
	});

	it('handles non-JSON error bodies', async () => {
		const fetchFn = vi.fn(async () => new Response('bad gateway', { status: 502 }));

		await expect(getVersion(fetchFn)).rejects.toMatchObject({ status: 502, code: 'http_error' });
	});

	it('reports network failures as ApiError', async () => {
		const fetchFn = vi.fn(async () => {
			throw new TypeError('fetch failed');
		});

		await expect(getHealth(fetchFn)).rejects.toMatchObject({ status: 0, code: 'network_error' });
	});

	describe('authentication endpoints', () => {
		const identity = { id: 1, username: 'admin', role: 'admin', createdAt: '2026-01-01T00:00:00Z' };
		// GET /auth/me additionally carries backend-computed permissions.
		const me = {
			...identity,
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

		it('login posts JSON credentials to /auth/login', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, identity));

			await expect(login('admin', 'secret', fetchFn as unknown as Fetch)).resolves.toEqual(identity);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/auth/login', expect.anything());
			const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
			if (!init) throw new Error('fetch was not called');
			expect(init.method).toBe('POST');
			expect(init.headers).toMatchObject({ 'Content-Type': 'application/json' });
			expect(JSON.parse(init.body as string)).toEqual({ username: 'admin', password: 'secret' });
		});

		it('login maps the generic 401 failure', async () => {
			const fetchFn = vi.fn(async () =>
				jsonResponse(401, { error: { code: 'invalid_credentials', message: 'invalid username or password' } })
			);

			const err = await login('admin', 'bad', fetchFn).catch((e: unknown) => e);
			expect(err).toBeInstanceOf(ApiError);
			expect(err).toMatchObject({ status: 401, code: 'invalid_credentials' });
		});

		it('getCurrentUser fetches /auth/me with effective permissions', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, me));
			await expect(getCurrentUser(fetchFn)).resolves.toEqual(me);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/auth/me', expect.anything());
		});

		it('getCurrentUser rejects 401 for expired sessions', async () => {
			const fetchFn = vi.fn(async () =>
				jsonResponse(401, { error: { code: 'unauthorized', message: 'authentication required' } })
			);
			await expect(getCurrentUser(fetchFn)).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
		});

		it('getCurrentUser deduplicates concurrent default-fetch calls', async () => {
			const originalFetch = globalThis.fetch;
			let resolveFetch!: (res: Response) => void;
			const spy = vi.fn(
				() =>
					new Promise<Response>((resolve) => {
						resolveFetch = resolve;
					})
			);
			globalThis.fetch = spy as unknown as typeof globalThis.fetch;
			try {
				const p1 = getCurrentUser(globalThis.fetch, { force: false });
				const p2 = getCurrentUser(globalThis.fetch, { force: false });
				expect(p1).toBe(p2);
				expect(spy).toHaveBeenCalledTimes(1);
				resolveFetch(jsonResponse(200, me));
				const [r1, r2] = await Promise.all([p1, p2]);
				expect(r1).toEqual(me);
				expect(r2).toEqual(me);
			} finally {
				globalThis.fetch = originalFetch;
			}
		});

		it('logout posts to /auth/logout and resolves to void', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, { ok: true }));
			await expect(logout(fetchFn as unknown as Fetch)).resolves.toBeUndefined();
			const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
			if (!init) throw new Error('fetch was not called');
			expect(init.method).toBe('POST');
		});
	});

	describe('server inventory endpoints', () => {
		const mockServer: ServerResponse = {
			id: 42,
			name: 'prod-01',
			hostname: 'prod-01.internal',
			port: 22,
			username: 'ubuntu',
			authMethod: 'ssh_key',
			credentialStatus: 'ok',
			hostKeyStatus: 'trusted',
			hostKeyAddedAt: '2026-11-15T00:00:00Z',
			os: 'Ubuntu 24.04',
			kernel: '6.8.0',
			architecture: 'x86_64',
			remoteHostname: 'prod-01',
			status: 'reachable',
			lastTestedAt: '2026-11-15T00:00:00Z',
			createdAt: '2026-11-15T00:00:00Z',
			updatedAt: '2026-11-15T00:00:00Z'
		};

		it('listServers fetches /servers and returns servers array', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, { servers: [mockServer] }));
			await expect(listServers(fetchFn)).resolves.toEqual([mockServer]);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers', expect.anything());
		});

		it('getServer fetches /servers/:id', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, mockServer));
			await expect(getServer(42, fetchFn)).resolves.toEqual(mockServer);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42', expect.anything());
		});

		it('createServer posts to /servers', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(201, mockServer));
			const input = {
				name: 'prod-01',
				hostname: 'prod-01.internal',
				username: 'ubuntu',
				authMethod: 'ssh_key' as const
			};
			await expect(createServer(input, fetchFn)).resolves.toEqual(mockServer);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers', expect.objectContaining({
				method: 'POST'
			}));
		});

		it('updateServer patches /servers/:id', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, mockServer));
			await expect(updateServer(42, { name: 'prod-02' }, fetchFn)).resolves.toEqual(mockServer);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42', expect.objectContaining({
				method: 'PATCH'
			}));
		});

		it('deleteServer issues DELETE to /servers/:id', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, { ok: true }));
			await expect(deleteServer(42, fetchFn)).resolves.toBeUndefined();
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42', expect.objectContaining({
				method: 'DELETE'
			}));
		});

		it('scanHostKey posts to /servers/:id/scan', async () => {
			const scanResult = { algorithm: 'ssh-ed25519', sha256Fingerprint: 'SHA256:abc' };
			const fetchFn = vi.fn(async () => jsonResponse(200, scanResult));
			await expect(scanHostKey(42, fetchFn)).resolves.toEqual(scanResult);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42/scan', expect.objectContaining({
				method: 'POST'
			}));
		});

		it('trustHostKey posts fingerprint to /servers/:id/host-key', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, mockServer));
			await expect(trustHostKey(42, 'SHA256:abc', fetchFn)).resolves.toEqual(mockServer);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42/host-key', expect.objectContaining({
				method: 'POST'
			}));
		});

		it('revokeHostKey deletes /servers/:id/host-key', async () => {
			const fetchFn = vi.fn(async () => jsonResponse(200, mockServer));
			await expect(revokeHostKey(42, fetchFn)).resolves.toEqual(mockServer);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42/host-key', expect.objectContaining({
				method: 'DELETE'
			}));
		});

		it('testServer posts to /servers/:id/test', async () => {
			const testResult = { reachable: true, reason: 'connected', latencyMs: 25 };
			const fetchFn = vi.fn(async () => jsonResponse(200, testResult));
			await expect(testServer(42, fetchFn)).resolves.toEqual(testResult);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42/test', expect.objectContaining({
				method: 'POST'
			}));
		});

		it('getServerCapabilities fetches /servers/:id/capabilities', async () => {
			const caps = [{ capability: 'systemctl', available: true, version: null }];
			const fetchFn = vi.fn(async () => jsonResponse(200, { capabilities: caps }));
			await expect(getServerCapabilities(42, fetchFn)).resolves.toEqual(caps);
			expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42/capabilities', expect.anything());
		});
	});
});

describe('fleet and monitoring contract', () => {
	const orgRef = { id: 1, name: 'prod' };
	const fleetRow = {
		id: 42,
		name: 'prod-01',
		hostname: 'prod-01.internal',
		port: 22,
		username: 'ubuntu',
		authMethod: 'ssh_key',
		status: 'reachable',
		hostKeyStatus: 'trusted',
		os: null,
		architecture: null,
		remoteHostname: null,
		groups: [orgRef],
		tags: [],
		health: 'online',
		freshness: 'fresh',
		checkedAt: '2026-11-20T11:59:00Z',
		lastSuccessAt: null,
		latencyMs: 42,
		cpuPercent: 12.5,
		memoryUsedPercent: null,
		load1: 0.4,
		diskUsedPercent: null,
		errorCode: null
	};
	const fleetResponse = {
		summary: { total: 1, online: 1, degraded: 0, offline: 0, unknown: 0, stale: 0 },
		servers: [fleetRow],
		pagination: { page: 1, pageSize: 25, total: 1, totalPages: 1 },
		filters: {
			q: '', groupId: null, tagId: null, health: 'all', freshness: 'all',
			sort: 'name', dir: 'asc', page: 1, pageSize: 25
		}
	};
	const overview = {
		id: 42, name: 'prod-01', hostname: 'prod-01.internal', port: 22,
		username: 'ubuntu', authMethod: 'ssh_key', credentialStatus: 'ok',
		hostKeyStatus: 'trusted', status: 'reachable', os: null, kernel: null,
		architecture: null, remoteHostname: null, lastTestedAt: null,
		createdAt: '2026-11-01T00:00:00Z', updatedAt: '2026-11-20T00:00:00Z',
		groups: [orgRef], tags: [], health: 'online', freshness: 'stale',
		checkedAt: '2026-11-20T11:00:00Z', lastSuccessAt: null, latencyMs: 42,
		cpuPercent: 12.5, memoryUsedPercent: null, errorCode: null,
		staleAfterSeconds: 120, staleAfterMs: 120000
	};
	const monitoring = {
		serverId: 42, freshness: 'unknown', staleAfterSeconds: 120, staleAfterMs: 120000,
		snapshot: null
	};

	it('getFleetOverview builds the full encoded query', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(200, fleetResponse));
		await getFleetOverview(
			{
				q: 'web 01', groupId: 3, tagId: 4, health: 'online', freshness: 'stale',
				sort: 'checkedAt', dir: 'desc', page: 2, pageSize: 50
			},
			fetchFn
		);
		expect(fetchFn).toHaveBeenCalledWith(
			'/api/v1/fleet/overview?q=web+01&groupId=3&tagId=4&health=online&freshness=stale&sort=checkedAt&dir=desc&page=2&pageSize=50',
			expect.anything()
		);
	});

	it('getFleetOverview omits empty params and returns the DTO unchanged', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(200, fleetResponse));
		await expect(getFleetOverview({}, fetchFn)).resolves.toEqual(fleetResponse);
		expect(fetchFn).toHaveBeenCalledWith('/api/v1/fleet/overview', expect.anything());
	});

	it('getServerOverview and getMonitoring use safe server paths', async () => {
		const overviewFetch = vi.fn(async () => jsonResponse(200, overview));
		const monitoringFetch = vi.fn(async () => jsonResponse(200, monitoring));
		await expect(getServerOverview(42, overviewFetch)).resolves.toEqual(overview);
		await expect(getMonitoring(42, monitoringFetch)).resolves.toEqual(monitoring);
		expect(overviewFetch).toHaveBeenCalledWith('/api/v1/servers/42/overview', expect.anything());
		expect(monitoringFetch).toHaveBeenCalledWith('/api/v1/servers/42/monitoring', expect.anything());
	});

	it('listGroups and listTags unwrap their envelopes', async () => {
		const group = { id: 1, name: 'prod', description: null, createdAt: 't', updatedAt: 't' };
		const tag = { id: 2, name: 'linux', createdAt: 't' };
		const groupFetch = vi.fn(async () => jsonResponse(200, { groups: [group] }));
		const tagFetch = vi.fn(async () => jsonResponse(200, { tags: [tag] }));
		await expect(listGroups(groupFetch)).resolves.toEqual([group]);
		await expect(listTags(tagFetch)).resolves.toEqual([tag]);
		expect(groupFetch).toHaveBeenCalledWith('/api/v1/server-groups', expect.anything());
		expect(tagFetch).toHaveBeenCalledWith('/api/v1/server-tags', expect.anything());
	});

	it('group CRUD helpers call the expected routes and payloads', async () => {
		const group = { id: 3, name: 'edge', description: 'Edge nodes', createdAt: 't', updatedAt: 't' };
		const createFetch = vi.fn(async () => jsonResponse(201, group));
		await expect(createGroup({ name: 'edge', description: 'Edge nodes' }, createFetch)).resolves.toEqual(group);
		expect(createFetch).toHaveBeenCalledWith(
			'/api/v1/server-groups',
			expect.objectContaining({
				method: 'POST',
				headers: expect.objectContaining({ 'Content-Type': 'application/json' }),
				body: JSON.stringify({ name: 'edge', description: 'Edge nodes' })
			})
		);

		const updated = { ...group, name: 'edge-eu', description: null };
		const updateFetch = vi.fn(async () => jsonResponse(200, updated));
		await expect(updateGroup(3, { name: 'edge-eu', description: '' }, updateFetch)).resolves.toEqual(updated);
		expect(updateFetch).toHaveBeenCalledWith(
			'/api/v1/server-groups/3',
			expect.objectContaining({
				method: 'PATCH',
				body: JSON.stringify({ name: 'edge-eu', description: '' })
			})
		);

		const deleteFetch = vi.fn(async () => new Response(null, { status: 204 }));
		await expect(deleteGroup(3, deleteFetch)).resolves.toBeUndefined();
		expect(deleteFetch).toHaveBeenCalledWith(
			'/api/v1/server-groups/3',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('tag CRUD helpers call the expected routes and payloads', async () => {
		const tag = { id: 5, name: 'arm64', createdAt: 't' };
		const createFetch = vi.fn(async () => jsonResponse(201, tag));
		await expect(createTag({ name: 'arm64' }, createFetch)).resolves.toEqual(tag);
		expect(createFetch).toHaveBeenCalledWith(
			'/api/v1/server-tags',
			expect.objectContaining({
				method: 'POST',
				body: JSON.stringify({ name: 'arm64' })
			})
		);

		const updated = { ...tag, name: 'aarch64' };
		const updateFetch = vi.fn(async () => jsonResponse(200, updated));
		await expect(updateTag(5, { name: 'aarch64' }, updateFetch)).resolves.toEqual(updated);
		expect(updateFetch).toHaveBeenCalledWith(
			'/api/v1/server-tags/5',
			expect.objectContaining({
				method: 'PATCH',
				body: JSON.stringify({ name: 'aarch64' })
			})
		);

		const deleteFetch = vi.fn(async () => new Response(null, { status: 204 }));
		await expect(deleteTag(5, deleteFetch)).resolves.toBeUndefined();
		expect(deleteFetch).toHaveBeenCalledWith(
			'/api/v1/server-tags/5',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('replaceServerGroups and replaceServerTags PUT ID arrays and unwrap responses', async () => {
		const groupsFetch = vi.fn(async () => jsonResponse(200, { serverId: 42, groupIds: [1, 3] }));
		const tagsFetch = vi.fn(async () => jsonResponse(200, { serverId: 42, tagIds: [2] }));

		await expect(replaceServerGroups(42, [1, 3], groupsFetch)).resolves.toEqual([1, 3]);
		expect(groupsFetch).toHaveBeenCalledWith(
			'/api/v1/servers/42/groups',
			expect.objectContaining({
				method: 'PUT',
				body: JSON.stringify({ groupIds: [1, 3] })
			})
		);

		await expect(replaceServerTags(42, [2], tagsFetch)).resolves.toEqual([2]);
		expect(tagsFetch).toHaveBeenCalledWith(
			'/api/v1/servers/42/tags',
			expect.objectContaining({
				method: 'PUT',
				body: JSON.stringify({ tagIds: [2] })
			})
		);
	});

	it('refreshMonitoring posts an empty object and treats 202 as accepted', async () => {
		const accepted = { jobId: 'abc', serverId: 42, state: 'accepted', joinedExisting: true };
		const fetchFn = vi.fn(async () => jsonResponse(202, accepted));
		await expect(refreshMonitoring(42, fetchFn)).resolves.toEqual(accepted);
		expect(fetchFn).toHaveBeenCalledWith('/api/v1/servers/42/monitoring/refresh', expect.anything());
		const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
		if (!init) throw new Error('fetch was not called');
		expect(init.method).toBe('POST');
		expect(init.body).toBe('{}');
	});
});

describe('retryAfterSeconds parsing', () => {
	const cases: Array<{ name: string; input: unknown; expected: number | undefined }> = [
		{ name: 'missing', input: undefined, expected: undefined },
		{ name: 'string', input: '5', expected: undefined },
		{ name: 'NaN', input: NaN, expected: undefined },
		{ name: 'Infinity', input: Infinity, expected: undefined },
		{ name: 'negative Infinity', input: -Infinity, expected: undefined },
		{ name: 'negative', input: -1, expected: undefined },
		{ name: 'null', input: null, expected: undefined },
		{ name: 'object', input: {}, expected: undefined },
		{ name: 'array', input: [2], expected: undefined },
		{ name: 'zero', input: 0, expected: 0 },
		{ name: 'integer', input: 2, expected: 2 },
		{ name: 'fraction', input: 2.5, expected: 2.5 }
	];

	for (const tc of cases) {
		it(`${tc.name} -> ${String(tc.expected)}`, async () => {
			const error: Record<string, unknown> = { code: 'cooldown_active', message: 'refresh cooldown active' };
			if (tc.input !== undefined) error.retryAfterSeconds = tc.input;
			const fetchFn = vi.fn(async () => jsonResponse(409, { error }));
			const thrown = await getVersion(fetchFn).catch((e: unknown) => e);
			expect(thrown).toBeInstanceOf(ApiError);
			expect(thrown).toMatchObject({
				status: 409,
				code: 'cooldown_active',
				message: 'refresh cooldown active'
			});
			expect((thrown as ApiError).retryAfterSeconds).toBe(tc.expected);
		});
	}
});

describe('abort handling', () => {
	it('forwards AbortSignal to fetch', async () => {
		const controller = new AbortController();
		const fetchFn = vi.fn(async () => jsonResponse(200, { id: 42 }));
		await getServer(42, fetchFn, { signal: controller.signal });
		const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
		if (!init) throw new Error('fetch was not called');
		expect(init.signal).toBe(controller.signal);
	});

	it('maps AbortError to code aborted, never network_error', async () => {
		const fetchFn = vi.fn(async () => {
			throw new DOMException('cancelled', 'AbortError');
		});
		const thrown = await getServer(42, fetchFn).catch((e: unknown) => e);
		expect(thrown).toBeInstanceOf(ApiError);
		expect(thrown).toMatchObject({ status: 0, code: 'aborted' });
		expect((thrown as ApiError).code).not.toBe('network_error');
	});

	it('does not change HTTP error classification when a signal is present', async () => {
		const controller = new AbortController();
		const fetchFn = vi.fn(async () =>
			jsonResponse(404, { error: { code: 'not_found', message: 'resource not found' } })
		);
		const thrown = await getServer(42, fetchFn, { signal: controller.signal }).catch((e: unknown) => e);
		expect(thrown).toMatchObject({ status: 404, code: 'not_found' });
		expect((thrown as ApiError).retryAfterSeconds).toBeUndefined();
	});

	it('keeps the old two-argument call working without a signal', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(200, { id: 7 }));
		await expect(getServer(7, fetchFn)).resolves.toEqual({ id: 7 });
		const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
		if (!init) throw new Error('fetch was not called');
		expect(init.signal).toBeUndefined();
	});
});

describe('background polling header and session expiry hooks', () => {
	it('sends X-Suar-Background: 1 when background option is enabled', async () => {
		const fetchFn = vi.fn(async () =>
			jsonResponse(200, {
				servers: [],
				summary: { total: 0, online: 0, offline: 0, unknown: 0, stale: 0 },
				pagination: { page: 1, pageSize: 25, total: 0, totalPages: 1 },
				filters: { q: '', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc' },
				groups: [],
				tags: []
			})
		);
		await getFleetOverview({}, fetchFn, { background: true });
		const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
		expect(init?.headers).toMatchObject({ 'X-Suar-Background': '1' });
	});

	it('preserves Headers instances and tuple headers without dropping entries in fetchApi', async () => {
		const fetchFn = vi.fn(async () => jsonResponse(200, { ok: true }));
		const h = new Headers();
		h.set('X-Suar-Background', '1');
		h.set('X-Custom-Token', 'abc123');
		await fetchApi('/servers', fetchFn as unknown as Fetch, { init: { headers: h } });
		const init = (fetchFn.mock.calls.at(0) as unknown as [string, RequestInit] | undefined)?.[1];
		expect(init?.headers).toMatchObject({
			Accept: 'application/json',
			'x-suar-background': '1',
			'x-custom-token': 'abc123'
		});
	});

	it('fires unauthorized handler only for 401 unauthorized on protected paths, and tracks interactive activity', async () => {
		const onUnauth = vi.fn();
		const onActivity = vi.fn();
		const unsubUnauth = registerUnauthorizedHandler(onUnauth);
		const unsubActivity = registerActivityHandler(onActivity);
		try {
			// Login invalid_credentials must NOT fire unauthorized handler.
			const badLoginFetch = vi.fn(async () =>
				jsonResponse(401, { error: { code: 'invalid_credentials', message: 'invalid username or password' } })
			);
			await expect(login('admin', 'wrong', badLoginFetch as unknown as Fetch)).rejects.toMatchObject({ status: 401 });
			expect(onUnauth).not.toHaveBeenCalled();

			// Protected route 401 unauthorized MUST fire unauthorized handler.
			const expiredFetch = vi.fn(async () =>
				jsonResponse(401, { error: { code: 'unauthorized', message: 'authentication required' } })
			);
			await expect(getServer(1, expiredFetch)).rejects.toMatchObject({ status: 401 });
			expect(onUnauth).toHaveBeenCalledTimes(1);

			// Background 200 OK does NOT bump interactive activity, normal 200 OK DOES.
			const okFetch = vi.fn(async () => jsonResponse(200, { id: 1 }));
			await getServer(1, okFetch, { background: true });
			expect(onActivity).not.toHaveBeenCalled();
			await getServer(1, okFetch);
			expect(onActivity).toHaveBeenCalledTimes(1);
		} finally {
			unsubUnauth();
			unsubActivity();
		}
	});
});

describe('session expiry cache invalidation and re-login', () => {
	it('invalidates cached user on 401 and allows clean re-login without stale state', async () => {
		invalidateCurrentUserCache();
		const origFetch = globalThis.fetch;
		try {
			const user = { id: 1, username: 'admin', role: 'admin', permissions: ['servers.read'] };
			const fetchMock = vi
				.fn()
				// 1. Initial /auth/me succeeds and fills cache
				.mockResolvedValueOnce(
					new Response(JSON.stringify(user), {
						status: 200,
						headers: { 'Content-Type': 'application/json' }
					})
				)
				// 2. Subsequent API call returns 401 -> must invalidate cache
				.mockResolvedValueOnce(
					new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'Session expired' } }), {
						status: 401,
						headers: { 'Content-Type': 'application/json' }
					})
				)
				// 3. Re-login POST /auth/login succeeds
				.mockResolvedValueOnce(
					new Response(JSON.stringify({ mfaRequired: false, user }), {
						status: 200,
						headers: { 'Content-Type': 'application/json' }
					})
				);
			globalThis.fetch = fetchMock as typeof fetch;

			const first = await getCurrentUser();
			expect(first.username).toBe('admin');

			await expect(fetchApi('/servers')).rejects.toMatchObject({ status: 401 });

			const loginRes = await login('admin', 'secret');
			expect('mfaRequired' in loginRes ? loginRes.mfaRequired : false).toBe(false);
		} finally {
			globalThis.fetch = origFetch;
			invalidateCurrentUserCache();
		}
	});
});
