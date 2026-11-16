import { describe, expect, it, vi } from 'vitest';
import {
	ApiError,
	createServer,
	deleteServer,
	getCurrentUser,
	getHealth,
	getServer,
	getServerCapabilities,
	getVersion,
	listServers,
	login,
	logout,
	revokeHostKey,
	scanHostKey,
	testServer,
	trustHostKey,
	updateServer,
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
