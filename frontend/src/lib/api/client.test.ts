import { describe, expect, it, vi } from 'vitest';
import { ApiError, getCurrentUser, getHealth, getVersion, login, logout } from './client';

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
});
