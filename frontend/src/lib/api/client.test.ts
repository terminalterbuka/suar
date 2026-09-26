import { describe, expect, it, vi } from 'vitest';
import { ApiError, getHealth, getVersion } from './client';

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
});
