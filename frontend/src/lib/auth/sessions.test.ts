import { describe, expect, it, vi } from 'vitest';
import {
	keepaliveSession,
	listActiveSessions,
	parseUserAgentSummary,
	revokeOtherSessions,
	revokeSession
} from './sessions';

type Fetch = typeof fetch;

function jsonResponse(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

describe('parseUserAgentSummary', () => {
	it('formats common browsers and operating systems', () => {
		expect(
			parseUserAgentSummary(
				'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36'
			).label
		).toBe('Chrome on Linux');
		expect(
			parseUserAgentSummary(
				'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:132.0) Gecko/20100101 Firefox/132.0'
			).label
		).toBe('Firefox on macOS');
		expect(
			parseUserAgentSummary(
				'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0'
			).label
		).toBe('Microsoft Edge on Windows');
		expect(
			parseUserAgentSummary(
				'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile Safari/604.1'
			).label
		).toBe('Safari on iOS');
		expect(parseUserAgentSummary('curl/8.7.1').label).toBe('curl');
		expect(parseUserAgentSummary('').label).toBe('Unknown device');
	});
});

describe('session management API client', () => {
	it('calls keepalive, list, revoke one, and revoke others endpoints', async () => {
		const fetchFn = vi.fn(async () =>
			jsonResponse(200, {
				sessions: [],
				idle_timeout_seconds: 3600,
				session_id: 1,
				last_activity_at: '2026-12-15T10:00:00Z',
				session_expires_at: '2026-12-16T10:00:00Z',
				ok: true,
				revoked_count: 2
			})
		) as unknown as Fetch;

		await keepaliveSession(fetchFn);
		expect(fetchFn).toHaveBeenNthCalledWith(
			1,
			'/api/v1/auth/session/keepalive',
			expect.objectContaining({ method: 'POST' })
		);

		await listActiveSessions(fetchFn);
		expect(fetchFn).toHaveBeenNthCalledWith(2, '/api/v1/auth/sessions', expect.anything());

		await revokeSession(42, fetchFn);
		expect(fetchFn).toHaveBeenNthCalledWith(
			3,
			'/api/v1/auth/sessions/42',
			expect.objectContaining({ method: 'DELETE' })
		);

		const res = await revokeOtherSessions(fetchFn);
		expect(res.revoked_count).toBe(2);
		expect(fetchFn).toHaveBeenNthCalledWith(
			4,
			'/api/v1/auth/sessions',
			expect.objectContaining({ method: 'DELETE' })
		);
	});
});
