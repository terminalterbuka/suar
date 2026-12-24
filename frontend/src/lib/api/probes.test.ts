import { describe, expect, it, vi } from 'vitest';
import {
	computeTlsDaysRemaining,
	createProbe,
	deleteProbe,
	formatProbeApiError,
	formatProbeStatus,
	getProbe,
	listProbes,
	ProbeApiError,
	runProbeNow,
	updateProbe,
	type EndpointProbe
} from './probes';

function jsonRes(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json', ...headers }
	});
}

const sampleProbe: EndpointProbe = {
	id: 1,
	name: 'API Health',
	probeType: 'https',
	target: 'https://api.example.com/healthz',
	serverId: 7,
	groupId: null,
	intervalSec: 300,
	timeoutMs: 5000,
	httpMethod: 'GET',
	expectedStatusMin: 200,
	expectedStatusMax: 399,
	followRedirects: true,
	tlsVerify: true,
	tlsWarnDays: 30,
	tlsCritDays: 7,
	sniServerName: '',
	enabled: true,
	lastStatus: 'up',
	lastCheckedAt: '2026-12-24T10:00:00Z',
	lastLatencyMs: 42,
	lastHttpStatus: 200,
	lastTlsNotAfter: '2027-02-01T00:00:00Z',
	lastErrorCode: '',
	lastErrorMessage: '',
	createdAt: '2026-12-24T09:00:00Z',
	updatedAt: '2026-12-24T10:00:00Z',
	history: []
};

describe('probes API client', () => {
	it('serializes listProbes query parameters and calls CRUD endpoints', async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(jsonRes({ probes: [sampleProbe] }))
			.mockResolvedValueOnce(jsonRes({ probe: sampleProbe }))
			.mockResolvedValueOnce(jsonRes({ probe: sampleProbe }, 201))
			.mockResolvedValueOnce(jsonRes({ probe: sampleProbe }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(
				jsonRes({
					probe: sampleProbe,
					result: {
						id: 99,
						probeId: 1,
						status: 'up',
						latencyMs: 30,
						httpStatus: 200,
						tlsNotBefore: null,
						tlsNotAfter: null,
						tlsIssuer: '',
						tlsSubject: '',
						tlsSans: [],
						tlsDaysRemaining: null,
						errorCode: '',
						errorMessage: '',
						checkedAt: '2026-12-24T10:05:00Z'
					}
				})
			);

		const list = await listProbes({ historyLimit: 20, serverId: 7, groupId: 3 }, fetchMock);
		expect(list).toHaveLength(1);
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/probes?history_limit=20&server_id=7&group_id=3');

		const detail = await getProbe(1, 50, fetchMock);
		expect(detail.id).toBe(1);
		expect(fetchMock.mock.calls[1]?.[0]).toContain('/probes/1?limit=50');

		const created = await createProbe(
			{ name: 'API Health', probeType: 'https', target: 'https://api.example.com/healthz' },
			fetchMock
		);
		expect(created.name).toBe('API Health');

		const updated = await updateProbe(1, { intervalSec: 120 }, fetchMock);
		expect(updated.id).toBe(1);

		await deleteProbe(1, fetchMock);
		expect(fetchMock.mock.calls[4]?.[1]?.method).toBe('DELETE');

		const run = await runProbeNow(1, fetchMock);
		expect(run.result.status).toBe('up');
	});

	it('extracts Retry-After from HTTP header or JSON body on 429 and maps 409/403 errors', async () => {
		const header429 = vi.fn<typeof fetch>().mockResolvedValueOnce(
			jsonRes(
				{ error: { code: 'rate_limited', message: 'slow down' } },
				429,
				{ 'Retry-After': '10' }
			)
		);
		await expect(runProbeNow(1, header429)).rejects.toMatchObject({
			name: 'ProbeApiError',
			status: 429,
			retryAfterSeconds: 10
		});

		const body429 = vi.fn<typeof fetch>().mockResolvedValueOnce(
			jsonRes({ error: { code: 'rate_limited', message: 'burst', retryAfterSeconds: 17 } }, 429)
		);
		await expect(runProbeNow(1, body429)).rejects.toMatchObject({
			status: 429,
			retryAfterSeconds: 17
		});

		const conflict = new ProbeApiError(409, 'already_exists', 'duplicate');
		expect(formatProbeApiError(conflict)).toBe('A probe with this name already exists.');
		expect(formatProbeApiError(new ProbeApiError(429, 'rate_limited', 'limit', 8))).toBe(
			'Rate limited. Retry in 8s.'
		);
		expect(formatProbeApiError(new ProbeApiError(403, 'forbidden', 'denied'))).toBe('denied');
		expect(formatProbeApiError(new Error('boom'))).toBe('boom');
		expect(formatProbeApiError('x', 'fallback')).toBe('fallback');
	});

	it('maps network errors and computes TLS days remaining and status labels', async () => {
		const failingFetch = vi.fn<typeof fetch>().mockRejectedValueOnce(new Error('offline'));
		await expect(listProbes({}, failingFetch)).rejects.toMatchObject({
			status: 0,
			code: 'network_error'
		});

		const now = Date.parse('2026-12-24T00:00:00Z');
		expect(computeTlsDaysRemaining('2026-12-30T12:00:00Z', now)).toBe(6);
		expect(computeTlsDaysRemaining(null, now)).toBeNull();
		expect(computeTlsDaysRemaining('invalid', now)).toBeNull();

		expect(formatProbeStatus('up')).toBe('Up');
		expect(formatProbeStatus('degraded')).toBe('Degraded');
		expect(formatProbeStatus('down')).toBe('Down');
		expect(formatProbeStatus('unknown')).toBe('Pending');
	});
});
