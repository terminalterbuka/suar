import { describe, expect, it, vi } from 'vitest';
import {
	acceptProbeSecurityBaseline,
	computeTlsDaysRemaining,
	createProbe,
	deleteProbe,
	formatProbeApiError,
	formatProbeStatus,
	formatSecurityAuditMode,
	getProbe,
	getProbeSecurity,
	getProbeSLA,
	getProbeWindowSLA,
	hasProbeSecurityIssue,
	isSecurityAuditModeValidForType,
	listProbes,
	pauseProbe,
	ProbeApiError,
	resumeProbe,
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

	it('fetches probe SLA breakdown, calls pause/resume, and resolves window SLA helper', async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				jsonRes({
					probe_id: 1,
					enabled: true,
					sla_24h: 100,
					sla_7d: 99.5,
					sla_30d: 98.25,
					window_24h: { uptime_pct: 100, total_checks: 10, up_checks: 10, degraded_checks: 0, down_checks: 0, maintenance_checks: 1, avg_latency_ms: 40, max_latency_ms: 70 },
					window_7d: { uptime_pct: 99.5, total_checks: 100, up_checks: 99, degraded_checks: 0, down_checks: 1, maintenance_checks: 2, avg_latency_ms: 45, max_latency_ms: 120 },
					window_30d: { uptime_pct: 98.25, total_checks: 400, up_checks: 390, degraded_checks: 3, down_checks: 7, maintenance_checks: 4, avg_latency_ms: 50, max_latency_ms: 210 },
					hourly_buckets: []
				})
			)
			.mockResolvedValueOnce(jsonRes({ probe: { ...sampleProbe, enabled: false } }))
			.mockResolvedValueOnce(jsonRes({ probe: { ...sampleProbe, enabled: true } }));

		const sla = await getProbeSLA(1, 72, fetchMock);
		expect(sla.sla_30d).toBe(98.25);
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/probes/1/sla?hours=72');

		const paused = await pauseProbe(1, fetchMock);
		expect(paused.enabled).toBe(false);
		expect(fetchMock.mock.calls[1]?.[0]).toContain('/probes/1/pause');
		expect(fetchMock.mock.calls[1]?.[1]?.method).toBe('POST');

		const resumed = await resumeProbe(1, fetchMock);
		expect(resumed.enabled).toBe(true);
		expect(fetchMock.mock.calls[2]?.[0]).toContain('/probes/1/resume');
		expect(fetchMock.mock.calls[2]?.[1]?.method).toBe('POST');

		const withSla = { ...sampleProbe, sla_24h: 99.95, sla_7d: 99.2, sla_30d: null };
		expect(getProbeWindowSLA(withSla, '24h')).toBe(99.95);
		expect(getProbeWindowSLA(withSla, '7d')).toBe(99.2);
		expect(getProbeWindowSLA(withSla, '30d')).toBeNull();
	});

	it('fetches security audit details, accepts baseline, and evaluates security helpers', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				jsonRes({
					probe_id: 1,
					security_audit_mode: 'passive',
					audited: false,
					snapshot: null
				})
			)
			.mockResolvedValueOnce(
				jsonRes({
					probe_id: 1,
					security_audit_mode: 'full',
					audited: true,
					snapshot: {
						probe_id: 1,
						grade: 'B',
						score: 80,
						tls_summary: {
							applicable: true,
							weak_cipher: false,
							legacy_tls_checked: true,
							legacy_tls_accepted: false,
							verified: true,
							verification_skipped: false,
							chain_complete: true
						},
						header_summary: { applicable: true, checks: [] },
						findings: [],
						baseline_hash: 'abc123',
						baseline_posture: {},
						drift_detected: false,
						drift_summary: [],
						audited_at: '2026-12-31T07:00:00Z',
						updated_at: '2026-12-31T07:05:00Z'
					}
				})
			);

		const sec = await getProbeSecurity(1, fetchMock);
		expect(sec.audited).toBe(false);
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/probes/1/security');

		const accepted = await acceptProbeSecurityBaseline(1, fetchMock);
		expect(accepted.audited).toBe(true);
		expect(accepted.snapshot?.drift_detected).toBe(false);
		expect(fetchMock.mock.calls[1]?.[0]).toContain('/probes/1/security/baseline');
		expect(fetchMock.mock.calls[1]?.[1]?.method).toBe('POST');
		expect(fetchMock.mock.calls[1]?.[1]?.body).toBe('{}');

		expect(hasProbeSecurityIssue({ security_grade: 'A', security_drift_detected: false })).toBe(false);
		expect(hasProbeSecurityIssue({ security_grade: 'D', security_drift_detected: false })).toBe(true);
		expect(hasProbeSecurityIssue({ security_grade: 'F', security_drift_detected: false })).toBe(true);
		expect(hasProbeSecurityIssue({ security_grade: 'A', security_drift_detected: true })).toBe(true);

		expect(formatSecurityAuditMode('off')).toBe('Off');
		expect(formatSecurityAuditMode('passive')).toBe('Passive');
		expect(formatSecurityAuditMode('full')).toBe('Full');

		expect(isSecurityAuditModeValidForType('https', 'full')).toBe(true);
		expect(isSecurityAuditModeValidForType('tls', 'full')).toBe(true);
		expect(isSecurityAuditModeValidForType('http', 'passive')).toBe(true);
		expect(isSecurityAuditModeValidForType('http', 'full')).toBe(false);
		expect(isSecurityAuditModeValidForType('tcp', 'passive')).toBe(false);
		expect(isSecurityAuditModeValidForType('tcp', 'off')).toBe(true);

		expect(
			formatProbeApiError(new ProbeApiError(409, 'conflict', 'probe has no security audit snapshot yet'))
		).toBe('probe has no security audit snapshot yet');
	});
});
