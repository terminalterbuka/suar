import { describe, expect, it, vi } from 'vitest';
import {
	SecurityApiError,
	computeRebootPendingDays,
	deleteServerSecurityWaiver,
	formatSecurityApiError,
	getFleetSecurityPosture,
	getServerSecurity,
	isRowNeedsAttention,
	triggerServerSecurityAudit,
	upsertServerSecurityWaiver,
	type FleetServerPostureRow
} from './security';

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json', ...headers }
	});
}

describe('security posture API client', () => {
	it('fetches fleet security posture and server security detail', async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				jsonResponse({
					summary: {
						total_servers: 2,
						audited_servers: 1,
						average_score: 82,
						grade_distribution: { A: 0, B: 1, C: 0, D: 0, F: 0 },
						servers_with_open_critical: 0,
						servers_with_open_high: 1,
						total_security_updates_pending: 3,
						servers_reboot_required: 1
					},
					servers: []
				})
			)
			.mockResolvedValueOnce(
				jsonResponse({
					server_id: 12,
					audited: false,
					snapshot: null,
					waivers: []
				})
			);

		const fleet = await getFleetSecurityPosture(fetchMock);
		expect(fleet.summary.average_score).toBe(82);
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/security/posture');

		const detail = await getServerSecurity(12, fetchMock);
		expect(detail.audited).toBe(false);
		expect(fetchMock.mock.calls[1]?.[0]).toContain('/servers/12/security');
	});

	it('triggers manual audit and parses 429 Retry-After cooldown errors', async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				jsonResponse(
					{ error: { code: 'rate_limited', message: 'cooldown active' } },
					429,
					{ 'Retry-After': '42' }
				)
			);

		await expect(triggerServerSecurityAudit(9, fetchMock)).rejects.toMatchObject({
			name: 'SecurityApiError',
			status: 429,
			code: 'rate_limited',
			retryAfterSeconds: 42
		});
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/servers/9/security/audit');
		expect(fetchMock.mock.calls[0]?.[1]?.method).toBe('POST');
		expect(fetchMock.mock.calls[0]?.[1]?.body).toBe('{}');
	});

	it('upserts and deletes waivers with URL-encoded finding_code', async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				jsonResponse({ server_id: 5, audited: true, snapshot: null, waivers: [] })
			)
			.mockResolvedValueOnce(
				jsonResponse({ server_id: 5, audited: true, snapshot: null, waivers: [] })
			);

		await upsertServerSecurityWaiver(
			5,
			{
				finding_code: 'firewall.inactive',
				reason: 'Managed upstream by AWS SG',
				expires_at: '2027-06-01T00:00:00Z'
			},
			fetchMock
		);
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/servers/5/security/waivers');
		expect(JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body))).toEqual({
			finding_code: 'firewall.inactive',
			reason: 'Managed upstream by AWS SG',
			expires_at: '2027-06-01T00:00:00Z'
		});

		await deleteServerSecurityWaiver(5, 'ssh.permit_root_login_yes', fetchMock);
		expect(fetchMock.mock.calls[1]?.[0]).toContain(
			'/servers/5/security/waivers/ssh.permit_root_login_yes'
		);
		expect(fetchMock.mock.calls[1]?.[1]?.method).toBe('DELETE');
	});

	it('formats API errors and computes reboot days and needs-attention helper', () => {
		expect(
			formatSecurityApiError(new SecurityApiError(429, 'rate_limited', 'busy', 35))
		).toContain('35s');
		expect(
			formatSecurityApiError(new SecurityApiError(502, 'ssh_audit_failed', 'ssh failed'))
		).toContain('Previous snapshot was preserved');
		expect(
			formatSecurityApiError(new SecurityApiError(403, 'forbidden', 'denied'))
		).toBe('denied');

		const now = Date.parse('2026-12-31T12:00:00Z');
		expect(computeRebootPendingDays('2026-12-21T12:00:00Z', now)).toBe(10);
		expect(computeRebootPendingDays(null, now)).toBe(0);

		const row: FleetServerPostureRow = {
			server_id: 1,
			server_name: 'app-01',
			hostname: '10.0.0.1',
			os: 'Debian 12',
			security_grade: 'D',
			security_score: 55,
			raw_score: 55,
			security_open_critical: 0,
			security_open_high: 2,
			security_restricted_checks: 0,
			security_updates_pending: 0,
			reboot_required: false,
			reboot_required_since: null,
			security_audited_at: '2026-12-31T10:00:00Z'
		};
		expect(isRowNeedsAttention(row)).toBe(true);
		expect(isRowNeedsAttention({ ...row, security_grade: 'A', security_score: 95 })).toBe(false);
	});
});
