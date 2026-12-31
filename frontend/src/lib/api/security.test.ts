import { describe, expect, it, vi } from 'vitest';
import {
	SecurityApiError,
	acceptServerSecurityBaseline,
	computeRebootPendingDays,
	deleteKnownSSHKey,
	deleteServerSecurityWaiver,
	formatSecurityApiError,
	getFleetAuthorizedKeys,
	getFleetSecurityPosture,
	getServerSecurity,
	isRowDrifted,
	isRowNeedsAttention,
	shortSha256,
	triggerServerSecurityAudit,
	truncateFingerprint,
	upsertKnownSSHKey,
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
						servers_reboot_required: 1,
						servers_with_security_drift: 1,
						servers_with_persistence_drift: 0,
						unclassified_authorized_keys: 2,
						revoked_keys_present: 0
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
		expect(fleet.summary.servers_with_security_drift).toBe(1);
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

	it('accepts security baseline with explicit scope', async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				jsonResponse({ server_id: 14, audited: true, snapshot: null, waivers: [] })
			)
			.mockResolvedValueOnce(
				jsonResponse({ server_id: 14, audited: true, snapshot: null, waivers: [] })
			);

		await acceptServerSecurityBaseline(14, 'posture', fetchMock);
		expect(fetchMock.mock.calls[0]?.[0]).toContain('/servers/14/security/baseline');
		expect(fetchMock.mock.calls[0]?.[1]?.method).toBe('POST');
		expect(JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body))).toEqual({ scope: 'posture' });

		await acceptServerSecurityBaseline(14, undefined, fetchMock);
		expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body))).toEqual({ scope: 'all' });
	});

	it('lists, upserts, and safely deletes fleet authorized keys with / and + in SHA256 fingerprint', async () => {
		const fp = 'SHA256:abc/def+ghi/jkl+mno=';
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				jsonResponse({
					summary: {
						total_unique_keys: 1,
						unclassified_count: 1,
						revoked_count: 0,
						root_access_count: 1,
						weak_count: 0
					},
					keys: []
				})
			)
			.mockResolvedValueOnce(
				jsonResponse({
					key: {
						fingerprint_sha256: fp,
						label: 'Deploy Bot',
						owner: 'Platform',
						status: 'revoked',
						notes: 'Rotated key',
						updated_at: '2026-12-31T10:00:00Z'
					},
					affected_server_ids: [1, 2]
				})
			)
			.mockResolvedValueOnce(
				jsonResponse({
					fingerprint_sha256: fp,
					deleted: true,
					affected_server_ids: [1, 2]
				})
			);

		await getFleetAuthorizedKeys(
			{ status: 'unclassified', root_only: true, weak_only: true, q: 'deploy' },
			fetchMock
		);
		const listUrl = String(fetchMock.mock.calls[0]?.[0]);
		expect(listUrl).toContain('/security/authorized-keys?');
		expect(listUrl).toContain('status=unclassified');
		expect(listUrl).toContain('root_only=true');
		expect(listUrl).toContain('weak_only=true');
		expect(listUrl).toContain('q=deploy');

		const saved = await upsertKnownSSHKey(
			{
				fingerprint_sha256: fp,
				label: 'Deploy Bot',
				owner: 'Platform',
				status: 'revoked',
				notes: 'Rotated key'
			},
			fetchMock
		);
		expect(saved.affected_server_ids).toEqual([1, 2]);
		expect(fetchMock.mock.calls[1]?.[0]).toContain('/security/authorized-keys');
		expect(fetchMock.mock.calls[1]?.[1]?.method).toBe('PUT');
		expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body))).toEqual({
			fingerprint_sha256: fp,
			label: 'Deploy Bot',
			owner: 'Platform',
			status: 'revoked',
			notes: 'Rotated key'
		});

		const del = await deleteKnownSSHKey(fp, fetchMock);
		expect(del.deleted).toBe(true);
		const delUrl = String(fetchMock.mock.calls[2]?.[0]);
		expect(delUrl).toContain('/security/authorized-keys?fingerprint=');
		expect(delUrl).toContain('SHA256%3Aabc%2Fdef%2Bghi%2Fjkl%2Bmno%3D');
		expect(fetchMock.mock.calls[2]?.[1]?.method).toBe('DELETE');
	});

	it('formats API errors and computes reboot days, drift, and hash helpers', () => {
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
			security_audited_at: '2026-12-31T10:00:00Z',
			security_drift_detected: false,
			security_persistence_drift: true,
			authorized_keys_count: 3
		};
		expect(isRowNeedsAttention(row)).toBe(true);
		expect(isRowNeedsAttention({ ...row, security_grade: 'A', security_score: 95 })).toBe(false);
		expect(isRowDrifted(row)).toBe(true);
		expect(
			isRowDrifted({ ...row, security_drift_detected: false, security_persistence_drift: false })
		).toBe(false);

		expect(truncateFingerprint('SHA256:short', 22)).toBe('SHA256:short');
		expect(truncateFingerprint('SHA256:123456789012345678901234567890', 16)).toBe(
			'SHA256:12345678…'
		);
		expect(shortSha256('abcdef1234567890')).toBe('abcdef123456');
		expect(shortSha256('')).toBe('—');
	});
});
