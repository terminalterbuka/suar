import { describe, expect, it, vi } from 'vitest';
import { ApiError, fetchApi } from './client';
import {
	approveRequest,
	cancelRequest,
	formatApprovalApiError,
	formatApprovalKind,
	formatCapabilityLabel,
	formatRemainingTime,
	getApproval,
	isActiveJITGrant,
	isJITApprovalRequiredError,
	isSoloAdminLockoutError,
	listApprovals,
	rejectRequest,
	requestJITAccess,
	revokeGrant,
	type ApprovalRequest
} from './approvals';
import { updateMCPTokenPolicy } from '$lib/mcp/client';

function mockFetchResponse(status: number, body: unknown): typeof fetch {
	return vi.fn(async () => ({
		ok: status >= 200 && status < 300,
		status,
		json: async () => body
	})) as unknown as typeof fetch;
}

const sampleRequest: ApprovalRequest = {
	id: 42,
	kind: 'jit_access',
	status: 'pending',
	requester_user_id: 2,
	requester_mcp_token_id: null,
	target_server_ids: [12],
	capabilities: ['webssh', 'sftp_write'],
	reason: 'Investigate production DB load spike',
	payload_summary: { server_name: 'prod-db' },
	payload_digest: '',
	requested_duration_minutes: 60,
	pending_expires_at: new Date(Date.now() + 25 * 60_000).toISOString(),
	created_at: new Date().toISOString(),
	updated_at: new Date().toISOString()
};

describe('approvals API client', () => {
	it('lists approvals with query parameters and fetches single request', async () => {
		const fetchList = mockFetchResponse(200, {
			requests: [sampleRequest],
			summary: { pending_count: 1, active_grants_count: 2 }
		});
		const listRes = await listApprovals(
			{ status: 'pending', kind: 'jit_access', server_id: 12, active_grants: false, limit: 50, offset: 0 },
			fetchList
		);
		expect(listRes.requests).toHaveLength(1);
		expect(listRes.summary.pending_count).toBe(1);
		const listUrl = String(vi.mocked(fetchList).mock.calls[0][0]);
		expect(listUrl).toContain('/api/v1/approvals?');
		expect(listUrl).toContain('status=pending');
		expect(listUrl).toContain('kind=jit_access');
		expect(listUrl).toContain('server_id=12');
		expect(listUrl).toContain('active_grants=false');
		expect(listUrl).toContain('limit=50');
		expect(listUrl).toContain('offset=0');

		const fetchOne = mockFetchResponse(200, { request: sampleRequest });
		const singleRes = await getApproval(42, fetchOne);
		expect(singleRes.request.id).toBe(42);
		expect(vi.mocked(fetchOne).mock.calls[0][0]).toBe('/api/v1/approvals/42');
	});

	it('submits JIT request, approves, rejects, cancels, and revokes grants', async () => {
		const fetchCreate = mockFetchResponse(201, { request: sampleRequest });
		const created = await requestJITAccess(
			{
				server_id: 12,
				capabilities: ['webssh', 'sftp_write'],
				duration_minutes: 60,
				reason: 'Investigate production DB load spike'
			},
			fetchCreate
		);
		expect(created.request.id).toBe(42);

		const fetchApprove = mockFetchResponse(200, {
			request: { ...sampleRequest, status: 'approved', decision_note: 'Approved for INC-1' }
		});
		const approved = await approveRequest(42, 'Approved for INC-1', fetchApprove);
		expect(approved.request.status).toBe('approved');

		const fetchReject = mockFetchResponse(200, {
			request: { ...sampleRequest, status: 'rejected', decision_note: 'Use staging' }
		});
		const rejected = await rejectRequest(42, 'Use staging', fetchReject);
		expect(rejected.request.status).toBe('rejected');

		const fetchCancel = mockFetchResponse(200, {
			request: { ...sampleRequest, status: 'cancelled' }
		});
		const cancelled = await cancelRequest(42, fetchCancel);
		expect(cancelled.request.status).toBe('cancelled');

		const fetchRevoke = mockFetchResponse(200, {
			request: { ...sampleRequest, status: 'revoked' },
			disconnected_sessions: 2
		});
		const revoked = await revokeGrant(42, 'Incident closed', fetchRevoke);
		expect(revoked.disconnected_sessions).toBe(2);
		expect(revoked.request.status).toBe('revoked');
	});

	it('surfaces 409 payload_modified, 403 self_approval_forbidden, 403 jit_approval_required, and 409 solo_admin_lockout', async () => {
		const fetchModified = mockFetchResponse(409, {
			error: { code: 'payload_modified', message: 'script changed' }
		});
		await expect(approveRequest(42, '', fetchModified)).rejects.toMatchObject({
			status: 409,
			code: 'payload_modified'
		});

		const fetchSelf = mockFetchResponse(403, {
			error: { code: 'self_approval_forbidden', message: 'cannot self approve' }
		});
		await expect(approveRequest(42, '', fetchSelf)).rejects.toMatchObject({
			status: 403,
			code: 'self_approval_forbidden'
		});

		const fetchJIT = mockFetchResponse(403, {
			error: 'just-in-time approval is required for this server',
			code: 'jit_approval_required',
			server_id: 12,
			capability: 'sftp_write',
			max_duration_minutes: 45
		});
		let captured: unknown;
		try {
			await fetchApi('/servers/12/files/content', fetchJIT, { init: { method: 'PUT' } });
		} catch (err) {
			captured = err;
		}
		expect(isJITApprovalRequiredError(captured)).toEqual({
			error: 'just-in-time approval is required for this server',
			code: 'jit_approval_required',
			server_id: 12,
			capability: 'sftp_write',
			max_duration_minutes: 45
		});
		expect(isJITApprovalRequiredError(new Error('other'))).toBeNull();

		const lockoutErr = new ApiError(409, 'solo_admin_lockout', 'need 2 admins');
		expect(isSoloAdminLockoutError(lockoutErr)).toBe(true);
		expect(isSoloAdminLockoutError(new ApiError(409, 'not_pending', 'done'))).toBe(false);
		expect(formatApprovalApiError(lockoutErr, 'fallback')).toContain('2 active administrators');
		expect(formatApprovalApiError(new ApiError(409, 'payload_modified', 'x'), 'fb')).toContain('TOCTOU');
		expect(formatApprovalApiError(new ApiError(403, 'human_session_required', 'x'), 'fb')).toContain('human dashboard session');
	});

	it('updates MCP token guardrail policy via PATCH /api/mcp/tokens/{id}', async () => {
		const fetchPatch = mockFetchResponse(200, {
			token: {
				id: 7,
				user_id: 1,
				name: 'AI Ops',
				token_prefix: 'suar_mcp_abc',
				approval_mode: 'all_exec',
				max_blast_radius: 3,
				expires_at: '2027-02-01T00:00:00Z',
				created_at: '2027-01-01T00:00:00Z'
			}
		});
		const updated = await updateMCPTokenPolicy(
			7,
			{ approval_mode: 'all_exec', max_blast_radius: 3 },
			fetchPatch
		);
		expect(updated.approval_mode).toBe('all_exec');
		expect(updated.max_blast_radius).toBe(3);
		expect(vi.mocked(fetchPatch).mock.calls[0][0]).toBe('/api/mcp/tokens/7');
	});

	it('formats kinds, capabilities, active grants, and remaining time', () => {
		expect(formatApprovalKind('jit_access')).toBe('JIT Access');
		expect(formatApprovalKind('runbook_exec')).toBe('Runbook');
		expect(formatApprovalKind('mcp_action')).toBe('MCP Action');
		expect(formatCapabilityLabel('webssh')).toBe('WebSSH');
		expect(formatCapabilityLabel('sftp_write')).toBe('SFTP Write');
		expect(formatCapabilityLabel('runbook')).toBe('Runbook');

		const nowMs = Date.parse('2027-01-02T00:00:00Z');
		expect(formatRemainingTime('2027-01-02T00:45:00Z', nowMs)).toBe('45m left');
		expect(formatRemainingTime('2027-01-02T02:30:00Z', nowMs)).toBe('2h 30m left');
		expect(formatRemainingTime('2027-01-01T23:00:00Z', nowMs)).toBe('Expired');
		expect(formatRemainingTime('2027-01-02T02:00:00Z', nowMs)).toBe('2h left');
		expect(formatRemainingTime(null, nowMs)).toBe('—');
		expect(formatRemainingTime('not-a-date', nowMs)).toBe('—');
		expect(formatCapabilityLabel('custom_cap')).toBe('custom_cap');

		expect(formatApprovalApiError(new ApiError(409, 'not_pending', 'x'), 'fb')).toContain('no longer pending');
		expect(formatApprovalApiError(new ApiError(409, 'not_revocable', 'x'), 'fb')).toContain('cannot be revoked');
		expect(formatApprovalApiError(new ApiError(403, 'self_approval_forbidden', 'x'), 'fb')).toContain('Four-Eyes');
		expect(formatApprovalApiError(new ApiError(404, 'not_found', 'x'), 'fb')).toContain('outside your server scope');
		expect(formatApprovalApiError(new ApiError(400, 'other', 'Custom message'), 'fb')).toBe('Custom message');
		expect(formatApprovalApiError(new ApiError(500, 'internal', 'HTTP 500'), 'fb')).toBe('fb');
		expect(formatApprovalApiError(new Error('plain'), 'fb')).toBe('fb');

		expect(
			isActiveJITGrant(
				{
					...sampleRequest,
					status: 'approved',
					grant_expires_at: '2027-01-02T01:00:00Z'
				},
				nowMs
			)
		).toBe(true);
		expect(
			isActiveJITGrant(
				{
					...sampleRequest,
					status: 'approved',
					grant_expires_at: null
				},
				nowMs
			)
		).toBe(false);
		expect(
			isActiveJITGrant(
				{
					...sampleRequest,
					status: 'approved',
					revoked_at: '2027-01-02T00:05:00Z',
					grant_expires_at: '2027-01-02T01:00:00Z'
				},
				nowMs
			)
		).toBe(false);
	});
});
