import { describe, expect, it, vi } from 'vitest';
import {
	createRunbook,
	deleteRunbook,
	executeRunbook,
	getRunbook,
	listRunbookRuns,
	listRunbooks,
	updateRunbook
} from './client';
import { isRunbookPendingApproval, type ExecuteRunbookResult } from './types';

function mockFetch(status: number, body: unknown): typeof fetch {
	return vi.fn(async () => ({
		ok: status >= 200 && status < 300,
		status,
		json: async () => body
	})) as unknown as typeof fetch;
}

describe('runbooks API client & HITL pending_approval', () => {
	it('handles CRUD and 202 pending_approval vs immediate RunDetail on executeRunbook', async () => {
		const sampleRB = {
			id: 7,
			name: 'Restart App',
			description: 'Graceful',
			script: 'echo ok',
			interpreter: 'sh' as const,
			timeoutSeconds: 60,
			maxConcurrency: 2,
			defaultScopeType: 'all' as const,
			defaultScopeId: null,
			parameters: [],
			mcp_allowed: false,
			require_approval: true,
			createdBy: 1,
			updatedBy: 1,
			createdAt: '2027-01-01T00:00:00Z',
			updatedAt: '2027-01-01T00:00:00Z'
		};

		const listFn = mockFetch(200, { items: [sampleRB] });
		expect((await listRunbooks(listFn)).items).toHaveLength(1);

		const getFn = mockFetch(200, sampleRB);
		expect((await getRunbook(7, getFn)).id).toBe(7);

		const createFn = mockFetch(201, sampleRB);
		expect(
			(
				await createRunbook(
					{
						name: 'Restart App',
						description: 'Graceful',
						script: 'echo ok',
						interpreter: 'sh',
						timeoutSeconds: 60,
						maxConcurrency: 2,
						defaultScopeType: 'all',
						defaultScopeId: null,
						parameters: [],
						require_approval: true
					},
					createFn
				)
			).require_approval
		).toBe(true);

		const updateFn = mockFetch(200, { ...sampleRB, require_approval: false });
		expect((await updateRunbook(7, { require_approval: false }, updateFn)).require_approval).toBe(
			false
		);

		const delFn = mockFetch(204, null);
		await deleteRunbook(7, delFn);
		expect(vi.mocked(delFn)).toHaveBeenCalledWith(
			'/api/v1/runbooks/7',
			expect.objectContaining({ method: 'DELETE' })
		);

		const runsFn = mockFetch(200, { runs: [], total: 0, page: 1, pageSize: 20 });
		await listRunbookRuns({ page: 1, pageSize: 20, status: 'running', runbookId: 7 }, runsFn);
		expect(String(vi.mocked(runsFn).mock.calls[0][0])).toContain('runbookId=7');

		// 202 Accepted pending_approval
		const pendingRes: ExecuteRunbookResult = {
			status: 'pending_approval',
			approval: {
				id: 99,
				kind: 'runbook_exec',
				status: 'pending',
				target_server_ids: [1],
				capabilities: ['runbook'],
				reason: 'Needs admin approval',
				payload_summary: {},
				payload_digest: 'abc',
				requested_duration_minutes: 0,
				pending_expires_at: '2027-01-02T01:00:00Z',
				created_at: '2027-01-02T00:00:00Z',
				updated_at: '2027-01-02T00:00:00Z'
			}
		};
		const execPendingFn = mockFetch(202, pendingRes);
		const resPending = await executeRunbook(
			7,
			{ scopeType: 'all', approval_reason: 'Needs admin approval' },
			execPendingFn
		);
		expect(isRunbookPendingApproval(resPending)).toBe(true);

		// Immediate RunDetail
		const execImmediateFn = mockFetch(200, {
			run: { id: 12, status: 'running', targetCount: 1 },
			targets: []
		});
		const resImmediate = await executeRunbook(7, { scopeType: 'all' }, execImmediateFn);
		expect(isRunbookPendingApproval(resImmediate)).toBe(false);
	});
});
