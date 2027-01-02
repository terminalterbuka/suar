import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, type CurrentUserWithPermissions } from '$lib/api/client';
import {
	approveRequest,
	cancelRequest,
	rejectRequest,
	revokeGrant,
	type ApprovalRequest
} from '$lib/api/approvals';
import ApprovalDecisionModal from './ApprovalDecisionModal.svelte';

vi.mock('$lib/api/approvals', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/approvals')>();
	return {
		...actual,
		approveRequest: vi.fn(),
		rejectRequest: vi.fn(),
		cancelRequest: vi.fn(),
		revokeGrant: vi.fn()
	};
});

const adminA: CurrentUserWithPermissions = {
	id: 1,
	username: 'admin-a',
	role: 'admin',
	createdAt: '2026-01-01T00:00:00Z',
	permissions: ['servers.read', 'servers.update']
};

const adminB: CurrentUserWithPermissions = {
	id: 2,
	username: 'admin-b',
	role: 'admin',
	createdAt: '2026-01-01T00:00:00Z',
	permissions: ['servers.read', 'servers.update']
};

const pendingJIT: ApprovalRequest = {
	id: 101,
	kind: 'jit_access',
	status: 'pending',
	requester_user_id: 1,
	requester_mcp_token_id: null,
	target_server_ids: [12],
	capabilities: ['webssh'],
	reason: 'Emergency production DB inspection',
	payload_summary: { server_name: 'prod-db' },
	payload_digest: '',
	requested_duration_minutes: 30,
	pending_expires_at: new Date(Date.now() + 20 * 60_000).toISOString(),
	created_at: new Date().toISOString(),
	updated_at: new Date().toISOString()
};

beforeEach(() => {
	vi.mocked(approveRequest).mockReset();
	vi.mocked(rejectRequest).mockReset();
	vi.mocked(cancelRequest).mockReset();
	vi.mocked(revokeGrant).mockReset();
});

describe('ApprovalDecisionModal', () => {
	it('enforces Four-Eyes UX: hides Approve/Reject for self-requesting admin, shows Cancel, allows another admin and solo-admin MCP approvals', async () => {
		const { unmount } = render(ApprovalDecisionModal, {
			props: { request: pendingJIT, currentUser: adminA, onClose: vi.fn() }
		});
		expect(screen.getByTestId('approval-four-eyes-notice')).toHaveTextContent(
			'Four-Eyes Principle: another admin must review your request.'
		);
		expect(screen.queryByTestId('approval-approve-btn')).toBeNull();
		expect(screen.queryByTestId('approval-reject-btn')).toBeNull();
		expect(screen.getByTestId('approval-cancel-btn')).toBeTruthy();
		unmount();

		// Another admin sees Approve and Reject
		const { unmount: unmountB } = render(ApprovalDecisionModal, {
			props: { request: pendingJIT, currentUser: adminB, onClose: vi.fn() }
		});
		expect(screen.queryByTestId('approval-four-eyes-notice')).toBeNull();
		expect(screen.getByTestId('approval-approve-btn')).toBeTruthy();
		expect(screen.getByTestId('approval-reject-btn')).toBeTruthy();
		expect(screen.queryByTestId('approval-cancel-btn')).toBeNull();
		unmountB();

		// MCP action (requester_user_id: null) CAN be approved by solo admin
		const mcpReq: ApprovalRequest = {
			...pendingJIT,
			id: 102,
			kind: 'mcp_action',
			requester_user_id: null,
			requester_mcp_token_id: 9,
			payload_summary: { tool_name: 'snooze_alert' },
			payload_digest: 'abcdef1234567890abcdef1234567890'
		};
		render(ApprovalDecisionModal, {
			props: { request: mcpReq, currentUser: adminA, onClose: vi.fn() }
		});
		expect(screen.getByTestId('approval-approve-btn')).toBeTruthy();
		expect(screen.getByTestId('approval-reject-btn')).toBeTruthy();
	});

	it('displays TOCTOU warning on 409 payload_modified', async () => {
		vi.mocked(approveRequest).mockRejectedValueOnce(
			new ApiError(409, 'payload_modified', 'runbook script changed')
		);
		const runbookReq: ApprovalRequest = {
			...pendingJIT,
			id: 105,
			kind: 'runbook_exec',
			requester_user_id: 5,
			payload_digest: 'deadbeef1234567890',
			payload_summary: { runbook_name: 'Reload Nginx' }
		};

		render(ApprovalDecisionModal, {
			props: { request: runbookReq, currentUser: adminA, onClose: vi.fn() }
		});
		await fireEvent.click(screen.getByTestId('approval-approve-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent(
			'TOCTOU protection'
		);
	});

	it('revokes active JIT grant and reports disconnected_sessions count', async () => {
		const activeGrant: ApprovalRequest = {
			...pendingJIT,
			id: 110,
			status: 'approved',
			grant_expires_at: new Date(Date.now() + 30 * 60_000).toISOString()
		};
		const revokedReq: ApprovalRequest = {
			...activeGrant,
			status: 'revoked',
			revoked_at: new Date().toISOString()
		};
		vi.mocked(revokeGrant).mockResolvedValueOnce({
			request: revokedReq,
			disconnected_sessions: 2
		});
		const onUpdated = vi.fn();

		render(ApprovalDecisionModal, {
			props: { request: activeGrant, currentUser: adminB, onClose: vi.fn(), onUpdated }
		});
		await fireEvent.click(screen.getByTestId('approval-revoke-btn'));

		await waitFor(() => {
			expect(revokeGrant).toHaveBeenCalledWith(110, '');
			expect(onUpdated).toHaveBeenCalledWith(
				revokedReq,
				expect.stringContaining('disconnected 2 active WebSSH sessions')
			);
		});
		expect(screen.getByTestId('approval-decision-notice')).toHaveTextContent(
			'disconnected 2 active WebSSH sessions'
		);
	});

	it('renders untrusted XSS strings in reason, decision_note, and payload_summary as literal text with zero <img> elements', () => {
		const xss = '<img src=x onerror=alert(1)>';
		const xssReq: ApprovalRequest = {
			...pendingJIT,
			id: 120,
			status: 'rejected',
			reason: `Reason ${xss}`,
			decision_note: `Note ${xss}`,
			payload_summary: { tool_name: xss, detail: `nested ${xss}` }
		};
		const { container } = render(ApprovalDecisionModal, {
			props: { request: xssReq, currentUser: adminB, onClose: vi.fn() }
		});

		expect(screen.getByTestId('approval-detail-reason')).toHaveTextContent(xss);
		expect(screen.getByTestId('approval-existing-note')).toHaveTextContent(xss);
		expect(screen.getByTestId('approval-payload-summary')).toHaveTextContent(xss);
		expect(container.querySelectorAll('img').length).toBe(0);
	});

	it('handles approve, reject, cancel, revoke (0 sessions), error paths, and note > 500 char validation', async () => {
		const onUpdated = vi.fn();

		// 1. Approve happy path + array/object payload_summary formatting
		const approvedReq: ApprovalRequest = {
			...pendingJIT,
			id: 130,
			status: 'approved',
			decided_by: 2,
			decided_at: '2027-01-02T00:05:00Z',
			execution_ref_id: 'runbook_run:77'
		};
		vi.mocked(approveRequest).mockResolvedValueOnce({ request: approvedReq });
		const { unmount: u1 } = render(ApprovalDecisionModal, {
			props: {
				request: {
					...pendingJIT,
					id: 130,
					target_server_ids: [],
					capabilities: [],
					payload_summary: {
						raw_arguments_json: '{"hidden":true}',
						empty_val: '',
						tags: ['prod', { tier: 1 }],
						meta: { actor: 'bot' }
					}
				},
				currentUser: adminB,
				onClose: vi.fn(),
				onUpdated
			}
		});
		const noteInput = screen.getByLabelText('Decision Note (optional)');
		// > 500 chars triggers inline validation without calling API
		await fireEvent.input(noteInput, { target: { value: 'a'.repeat(505) } });
		await fireEvent.click(screen.getByTestId('approval-approve-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent('500 characters');
		expect(approveRequest).not.toHaveBeenCalled();

		// Valid note -> Approve succeeds
		await fireEvent.input(noteInput, { target: { value: 'Looks safe' } });
		await fireEvent.click(screen.getByTestId('approval-approve-btn'));
		await waitFor(() => expect(approveRequest).toHaveBeenCalledWith(130, 'Looks safe'));
		expect(await screen.findByTestId('approval-decision-notice')).toHaveTextContent(
			'Approved request #130.'
		);
		u1();

		// 2. Reject error + success + >500 validation
		vi.mocked(rejectRequest)
			.mockRejectedValueOnce(new ApiError(409, 'not_pending', 'already decided'))
			.mockResolvedValueOnce({ request: { ...pendingJIT, id: 131, status: 'rejected' } });
		const { unmount: u2 } = render(ApprovalDecisionModal, {
			props: { request: { ...pendingJIT, id: 131 }, currentUser: adminB, onClose: vi.fn(), onUpdated }
		});
		await fireEvent.input(screen.getByLabelText('Decision Note (optional)'), {
			target: { value: 'b'.repeat(505) }
		});
		await fireEvent.click(screen.getByTestId('approval-reject-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent('500 characters');

		await fireEvent.input(screen.getByLabelText('Decision Note (optional)'), {
			target: { value: 'Use staging' }
		});
		await fireEvent.click(screen.getByTestId('approval-reject-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent('no longer pending');

		await fireEvent.click(screen.getByTestId('approval-reject-btn'));
		expect(await screen.findByTestId('approval-decision-notice')).toHaveTextContent(
			'Rejected request #131.'
		);
		u2();

		// 3. Cancel error + success
		vi.mocked(cancelRequest)
			.mockRejectedValueOnce(new ApiError(403, 'forbidden', 'not requester'))
			.mockResolvedValueOnce({ request: { ...pendingJIT, id: 132, status: 'cancelled' } });
		const { unmount: u3 } = render(ApprovalDecisionModal, {
			props: { request: { ...pendingJIT, id: 132 }, currentUser: adminA, onClose: vi.fn(), onUpdated }
		});
		await fireEvent.click(screen.getByTestId('approval-cancel-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent('not requester');

		await fireEvent.click(screen.getByTestId('approval-cancel-btn'));
		expect(await screen.findByTestId('approval-decision-notice')).toHaveTextContent(
			'Cancelled request #132.'
		);
		u3();

		// 4. Revoke error + 0 disconnected sessions + note > 500 validation
		const activeGrant: ApprovalRequest = {
			...pendingJIT,
			id: 133,
			status: 'approved',
			decided_at: '2027-01-02T00:01:00Z',
			execution_ref_id: 'runbook_run:12',
			grant_expires_at: new Date(Date.now() + 30 * 60_000).toISOString()
		};
		vi.mocked(revokeGrant)
			.mockRejectedValueOnce(new ApiError(409, 'not_revocable', 'expired'))
			.mockResolvedValueOnce({
				request: { ...activeGrant, status: 'revoked', revoked_at: new Date().toISOString() },
				disconnected_sessions: 0
			});
		const { unmount: u4 } = render(ApprovalDecisionModal, {
			props: { request: activeGrant, currentUser: adminB, onClose: vi.fn(), onUpdated }
		});
		await fireEvent.input(screen.getByLabelText('Decision Note (optional)'), {
			target: { value: 'c'.repeat(505) }
		});
		await fireEvent.click(screen.getByTestId('approval-revoke-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent('500 characters');

		await fireEvent.input(screen.getByLabelText('Decision Note (optional)'), {
			target: { value: 'Closing' }
		});
		await fireEvent.click(screen.getByTestId('approval-revoke-btn'));
		expect(await screen.findByTestId('approval-decision-error')).toHaveTextContent('cannot be revoked');

		await fireEvent.click(screen.getByTestId('approval-revoke-btn'));
		expect(await screen.findByTestId('approval-decision-notice')).toHaveTextContent(
			'Revoked grant #133.'
		);
		u4();

		// 5. Expired / default status badge rendering
		render(ApprovalDecisionModal, {
			props: {
				request: { ...pendingJIT, id: 134, status: 'expired' },
				currentUser: adminB,
				onClose: vi.fn()
			}
		});
		expect(screen.getByTestId('approval-detail-status')).toHaveTextContent('expired');
	});
});
