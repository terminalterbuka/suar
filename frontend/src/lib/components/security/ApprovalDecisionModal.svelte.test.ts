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
});
