import { ApiError, fetchApi, initForOptions, type RequestOptions } from './client';

export type ApprovalKind = 'jit_access' | 'runbook_exec' | 'mcp_action';
export type ApprovalStatus =
	| 'pending'
	| 'approved'
	| 'rejected'
	| 'expired'
	| 'revoked'
	| 'cancelled';
export type JITCapability = 'webssh' | 'sftp_write' | 'runbook';

export interface ApprovalRequest {
	id: number;
	kind: ApprovalKind;
	status: ApprovalStatus;
	requester_user_id?: number | null;
	requester_mcp_token_id?: number | null;
	target_server_ids: number[];
	capabilities: JITCapability[];
	reason: string;
	payload_summary: Record<string, unknown>;
	payload_digest: string;
	requested_duration_minutes: number;
	pending_expires_at: string;
	decided_by?: number | null;
	decided_at?: string | null;
	decision_note?: string;
	grant_expires_at?: string | null;
	revoked_by?: number | null;
	revoked_at?: string | null;
	execution_ref_id?: string;
	created_at: string;
	updated_at: string;
}

export interface ApprovalsListResponse {
	requests: ApprovalRequest[];
	summary: {
		pending_count: number;
		active_grants_count: number;
	};
}

export interface ApprovalSingleResponse {
	request: ApprovalRequest;
}

export interface ApprovalRevokeResponse {
	request: ApprovalRequest;
	disconnected_sessions: number;
}

export interface ListApprovalsParams {
	status?: ApprovalStatus | '';
	kind?: ApprovalKind | '';
	server_id?: number;
	active_grants?: boolean;
	limit?: number;
	offset?: number;
}

export interface RequestJITAccessInput {
	server_id: number;
	capabilities: JITCapability[];
	duration_minutes: number;
	reason: string;
}

export interface JITApprovalRequiredDetail {
	error: string;
	code: 'jit_approval_required';
	server_id: number;
	capability: JITCapability;
	max_duration_minutes: number;
}

type Fetch = typeof fetch;

function buildApprovalsQuery(params: ListApprovalsParams): string {
	const qs = new URLSearchParams();
	if (params.status) qs.set('status', params.status);
	if (params.kind) qs.set('kind', params.kind);
	if (params.server_id !== undefined && params.server_id > 0) {
		qs.set('server_id', String(params.server_id));
	}
	if (params.active_grants !== undefined) {
		qs.set('active_grants', params.active_grants ? 'true' : 'false');
	}
	if (params.limit !== undefined && params.limit > 0) {
		qs.set('limit', String(params.limit));
	}
	if (params.offset !== undefined && params.offset >= 0) {
		qs.set('offset', String(params.offset));
	}
	const encoded = qs.toString();
	return encoded ? `?${encoded}` : '';
}

export function listApprovals(
	params: ListApprovalsParams = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ApprovalsListResponse> {
	return fetchApi<ApprovalsListResponse>(`/approvals${buildApprovalsQuery(params)}`, fetchFn, {
		init: initForOptions(options)
	});
}

export function getApproval(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<ApprovalSingleResponse> {
	return fetchApi<ApprovalSingleResponse>(`/approvals/${encodeURIComponent(id)}`, fetchFn, {
		init: initForOptions(options)
	});
}

export function requestJITAccess(
	payload: RequestJITAccessInput,
	fetchFn: Fetch = fetch
): Promise<ApprovalSingleResponse> {
	return fetchApi<ApprovalSingleResponse>('/approvals/jit', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(payload)
		}
	});
}

export function approveRequest(
	id: number,
	decisionNote?: string,
	fetchFn: Fetch = fetch
): Promise<ApprovalSingleResponse> {
	const body =
		decisionNote !== undefined && decisionNote.trim() !== ''
			? { decision_note: decisionNote.trim() }
			: {};
	return fetchApi<ApprovalSingleResponse>(`/approvals/${encodeURIComponent(id)}/approve`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(body)
		}
	});
}

export function rejectRequest(
	id: number,
	decisionNote?: string,
	fetchFn: Fetch = fetch
): Promise<ApprovalSingleResponse> {
	const body =
		decisionNote !== undefined && decisionNote.trim() !== ''
			? { decision_note: decisionNote.trim() }
			: {};
	return fetchApi<ApprovalSingleResponse>(`/approvals/${encodeURIComponent(id)}/reject`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(body)
		}
	});
}

export function cancelRequest(
	id: number,
	fetchFn: Fetch = fetch
): Promise<ApprovalSingleResponse> {
	return fetchApi<ApprovalSingleResponse>(`/approvals/${encodeURIComponent(id)}/cancel`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({})
		}
	});
}

export function revokeGrant(
	id: number,
	decisionNote?: string,
	fetchFn: Fetch = fetch
): Promise<ApprovalRevokeResponse> {
	const body =
		decisionNote !== undefined && decisionNote.trim() !== ''
			? { decision_note: decisionNote.trim() }
			: {};
	return fetchApi<ApprovalRevokeResponse>(`/approvals/${encodeURIComponent(id)}/revoke`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(body)
		}
	});
}

function isValidJITCapability(value: unknown): value is JITCapability {
	return value === 'webssh' || value === 'sftp_write' || value === 'runbook';
}

export function isJITApprovalRequiredError(err: unknown): JITApprovalRequiredDetail | null {
	if (!(err instanceof ApiError)) return null;
	if (err.status !== 403 || err.code !== 'jit_approval_required') return null;

	const details = err.details ?? {};
	const serverId =
		typeof details.server_id === 'number' && Number.isFinite(details.server_id)
			? details.server_id
			: 0;
	const capability: JITCapability = isValidJITCapability(details.capability)
		? details.capability
		: 'webssh';
	const maxDuration =
		typeof details.max_duration_minutes === 'number' &&
		Number.isFinite(details.max_duration_minutes) &&
		details.max_duration_minutes >= 5
			? details.max_duration_minutes
			: 60;
	return {
		error: err.message || 'just-in-time approval is required for this server',
		code: 'jit_approval_required',
		server_id: serverId,
		capability,
		max_duration_minutes: maxDuration
	};
}

export function isSoloAdminLockoutError(err: unknown): boolean {
	return err instanceof ApiError && err.status === 409 && err.code === 'solo_admin_lockout';
}

export function formatApprovalApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		switch (err.code) {
			case 'payload_modified':
				return 'Payload changed after this request was submitted (TOCTOU protection). Review or request a fresh approval.';
			case 'not_pending':
				return 'This approval request is no longer pending (it may have already been decided or expired).';
			case 'not_revocable':
				return 'This grant is no longer active and cannot be revoked.';
			case 'self_approval_forbidden':
				return 'Four-Eyes Principle: you cannot approve or reject your own approval request.';
			case 'human_session_required':
				return 'A human dashboard session is required to decide or revoke approval requests.';
			case 'solo_admin_lockout':
				return 'At least 2 active administrators are required before enforcing JIT approvals for admins.';
			case 'not_found':
				return 'Approval request not found or outside your server scope.';
		}
		if (err.message && !/^HTTP \d+$/.test(err.message)) {
			return err.message;
		}
	}
	return fallback;
}

export function formatApprovalKind(kind: ApprovalKind): string {
	switch (kind) {
		case 'jit_access':
			return 'JIT Access';
		case 'runbook_exec':
			return 'Runbook';
		case 'mcp_action':
			return 'MCP Action';
	}
}

export function formatCapabilityLabel(cap: JITCapability | string): string {
	switch (cap) {
		case 'webssh':
			return 'WebSSH';
		case 'sftp_write':
			return 'SFTP Write';
		case 'runbook':
			return 'Runbook';
		default:
			return cap;
	}
}

export function isActiveJITGrant(req: ApprovalRequest, nowMs = Date.now()): boolean {
	if (req.kind !== 'jit_access' || req.status !== 'approved' || req.revoked_at) return false;
	if (!req.grant_expires_at) return false;
	const exp = Date.parse(req.grant_expires_at);
	return Number.isFinite(exp) && exp > nowMs;
}

export function formatRemainingTime(iso: string | null | undefined, nowMs = Date.now()): string {
	if (!iso) return '—';
	const target = Date.parse(iso);
	if (!Number.isFinite(target)) return '—';
	const diffMs = target - nowMs;
	if (diffMs <= 0) return 'Expired';
	const totalMins = Math.ceil(diffMs / 60_000);
	if (totalMins < 60) return `${totalMins}m left`;
	const hrs = Math.floor(totalMins / 60);
	const mins = totalMins % 60;
	return mins > 0 ? `${hrs}h ${mins}m left` : `${hrs}h left`;
}
