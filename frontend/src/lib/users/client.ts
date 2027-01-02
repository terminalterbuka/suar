import { ApiError, fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	ChangeOwnPasswordResponse,
	CreateUserInput,
	UpdateUserScopeInput,
	UserRecord,
	UserRole,
	UserSessionActionResponse,
	UsersListResponse,
	UsersQueryParams
} from './types';

export type { UpdateUserScopeInput } from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return options?.signal ? { signal: options.signal } : undefined;
}

function buildUsersQuery(params: UsersQueryParams): string {
	const query = new URLSearchParams();
	if (params.q) query.set('q', params.q);
	if (params.role) query.set('role', params.role);
	if (params.status) query.set('status', params.status);
	const encoded = query.toString();
	return encoded ? `?${encoded}` : '';
}

export function listUsers(
	params: UsersQueryParams = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<UsersListResponse> {
	return fetchApi<UsersListResponse>(`/users${buildUsersQuery(params)}`, fetchFn, {
		init: signalInit(options)
	});
}

export function createUser(input: CreateUserInput, fetchFn: Fetch = fetch): Promise<UserRecord> {
	return fetchApi<UserRecord>('/users', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function updateUserRole(
	id: number,
	role: UserRole,
	fetchFn: Fetch = fetch
): Promise<UserRecord> {
	return fetchApi<UserRecord>(`/users/${encodeURIComponent(id)}/role`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ role })
		}
	});
}

export function updateUserScope(
	id: number,
	input: UpdateUserScopeInput,
	fetchFn: Fetch = fetch
): Promise<UserRecord> {
	return fetchApi<UserRecord>(`/users/${encodeURIComponent(id)}/scope`, fetchFn, {
		init: {
			method: 'PUT',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export function disableUser(
	id: number,
	fetchFn: Fetch = fetch
): Promise<UserSessionActionResponse> {
	return fetchApi<UserSessionActionResponse>(`/users/${encodeURIComponent(id)}/disable`, fetchFn, {
		init: { method: 'POST' }
	});
}

export function enableUser(id: number, fetchFn: Fetch = fetch): Promise<UserRecord> {
	return fetchApi<UserRecord>(`/users/${encodeURIComponent(id)}/enable`, fetchFn, {
		init: { method: 'POST' }
	});
}

export function resetUserPassword(
	id: number,
	password: string,
	fetchFn: Fetch = fetch
): Promise<UserSessionActionResponse> {
	return fetchApi<UserSessionActionResponse>(
		`/users/${encodeURIComponent(id)}/reset-password`,
		fetchFn,
		{
			init: {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ password })
			}
		}
	);
}

export function revokeUserSessions(
	id: number,
	fetchFn: Fetch = fetch
): Promise<UserSessionActionResponse> {
	return fetchApi<UserSessionActionResponse>(
		`/users/${encodeURIComponent(id)}/revoke-sessions`,
		fetchFn,
		{
			init: { method: 'POST' }
		}
	);
}

/** Resets a user's 2FA enrollment and revokes all active sessions. */
export function resetUserTwoFactor(
	id: number,
	fetchFn: Fetch = fetch
): Promise<UserSessionActionResponse> {
	return fetchApi<UserSessionActionResponse>(
		`/users/${encodeURIComponent(id)}/reset-2fa`,
		fetchFn,
		{
			init: { method: 'POST' }
		}
	);
}

/** Permanently deletes a non-primary user account. */
export function deleteUser(id: number, fetchFn: Fetch = fetch): Promise<void> {
	return fetchApi<void>(`/users/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

export function changeOwnPassword(
	currentPassword: string,
	newPassword: string,
	fetchFn: Fetch = fetch
): Promise<ChangeOwnPasswordResponse> {
	return fetchApi<ChangeOwnPasswordResponse>('/auth/password', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ currentPassword, newPassword })
		}
	});
}

export function formatUserApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		switch (err.code) {
			case 'already_exists':
				return 'A user with this username already exists.';
			case 'last_admin_protected':
				return 'Cannot demote or disable the last active admin account.';
			case 'primary_admin_protected':
			case 'primary_admin_role_protected':
				return err.message || 'Primary administrator account is protected and cannot be modified by another administrator.';
			case 'self_action_forbidden':
				return 'You cannot perform this action on your own account.';
			default:
				return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
	}
	return fallback;
}
