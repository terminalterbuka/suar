import type { AccessScope, ScopeRef } from '$lib/api/client';

export type { AccessScope, ScopeRef };

export type UserRole = 'admin' | 'operator' | 'viewer';

export type UserStatus = 'active' | 'disabled';

export interface UserRecord {
	id: number;
	username: string;
	role: UserRole;
	status: UserStatus;
	disabledAt: string | null;
	activeSessions: number;
	lastLoginAt: string | null;
	createdAt: string;
	updatedAt: string;
	isPrimary?: boolean;
	is_owner?: boolean;
	totpEnabled?: boolean;
	accessScope?: AccessScope;
	allowedGroups?: ScopeRef[];
	allowedTags?: ScopeRef[];
}

export interface UsersSummary {
	total: number;
	active: number;
	disabled: number;
	admins: number;
}

export interface UsersListResponse {
	users: UserRecord[];
	summary: UsersSummary;
}

export interface UsersQueryParams {
	q?: string;
	role?: UserRole | '';
	status?: UserStatus | '';
}

export interface CreateUserInput {
	username: string;
	password: string;
	role: UserRole;
}

export interface UpdateUserScopeInput {
	accessScope: AccessScope;
	groupIds: number[];
	tagIds: number[];
}

export interface UserSessionActionResponse {
	user: UserRecord;
	revokedSessions: number;
}

export interface ChangeOwnPasswordResponse {
	ok: boolean;
	revokedSessions: number;
}
