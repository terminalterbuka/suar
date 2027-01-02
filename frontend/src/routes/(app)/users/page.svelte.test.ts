import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import UsersPage from './+page.svelte';
import { ApiError, listGroups, listTags } from '$lib/api/client';
import {
	createUser,
	deleteUser,
	disableUser,
	enableUser,
	formatUserApiError,
	listUsers,
	resetUserPassword,
	resetUserTwoFactor,
	revokeUserSessions,
	updateUserRole,
	updateUserScope
} from '$lib/users/client';
import type { UserRecord, UsersListResponse } from '$lib/users/types';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin' as 'admin' | 'operator' | 'viewer',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'users.manage', 'audit.read']
	}
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		}
	}
}));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn(),
		listTags: vi.fn()
	};
});
vi.mock('$lib/users/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/users/client')>();
	return {
		...actual,
		listUsers: vi.fn(),
		createUser: vi.fn(),
		deleteUser: vi.fn(),
		updateUserRole: vi.fn(),
		updateUserScope: vi.fn(),
		disableUser: vi.fn(),
		enableUser: vi.fn(),
		resetUserPassword: vi.fn(),
		resetUserTwoFactor: vi.fn(),
		revokeUserSessions: vi.fn()
	};
});

const sampleUsers: UserRecord[] = [
	{
		id: 1,
		username: 'admin',
		role: 'admin',
		status: 'active',
		isPrimary: true,
		is_owner: true,
		disabledAt: null,
		activeSessions: 2,
		lastLoginAt: '2026-12-09T12:00:00Z',
		createdAt: '2026-01-01T00:00:00Z',
		updatedAt: '2026-12-09T12:00:00Z',
		totpEnabled: true
	},
	{
		id: 2,
		username: 'alice',
		role: 'operator',
		status: 'active',
		disabledAt: null,
		activeSessions: 3,
		lastLoginAt: '2026-12-09T10:00:00Z',
		createdAt: '2026-06-01T00:00:00Z',
		updatedAt: '2026-12-09T10:00:00Z',
		totpEnabled: true
	},
	{
		id: 3,
		username: 'bob',
		role: 'viewer',
		status: 'disabled',
		disabledAt: '2026-12-08T09:00:00Z',
		activeSessions: 0,
		lastLoginAt: null,
		createdAt: '2026-07-01T00:00:00Z',
		updatedAt: '2026-12-08T09:00:00Z',
		totpEnabled: false
	}
];

function makeResponse(users = sampleUsers): UsersListResponse {
	return {
		users,
		summary: {
			total: users.length,
			active: users.filter((u) => u.status === 'active').length,
			disabled: users.filter((u) => u.status === 'disabled').length,
			admins: users.filter((u) => u.role === 'admin').length
		}
	};
}

beforeEach(() => {
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'users.manage', 'audit.read']
	};
	vi.mocked(goto).mockReset();
	vi.mocked(listUsers).mockReset().mockResolvedValue(makeResponse());
	vi.mocked(createUser).mockReset();
	vi.mocked(deleteUser).mockReset();
	vi.mocked(updateUserRole).mockReset();
	vi.mocked(updateUserScope).mockReset();
	vi.mocked(disableUser).mockReset();
	vi.mocked(enableUser).mockReset();
	vi.mocked(resetUserPassword).mockReset();
	vi.mocked(resetUserTwoFactor).mockReset();
	vi.mocked(revokeUserSessions).mockReset();
	vi.mocked(listGroups)
		.mockReset()
		.mockResolvedValue([
			{ id: 10, name: 'prod', description: null, createdAt: 't', updatedAt: 't' },
			{ id: 11, name: 'staging', description: null, createdAt: 't', updatedAt: 't' }
		]);
	vi.mocked(listTags)
		.mockReset()
		.mockResolvedValue([
			{ id: 20, name: 'linux', createdAt: 't' },
			{ id: 21, name: 'db', createdAt: 't' }
		]);
});

describe('users page', () => {
	it('renders access denied without calling listUsers when users.manage is missing', () => {
		mocks.user = {
			...mocks.user,
			role: 'operator',
			permissions: ['servers.read']
		};
		render(UsersPage);
		expect(screen.getByTestId('users-access-denied')).toBeTruthy();
		expect(screen.getByText('Access denied')).toBeTruthy();
		expect(vi.mocked(listUsers)).not.toHaveBeenCalled();
	});

	it('renders KPI strip, You badge, and disables self role change and self disable', async () => {
		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-1')).toBeTruthy());

		const summarySection = screen.getByRole('region', { name: 'User summary' });
		expect(within(summarySection).getByText('Total')).toBeTruthy();
		expect(within(summarySection).getByText('3')).toBeTruthy();

		const selfRow = screen.getByTestId('user-row-1');
		expect(within(selfRow).getByText('You')).toBeTruthy();
		expect(within(selfRow).queryByTestId('user-scope-btn-1')).toBeNull();
		await fireEvent.click(within(selfRow).getByTestId('user-actions-btn-1'));
		const selfMenu = within(selfRow).getByRole('menu', { name: 'Actions for admin' });
		expect(within(selfMenu).getByRole('menuitem', { name: 'Change role' })).toBeDisabled();
		expect(within(selfMenu).getByRole('menuitem', { name: 'Disable' })).toBeDisabled();
		await fireEvent.click(within(selfRow).getByTestId('user-actions-btn-1'));

		const aliceRow = screen.getByTestId('user-row-2');
		expect(within(aliceRow).getByTestId('user-scope-btn-2')).toBeTruthy();
		await fireEvent.click(within(aliceRow).getByTestId('user-actions-btn-2'));
		const aliceMenu = within(aliceRow).getByRole('menu', { name: 'Actions for alice' });
		expect(within(aliceMenu).getByRole('menuitem', { name: 'Change role' })).not.toBeDisabled();
		expect(within(aliceMenu).getByRole('menuitem', { name: 'Disable' })).not.toBeDisabled();
	});

	it('filters users by search, role, and status and clears filters', async () => {
		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-2')).toBeTruthy());

		await fireEvent.input(screen.getByLabelText('Search username'), {
			target: { value: 'alice' }
		});
		await fireEvent.submit(screen.getByRole('search'));
		await waitFor(() => {
			expect(vi.mocked(listUsers)).toHaveBeenLastCalledWith(
				{ q: 'alice', role: undefined, status: undefined },
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by role' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Viewer' }));
		await waitFor(() => {
			expect(vi.mocked(listUsers)).toHaveBeenLastCalledWith(
				{ q: 'alice', role: 'viewer', status: undefined },
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
		await waitFor(() => {
			expect(vi.mocked(listUsers)).toHaveBeenLastCalledWith(
				{ q: undefined, role: undefined, status: undefined },
				undefined,
				expect.any(Object)
			);
		});
	});

	it('validates create user form and maps already_exists error', async () => {
		vi.mocked(createUser).mockRejectedValueOnce(
			new ApiError(409, 'already_exists', 'username already taken')
		);
		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Create User' }));
		const dialog = screen.getByRole('dialog');

		await fireEvent.input(within(dialog).getByLabelText('Username'), {
			target: { value: 'alice' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Password'), {
			target: { value: 'short' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Confirm password'), {
			target: { value: 'short' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create user' }));
		expect(within(dialog).getByTestId('user-modal-error')).toHaveTextContent(
			'Password must be at least 8 characters.'
		);
		expect(vi.mocked(createUser)).not.toHaveBeenCalled();

		await fireEvent.input(within(dialog).getByLabelText('Password'), {
			target: { value: 'strong-pass-123' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Confirm password'), {
			target: { value: 'strong-pass-123' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create user' }));

		await waitFor(() => {
			expect(within(dialog).getByTestId('user-modal-error')).toHaveTextContent(
				'A user with this username already exists.'
			);
		});
	});

	it('creates a user successfully and reloads the list', async () => {
		vi.mocked(createUser).mockResolvedValue({
			id: 4,
			username: 'carol',
			role: 'viewer',
			status: 'active',
			disabledAt: null,
			activeSessions: 0,
			lastLoginAt: null,
			createdAt: '2026-12-10T00:00:00Z',
			updatedAt: '2026-12-10T00:00:00Z'
		});
		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Create User' }));
		const dialog = screen.getByRole('dialog');

		await fireEvent.input(within(dialog).getByLabelText('Username'), {
			target: { value: 'carol' }
		});
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Role' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Viewer' }));
		await fireEvent.input(within(dialog).getByLabelText('Password'), {
			target: { value: 'carol-secret-123' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Confirm password'), {
			target: { value: 'carol-secret-123' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create user' }));

		await waitFor(() => {
			expect(vi.mocked(createUser)).toHaveBeenCalledWith({
				username: 'carol',
				password: 'carol-secret-123',
				role: 'viewer'
			});
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByTestId('users-status-notice')).toHaveTextContent('Created user "carol".');
	});

	it('handles change role with last_admin_protected error and reset password', async () => {
		vi.mocked(updateUserRole).mockRejectedValueOnce(
			new ApiError(409, 'last_admin_protected', 'cannot demote last admin')
		);
		vi.mocked(resetUserPassword).mockResolvedValue({
			user: sampleUsers[1],
			revokedSessions: 3
		});

		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-2')).toBeTruthy());

		const aliceRow = screen.getByTestId('user-row-2');
		await fireEvent.click(within(aliceRow).getByTestId('user-actions-btn-2'));
		await fireEvent.click(within(aliceRow).getByRole('menuitem', { name: 'Change role' }));
		const roleDialog = screen.getByRole('dialog');
		await fireEvent.click(within(roleDialog).getByRole('button', { name: 'Save role' }));

		await waitFor(() => {
			expect(within(roleDialog).getByTestId('user-modal-error')).toHaveTextContent(
				'Cannot demote or disable the last active admin account.'
			);
		});
		await fireEvent.click(within(roleDialog).getByRole('button', { name: 'Cancel' }));

		await fireEvent.click(within(aliceRow).getByTestId('user-actions-btn-2'));
		await fireEvent.click(within(aliceRow).getByRole('menuitem', { name: 'Reset password' }));
		const resetDialog = screen.getByRole('dialog');
		expect(resetDialog).toHaveTextContent('All active user sessions will be revoked immediately');
		await fireEvent.input(within(resetDialog).getByLabelText('New password'), {
			target: { value: 'reset-secret-999' }
		});
		await fireEvent.input(within(resetDialog).getByLabelText('Confirm password'), {
			target: { value: 'reset-secret-999' }
		});
		await fireEvent.click(within(resetDialog).getByRole('button', { name: 'Reset password' }));

		await waitFor(() => {
			expect(vi.mocked(resetUserPassword)).toHaveBeenCalledWith(2, 'reset-secret-999');
		});
		expect(screen.getByTestId('users-status-notice')).toHaveTextContent('3 sessions revoked');
	});

	it('handles disable, enable, and revoke sessions actions', async () => {
		vi.mocked(disableUser).mockResolvedValue({
			user: { ...sampleUsers[1], status: 'disabled', activeSessions: 0 },
			revokedSessions: 3
		});
		vi.mocked(enableUser).mockResolvedValue({ ...sampleUsers[2], status: 'active' });
		vi.mocked(revokeUserSessions).mockResolvedValue({
			user: { ...sampleUsers[1], activeSessions: 0 },
			revokedSessions: 3
		});

		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-2')).toBeTruthy());

		const aliceRow = screen.getByTestId('user-row-2');
		await fireEvent.click(within(aliceRow).getByTestId('user-actions-btn-2'));
		await fireEvent.click(within(aliceRow).getByRole('menuitem', { name: 'Disable' }));
		const disableDialog = screen.getByRole('dialog');
		expect(disableDialog).toHaveTextContent('terminal or log streams');
		await fireEvent.click(within(disableDialog).getByRole('button', { name: 'Disable user' }));
		await waitFor(() => expect(vi.mocked(disableUser)).toHaveBeenCalledWith(2));

		const bobRow = screen.getByTestId('user-row-3');
		await fireEvent.click(within(bobRow).getByTestId('user-actions-btn-3'));
		await fireEvent.click(within(bobRow).getByRole('menuitem', { name: 'Enable' }));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Enable user' }));
		await waitFor(() => expect(vi.mocked(enableUser)).toHaveBeenCalledWith(3));

		await fireEvent.click(within(aliceRow).getByTestId('user-actions-btn-2'));
		await fireEvent.click(within(aliceRow).getByRole('menuitem', { name: 'Revoke sessions' }));
		await fireEvent.click(
			within(screen.getByRole('dialog')).getByRole('button', { name: 'Revoke sessions' })
		);
		await waitFor(() => expect(vi.mocked(revokeUserSessions)).toHaveBeenCalledWith(2));
	});

	it('displays 2FA badges, scopes Reset 2FA menu item visibility, and confirms 2FA reset', async () => {
		vi.mocked(resetUserTwoFactor).mockResolvedValue({
			user: { ...sampleUsers[1], totpEnabled: false, activeSessions: 0 },
			revokedSessions: 3
		});

		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-1')).toBeTruthy());

		const selfRow = screen.getByTestId('user-row-1');
		expect(screen.getByTestId('user-2fa-1')).toHaveTextContent('Enabled');
		await fireEvent.click(within(selfRow).getByTestId('user-actions-btn-1'));
		expect(within(selfRow).queryByRole('menuitem', { name: 'Reset 2FA' })).toBeNull();
		await fireEvent.click(within(selfRow).getByTestId('user-actions-btn-1'));

		const bobRow = screen.getByTestId('user-row-3');
		expect(screen.getByTestId('user-2fa-3')).toHaveTextContent('Off');
		await fireEvent.click(within(bobRow).getByTestId('user-actions-btn-3'));
		expect(within(bobRow).queryByRole('menuitem', { name: 'Reset 2FA' })).toBeNull();
		await fireEvent.click(within(bobRow).getByTestId('user-actions-btn-3'));

		const aliceRow = screen.getByTestId('user-row-2');
		expect(screen.getByTestId('user-2fa-2')).toHaveTextContent('Enabled');
		await fireEvent.click(within(aliceRow).getByTestId('user-actions-btn-2'));
		const resetItem = within(aliceRow).getByRole('menuitem', { name: 'Reset 2FA' });
		expect(resetItem).toBeTruthy();

		await fireEvent.click(resetItem);
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent('authenticator secret and recovery codes');
		expect(dialog).toHaveTextContent('Terminal and Log streams');

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset 2FA' }));
		await waitFor(() => expect(vi.mocked(resetUserTwoFactor)).toHaveBeenCalledWith(2));
		expect(screen.getByTestId('users-status-notice')).toHaveTextContent(
			'Reset 2FA for "alice" (3 sessions revoked).'
		);
	});

	it('renders All servers, Scoped, and No access badges and hides Scope button for admins', async () => {
		const scopedUsers: UserRecord[] = [
			{ ...sampleUsers[0], accessScope: 'all' },
			{ ...sampleUsers[1], accessScope: 'all' },
			{
				...sampleUsers[2],
				accessScope: 'restricted',
				allowedGroups: [{ id: 10, name: 'prod' }],
				allowedTags: [
					{ id: 20, name: 'linux' },
					{ id: 21, name: 'db' }
				]
			},
			{
				id: 4,
				username: 'carol',
				role: 'viewer',
				status: 'active',
				disabledAt: null,
				activeSessions: 0,
				lastLoginAt: null,
				createdAt: '2026-08-01T00:00:00Z',
				updatedAt: '2026-08-01T00:00:00Z',
				totpEnabled: false,
				accessScope: 'restricted',
				allowedGroups: [],
				allowedTags: []
			}
		];
		vi.mocked(listUsers).mockResolvedValueOnce(makeResponse(scopedUsers));

		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-4')).toBeTruthy());

		expect(screen.getByTestId('user-scope-1')).toHaveTextContent('All servers');
		expect(screen.queryByTestId('user-scope-btn-1')).toBeNull();

		expect(screen.getByTestId('user-scope-2')).toHaveTextContent('All servers');
		expect(screen.getByTestId('user-scope-btn-2')).toBeTruthy();

		const bobScope = screen.getByTestId('user-scope-3');
		expect(bobScope).toHaveTextContent('Scoped · 1 group, 2 tags');
		expect(bobScope).toHaveTextContent('prod, linux, db');
		expect(screen.getByTestId('user-scope-btn-3')).toBeTruthy();

		expect(screen.getByTestId('user-scope-4')).toHaveTextContent('No access');
		expect(screen.getByTestId('user-scope-btn-4')).toBeTruthy();
	});

	it('opens UserScopeModal, toggles All <-> Restricted, selects groups/tags, and submits updateUserScope', async () => {
		vi.mocked(updateUserScope).mockResolvedValue({
			...sampleUsers[1],
			accessScope: 'restricted',
			allowedGroups: [{ id: 10, name: 'prod' }],
			allowedTags: [{ id: 20, name: 'linux' }]
		});

		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-2')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('user-scope-btn-2'));
		const dialog = screen.getByTestId('user-scope-modal');
		expect(dialog).toHaveTextContent('Server access scope');
		expect(dialog).toHaveTextContent('Terminal and Log streams');

		const allRadio = within(dialog).getByRole('radio', { name: /All Servers/i }) as HTMLInputElement;
		const restrictedRadio = within(dialog).getByRole('radio', {
			name: /Restricted to Groups & Tags/i
		}) as HTMLInputElement;
		expect(allRadio.checked).toBe(true);
		expect(restrictedRadio.checked).toBe(false);

		await fireEvent.click(restrictedRadio);
		await waitFor(() => expect(within(dialog).getByLabelText('prod')).toBeTruthy());
		expect(within(dialog).getByTestId('scope-groups-count')).toHaveTextContent('0 selected');
		expect(within(dialog).getByTestId('scope-tags-count')).toHaveTextContent('0 selected');

		await fireEvent.click(within(dialog).getByLabelText('prod'));
		await fireEvent.click(within(dialog).getByLabelText('linux'));
		expect(within(dialog).getByTestId('scope-groups-count')).toHaveTextContent('1 selected');
		expect(within(dialog).getByTestId('scope-tags-count')).toHaveTextContent('1 selected');

		// Toggling back to All and then Restricted preserves selections without redundant fetches
		await fireEvent.click(allRadio);
		await fireEvent.click(restrictedRadio);
		expect((within(dialog).getByLabelText('prod') as HTMLInputElement).checked).toBe(true);
		expect((within(dialog).getByLabelText('linux') as HTMLInputElement).checked).toBe(true);
		expect(vi.mocked(listGroups)).toHaveBeenCalledTimes(1);
		expect(vi.mocked(listTags)).toHaveBeenCalledTimes(1);

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save scope' }));
		await waitFor(() => {
			expect(vi.mocked(updateUserScope)).toHaveBeenCalledWith(2, {
				accessScope: 'restricted',
				groupIds: [10],
				tagIds: [20]
			});
			expect(screen.queryByTestId('user-scope-modal')).toBeNull();
			expect(screen.getByTestId('users-status-notice')).toHaveTextContent(
				'Updated access scope for "alice" to restricted server scope.'
			);
		});
	});

	it('renders scope update errors, handles option load errors, and allows switching restricted user back to All Servers', async () => {
		const restrictedBob: UserRecord = {
			...sampleUsers[2],
			accessScope: 'restricted',
			allowedGroups: [{ id: 10, name: 'prod' }],
			allowedTags: [{ id: 20, name: 'linux' }]
		};
		vi.mocked(listUsers).mockResolvedValue(makeResponse([sampleUsers[0], sampleUsers[1], restrictedBob]));
		vi.mocked(listGroups).mockRejectedValueOnce(new ApiError(500, 'internal_error', 'Groups unavailable'));
		vi.mocked(updateUserScope)
			.mockRejectedValueOnce(new ApiError(400, 'invalid_request', 'Invalid scope payload'))
			.mockResolvedValueOnce({
				...sampleUsers[2],
				accessScope: 'all',
				allowedGroups: [],
				allowedTags: []
			});

		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-3')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('user-scope-btn-3'));
		const dialog = screen.getByTestId('user-scope-modal');

		await waitFor(() => {
			expect(within(dialog).getByTestId('user-scope-load-error')).toHaveTextContent(
				'Groups unavailable'
			);
		});
		expect(within(dialog).getByRole('button', { name: 'Save scope' })).toBeDisabled();

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }));
		await waitFor(() => expect(within(dialog).getByLabelText('prod')).toBeTruthy());
		expect((within(dialog).getByLabelText('prod') as HTMLInputElement).checked).toBe(true);
		expect((within(dialog).getByLabelText('linux') as HTMLInputElement).checked).toBe(true);

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save scope' }));
		await waitFor(() => {
			expect(within(dialog).getByTestId('user-scope-modal-error')).toHaveTextContent(
				'Invalid scope payload'
			);
		});

		await fireEvent.click(within(dialog).getByRole('radio', { name: /All Servers/i }));
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Save scope' }));
		await waitFor(() => {
			expect(vi.mocked(updateUserScope)).toHaveBeenLastCalledWith(3, {
				accessScope: 'all',
				groupIds: [],
				tagIds: []
			});
			expect(screen.queryByTestId('user-scope-modal')).toBeNull();
			expect(screen.getByTestId('users-status-notice')).toHaveTextContent(
				'Updated access scope for "bob" to all servers.'
			);
		});
	});

	it('renders Owner badge only when is_owner is true and protects owner from demote, disable, and delete', async () => {
		mocks.user = {
			id: 99,
			username: 'second-admin',
			role: 'admin',
			createdAt: '2026-02-01T00:00:00Z',
			permissions: ['servers.read', 'users.manage', 'audit.read']
		};
		vi.mocked(listUsers).mockResolvedValueOnce(
			makeResponse([
				...sampleUsers,
				{
					id: 99,
					username: 'second-admin',
					role: 'admin',
					status: 'active',
					isPrimary: false,
					is_owner: false,
					disabledAt: null,
					activeSessions: 1,
					lastLoginAt: '2026-12-09T12:00:00Z',
					createdAt: '2026-02-01T00:00:00Z',
					updatedAt: '2026-12-09T12:00:00Z',
					totpEnabled: false
				}
			])
		);
		vi.mocked(deleteUser).mockResolvedValue(undefined);
		render(UsersPage);
		await waitFor(() => expect(screen.getByTestId('user-row-1')).toBeTruthy());

		const ownerBadge = screen.getByTestId('user-owner-badge-1');
		expect(ownerBadge).toHaveTextContent('Owner');
		expect(ownerBadge.getAttribute('title')).toContain('cannot be deleted, disabled, or demoted');
		expect(screen.queryByTestId('user-owner-badge-2')).toBeNull();
		expect(screen.queryByTestId('user-owner-badge-3')).toBeNull();
		expect(screen.queryByTestId('user-owner-badge-99')).toBeNull();

		await fireEvent.click(screen.getByTestId('user-actions-btn-1'));
		const changeRoleItem = screen.getByRole('menuitem', { name: 'Change role' });
		const resetPasswordItem = screen.getByRole('menuitem', { name: 'Reset password' });
		const reset2FAItem = screen.getByRole('menuitem', { name: 'Reset 2FA' });
		const revokeSessionsItem = screen.getByRole('menuitem', { name: 'Revoke sessions' });
		const disableItem = screen.getByRole('menuitem', { name: 'Disable' });
		const deleteItem = screen.getByRole('menuitem', { name: 'Delete' });
		expect(changeRoleItem).toBeDisabled();
		expect(resetPasswordItem).toBeDisabled();
		expect(reset2FAItem).toBeDisabled();
		expect(revokeSessionsItem).toBeDisabled();
		expect(disableItem).toBeDisabled();
		expect(deleteItem).toBeDisabled();
		expect(deleteItem.getAttribute('title')).toContain('Primary owner account');
		expect(resetPasswordItem.getAttribute('title')).toContain('Primary owner');
		expect(reset2FAItem.getAttribute('title')).toContain('Primary owner');
		expect(revokeSessionsItem.getAttribute('title')).toContain('Primary owner');

		// Friendly error formatting for 403 primary_admin_protected / primary_admin_role_protected
		expect(
			formatUserApiError(new ApiError(403, 'primary_admin_protected', ''), 'Fallback')
		).toContain('Primary administrator account is protected');
		expect(
			formatUserApiError(
				new ApiError(403, 'primary_admin_protected', 'Primary admin cannot be modified by another admin.'),
				'Fallback'
			)
		).toBe('Primary admin cannot be modified by another admin.');

		// Non-primary user can be deleted via confirmation modal
		await fireEvent.click(screen.getByTestId('user-actions-btn-1'));
		await fireEvent.click(screen.getByTestId('user-actions-btn-2'));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
		const modal = screen.getByRole('dialog');
		await fireEvent.click(within(modal).getByRole('button', { name: 'Delete user' }));
		await waitFor(() => expect(vi.mocked(deleteUser)).toHaveBeenCalledWith(2));
	});
});
