<script lang="ts" module>
	import type { UserRecord } from '$lib/users/types';

	export type UserModalState =
		| { kind: 'create' }
		| { kind: 'change-role'; user: UserRecord }
		| { kind: 'reset-password'; user: UserRecord }
		| { kind: 'reset_2fa'; user: UserRecord }
		| { kind: 'disable'; user: UserRecord }
		| { kind: 'enable'; user: UserRecord }
		| { kind: 'delete'; user: UserRecord }
		| { kind: 'revoke-sessions'; user: UserRecord };
</script>

<script lang="ts">
	import { AlertCircle, Loader2, X } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { Select } from '$lib/components/ui/select';
	import {
		createUser,
		deleteUser,
		disableUser,
		enableUser,
		formatUserApiError,
		resetUserPassword,
		resetUserTwoFactor,
		revokeUserSessions,
		updateUserRole
	} from '$lib/users/client';
	import type { UserRole } from '$lib/users/types';

	let {
		modal,
		onClose,
		onSuccess
	}: {
		modal: UserModalState | null;
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	} = $props();

	const ROLE_OPTIONS: Array<{ value: UserRole; label: string }> = [
		{ value: 'admin', label: 'Admin' },
		{ value: 'operator', label: 'Operator' },
		{ value: 'viewer', label: 'Viewer' }
	];

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let username = $state('');
	let role = $state<UserRole>('operator');
	let password = $state('');
	let confirmPassword = $state('');

	$effect(() => {
		if (!modal) return;
		errorMsg = null;
		busy = false;
		username = '';
		password = '';
		confirmPassword = '';
		role = modal.kind === 'change-role' ? modal.user.role : 'operator';
	});

	const title = $derived.by(() => {
		if (!modal) return '';
		switch (modal.kind) {
			case 'create':
				return 'Create user';
			case 'change-role':
				return 'Change role';
			case 'reset-password':
				return 'Reset password';
			case 'reset_2fa':
				return 'Reset 2FA';
			case 'disable':
				return 'Disable user';
			case 'enable':
				return 'Enable user';
			case 'delete':
				return 'Delete user';
			case 'revoke-sessions':
				return 'Revoke sessions';
		}
	});

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		if (modal.kind === 'create') {
			const cleanName = username.trim();
			if (!cleanName) {
				errorMsg = 'Username is required.';
				return;
			}
			if (password.length < 8) {
				errorMsg = 'Password must be at least 8 characters.';
				return;
			}
			if (password !== confirmPassword) {
				errorMsg = 'Passwords do not match.';
				return;
			}
		} else if (modal.kind === 'reset-password') {
			if (password.length < 8) {
				errorMsg = 'New password must be at least 8 characters.';
				return;
			}
			if (password !== confirmPassword) {
				errorMsg = 'Passwords do not match.';
				return;
			}
		}

		busy = true;
		try {
			switch (modal.kind) {
				case 'create': {
					const created = await createUser({
						username: username.trim(),
						password,
						role
					});
					await onSuccess(`Created user "${created.username}".`);
					break;
				}
				case 'change-role': {
					const updated = await updateUserRole(modal.user.id, role);
					await onSuccess(`Updated role for "${updated.username}" to ${updated.role}.`);
					break;
				}
				case 'reset-password': {
					const res = await resetUserPassword(modal.user.id, password);
					await onSuccess(
						`Reset password for "${res.user.username}" (${res.revokedSessions} session${res.revokedSessions === 1 ? '' : 's'} revoked).`
					);
					break;
				}
				case 'reset_2fa': {
					const res = await resetUserTwoFactor(modal.user.id);
					await onSuccess(
						`Reset 2FA for "${res.user.username}" (${res.revokedSessions} session${res.revokedSessions === 1 ? '' : 's'} revoked).`
					);
					break;
				}
				case 'disable': {
					const res = await disableUser(modal.user.id);
					await onSuccess(
						`Disabled "${res.user.username}" (${res.revokedSessions} session${res.revokedSessions === 1 ? '' : 's'} terminated).`
					);
					break;
				}
				case 'enable': {
					const updated = await enableUser(modal.user.id);
					await onSuccess(`Enabled "${updated.username}".`);
					break;
				}
				case 'delete': {
					await deleteUser(modal.user.id);
					await onSuccess(`Deleted "${modal.user.username}".`);
					break;
				}
				case 'revoke-sessions': {
					const res = await revokeUserSessions(modal.user.id);
					await onSuccess(
						`Revoked ${res.revokedSessions} active session${res.revokedSessions === 1 ? '' : 's'} for "${res.user.username}".`
					);
					break;
				}
			}
		} catch (err) {
			errorMsg = formatUserApiError(err, 'Unable to complete request.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:window
	onkeydown={(event) => {
		if (modal && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if modal}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="user-modal-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-md gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div>
					<Card.Title id="user-modal-title" class="text-base">{title}</Card.Title>
					{#if modal.kind !== 'create'}
						<Card.Description class="mt-0.5 font-mono text-xs">
							{modal.user.username}
						</Card.Description>
					{:else}
						<Card.Description class="mt-0.5 text-xs">
							Create a local user account with role-based permissions.
						</Card.Description>
					{/if}
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={onClose}
					disabled={busy}
					aria-label="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			<form onsubmit={handleSubmit} novalidate>
				<Card.Content class="space-y-3.5 px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="user-modal-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					{#if modal.kind === 'create'}
						<div class="space-y-1.5">
							<label for="user-create-username" class="block text-xs font-medium text-foreground">
								Username
							</label>
							<input
								id="user-create-username"
								type="text"
								autocomplete="off"
								placeholder="alice"
								bind:value={username}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="user-create-role" class="block text-xs font-medium text-foreground">
								Role
							</label>
							<Select
								id="user-create-role"
								class="w-full"
								options={ROLE_OPTIONS}
								value={role}
								disabled={busy}
								onchange={(val) => (role = val as UserRole)}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="user-create-password" class="block text-xs font-medium text-foreground">
								Password
							</label>
							<input
								id="user-create-password"
								type="password"
								autocomplete="new-password"
								placeholder="Minimum 8 characters"
								bind:value={password}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label
								for="user-create-confirm-password"
								class="block text-xs font-medium text-foreground"
							>
								Confirm password
							</label>
							<input
								id="user-create-confirm-password"
								type="password"
								autocomplete="new-password"
								bind:value={confirmPassword}
								disabled={busy}
								class={inputClass}
							/>
						</div>
					{:else if modal.kind === 'change-role'}
						<div class="space-y-1.5">
							<label for="user-edit-role" class="block text-xs font-medium text-foreground">
								Role
							</label>
							<Select
								id="user-edit-role"
								class="w-full"
								options={ROLE_OPTIONS}
								value={role}
								disabled={busy}
								onchange={(val) => (role = val as UserRole)}
							/>
							<p class="text-xs text-muted-foreground">
								Role permissions take effect immediately on the user's active sessions.
							</p>
						</div>
					{:else if modal.kind === 'reset-password'}
						<p class="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
							All active user sessions will be revoked immediately after resetting the password.
						</p>
						<div class="space-y-1.5">
							<label for="user-reset-password" class="block text-xs font-medium text-foreground">
								New password
							</label>
							<input
								id="user-reset-password"
								type="password"
								autocomplete="new-password"
								placeholder="Minimum 8 characters"
								bind:value={password}
								disabled={busy}
								class={inputClass}
							/>
						</div>
						<div class="space-y-1.5">
							<label
								for="user-reset-confirm-password"
								class="block text-xs font-medium text-foreground"
							>
								Confirm password
							</label>
							<input
								id="user-reset-confirm-password"
								type="password"
								autocomplete="new-password"
								bind:value={confirmPassword}
								disabled={busy}
								class={inputClass}
							/>
						</div>
					{:else if modal.kind === 'reset_2fa'}
						<p class="text-xs text-muted-foreground">
							Resetting 2FA for
							<span class="font-mono font-medium text-foreground">{modal.user.username}</span>
							removes their authenticator secret and recovery codes and immediately revokes all
							active sessions (including Terminal and Log streams).
						</p>
					{:else if modal.kind === 'disable'}
						<p class="text-xs text-muted-foreground">
							Disabling <span class="font-mono font-medium text-foreground">{modal.user.username}</span>
							will sign them out immediately and terminate all active sessions and terminal or log
							streams.
						</p>
					{:else if modal.kind === 'enable'}
						<p class="text-xs text-muted-foreground">
							Re-enable <span class="font-mono font-medium text-foreground">{modal.user.username}</span>
							so they can sign in again with role
							<span class="font-medium text-foreground">{modal.user.role}</span>?
						</p>
					{:else if modal.kind === 'delete'}
						<p class="text-xs text-muted-foreground">
							Permanently delete <span class="font-mono font-medium text-foreground">{modal.user.username}</span>?
							All active sessions will be terminated and this action cannot be undone.
						</p>
					{:else if modal.kind === 'revoke-sessions'}
						<p class="text-xs text-muted-foreground">
							Revoke all active sessions ({modal.user.activeSessions}) for
							<span class="font-mono font-medium text-foreground">{modal.user.username}</span>? They
							will need to sign in again.
						</p>
					{/if}
				</Card.Content>

				<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					{#if modal.kind === 'create'}
						<Button type="submit" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Create user</span>
						</Button>
					{:else if modal.kind === 'change-role'}
						<Button type="submit" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Save role</span>
						</Button>
					{:else if modal.kind === 'reset-password'}
						<Button type="submit" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Reset password</span>
						</Button>
					{:else if modal.kind === 'reset_2fa'}
						<Button type="submit" variant="destructive" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Reset 2FA</span>
						</Button>
					{:else if modal.kind === 'disable'}
						<Button type="submit" variant="destructive" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Disable user</span>
						</Button>
					{:else if modal.kind === 'enable'}
						<Button type="submit" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Enable user</span>
						</Button>
					{:else if modal.kind === 'delete'}
						<Button type="submit" variant="destructive" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Delete user</span>
						</Button>
					{:else if modal.kind === 'revoke-sessions'}
						<Button type="submit" variant="destructive" size="sm" disabled={busy}>
							{#if busy}<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />{/if}
							<span>Revoke sessions</span>
						</Button>
					{/if}
				</Card.Footer>
			</form>
		</Card.Root>
	</div>
{/if}
