<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		Check,
		Loader2,
		Plus,
		RefreshCw,
		Search,
		ShieldAlert,
		X
	} from '@lucide/svelte';
	import { ApiError, type CurrentUserWithPermissions } from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import UserModals, { type UserModalState } from '$lib/components/users/UserModals.svelte';
	import UserScopeModal from '$lib/components/users/UserScopeModal.svelte';
	import { formatAbsoluteTime, formatRelativeTime, formatUtcTime } from '$lib/fleet/format';
	import { formatUserApiError, listUsers } from '$lib/users/client';
	import type { UserRecord, UserRole, UserStatus, UsersSummary } from '$lib/users/types';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canManageUsers = $derived(hasPermission(currentUser, 'users.manage'));

	let users = $state<UserRecord[]>([]);
	let summary = $state<UsersSummary>({ total: 0, active: 0, disabled: 0, admins: 0 });
	let loading = $state(false);
	let error = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);
	let now = $state(new Date());

	let searchValue = $state('');
	let qFilter = $state('');
	let roleFilter = $state<UserRole | ''>('');
	let statusFilter = $state<UserStatus | ''>('');

	let activeModal = $state<UserModalState | null>(null);
	let scopeModalUser = $state<UserRecord | null>(null);

	let requestSeq = 0;
	let requestController: AbortController | null = null;
	let searchTimer: ReturnType<typeof setTimeout> | null = null;
	let destroyed = false;

	const ROLE_FILTER_OPTIONS = [
		{ value: '', label: 'All roles' },
		{ value: 'admin', label: 'Admin' },
		{ value: 'operator', label: 'Operator' },
		{ value: 'viewer', label: 'Viewer' }
	];

	const STATUS_FILTER_OPTIONS = [
		{ value: '', label: 'All statuses' },
		{ value: 'active', label: 'Active' },
		{ value: 'disabled', label: 'Disabled' }
	];

	const hasFilters = $derived(qFilter !== '' || roleFilter !== '' || statusFilter !== '');

	function resetSearchTimer() {
		if (searchTimer !== null) {
			clearTimeout(searchTimer);
			searchTimer = null;
		}
	}

	async function loadUsersList(): Promise<void> {
		if (!canManageUsers || destroyed) return;
		const seq = ++requestSeq;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		loading = true;
		error = null;

		try {
			const res = await listUsers(
				{
					q: qFilter || undefined,
					role: roleFilter || undefined,
					status: statusFilter || undefined
				},
				undefined,
				{ signal: controller.signal }
			);
			if (seq !== requestSeq || destroyed) return;
			users = res.users ?? [];
			summary = res.summary ?? { total: 0, active: 0, disabled: 0, admins: 0 };
			now = new Date();
		} catch (err) {
			if (seq !== requestSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = formatUserApiError(err, 'Failed to load users.');
		} finally {
			if (seq === requestSeq && !destroyed) {
				loading = false;
			}
		}
	}

	function onSearchInput(value: string) {
		searchValue = value;
		resetSearchTimer();
		searchTimer = setTimeout(() => {
			searchTimer = null;
			qFilter = searchValue.trim();
			void loadUsersList();
		}, 250);
	}

	function onSearchSubmit(event: SubmitEvent) {
		event.preventDefault();
		resetSearchTimer();
		qFilter = searchValue.trim();
		void loadUsersList();
	}

	function clearFilters() {
		resetSearchTimer();
		searchValue = '';
		qFilter = '';
		roleFilter = '';
		statusFilter = '';
		void loadUsersList();
	}

	async function handleModalSuccess(notice: string) {
		activeModal = null;
		scopeModalUser = null;
		statusNotice = notice;
		await loadUsersList();
	}

	function roleBadgeVariant(role: UserRole): 'default' | 'secondary' | 'outline' {
		if (role === 'admin') return 'default';
		if (role === 'operator') return 'secondary';
		return 'outline';
	}

	function scopeSummary(user: UserRecord): {
		kind: 'all' | 'scoped' | 'none';
		label: string;
		namesText: string;
		titleText: string;
	} {
		if (user.role === 'admin' || user.accessScope !== 'restricted') {
			return {
				kind: 'all',
				label: 'All servers',
				namesText: '',
				titleText: 'Access to all servers'
			};
		}
		const groups = user.allowedGroups ?? [];
		const tags = user.allowedTags ?? [];
		if (groups.length === 0 && tags.length === 0) {
			return {
				kind: 'none',
				label: 'No access',
				namesText: '',
				titleText: 'Restricted scope with no groups or tags assigned'
			};
		}
		const countParts: string[] = [];
		if (groups.length > 0) {
			countParts.push(`${groups.length} ${groups.length === 1 ? 'group' : 'groups'}`);
		}
		if (tags.length > 0) {
			countParts.push(`${tags.length} ${tags.length === 1 ? 'tag' : 'tags'}`);
		}
		const names = [...groups.map((g) => g.name), ...tags.map((t) => t.name)];
		const titleParts = [
			...groups.map((g) => `Group: ${g.name}`),
			...tags.map((t) => `Tag: ${t.name}`)
		];
		return {
			kind: 'scoped',
			label: `Scoped · ${countParts.join(', ')}`,
			namesText: names.join(', '),
			titleText: titleParts.join(', ')
		};
	}

	function userActionItems(row: UserRecord, isSelf: boolean): ActionMenuItem[] {
		const isOwner = row.is_owner === true || row.isPrimary === true;
		const items: ActionMenuItem[] = [
			{
				id: 'change-role',
				label: 'Change role',
				disabled: isSelf || isOwner,
				title: isOwner
					? 'Primary owner account cannot be demoted, disabled, or deleted.'
					: isSelf
						? 'You cannot change your own role.'
						: `Change role for ${row.username}`,
				onclick: () => (activeModal = { kind: 'change-role', user: row })
			},
			{
				id: 'reset-password',
				label: 'Reset password',
				disabled: !isSelf && isOwner,
				title:
					!isSelf && isOwner
						? 'Primary owner password can only be reset by the primary owner.'
						: `Reset password for ${row.username}`,
				onclick: () => (activeModal = { kind: 'reset-password', user: row })
			}
		];

		if (!isSelf && row.totpEnabled === true) {
			items.push({
				id: 'reset-2fa',
				label: 'Reset 2FA',
				disabled: isOwner,
				title: isOwner
					? 'Primary owner 2FA can only be managed by the primary owner.'
					: `Reset 2FA for ${row.username}`,
				onclick: () => (activeModal = { kind: 'reset_2fa', user: row })
			});
		}

		items.push({
			id: 'revoke-sessions',
			label: 'Revoke sessions',
			disabled: !isSelf && isOwner,
			title:
				!isSelf && isOwner
					? 'Primary owner sessions cannot be revoked by another administrator.'
					: `Revoke active sessions for ${row.username}`,
			onclick: () => (activeModal = { kind: 'revoke-sessions', user: row })
		});

		if (row.status === 'active') {
			items.push({
				id: 'disable',
				label: 'Disable',
				variant: 'destructive',
				disabled: isSelf || isOwner,
				separatorBefore: true,
				title: isOwner
					? 'Primary owner account cannot be demoted, disabled, or deleted.'
					: isSelf
						? 'You cannot disable your own account.'
						: `Disable ${row.username}`,
				onclick: () => (activeModal = { kind: 'disable', user: row })
			});
		} else {
			items.push({
				id: 'enable',
				label: 'Enable',
				separatorBefore: true,
				title: `Enable ${row.username}`,
				onclick: () => (activeModal = { kind: 'enable', user: row })
			});
		}

		items.push({
			id: 'delete',
			label: 'Delete',
			variant: 'destructive',
			disabled: isSelf || isOwner,
			title: isOwner
				? 'Primary owner account cannot be demoted, disabled, or deleted.'
				: isSelf
					? 'You cannot delete your own account.'
					: `Delete ${row.username}`,
			onclick: () => (activeModal = { kind: 'delete', user: row })
		});

		return items;
	}

	const summaryMetrics = $derived([
		{ label: 'Total', value: summary.total, tone: 'text-foreground' },
		{ label: 'Active', value: summary.active, tone: 'text-emerald-600 dark:text-emerald-400' },
		{ label: 'Disabled', value: summary.disabled, tone: 'text-destructive' },
		{ label: 'Admins', value: summary.admins, tone: 'text-foreground' }
	]);

	onMount(() => {
		if (canManageUsers) {
			void loadUsersList();
		}
	});

	onDestroy(() => {
		destroyed = true;
		requestSeq++;
		requestController?.abort();
		resetSearchTimer();
	});
</script>

<svelte:head>
	<title>Users · Suar</title>
</svelte:head>

<div class="w-full space-y-4">
	{#if !canManageUsers}
		<div
			class="flex flex-col items-center gap-3 rounded-lg border border-border bg-card py-16 text-center"
			data-testid="users-access-denied"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<div class="space-y-1">
				<h1 class="text-base font-semibold text-foreground">Access denied</h1>
				<p class="text-sm text-muted-foreground">
					You do not have permission to manage workspace users.
				</p>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto('/')}>Back to Fleet</Button>
		</div>
	{:else}
		<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">Users</h1>
				<p class="mt-0.5 text-sm text-muted-foreground">
					Manage user accounts, role assignments, and active sessions.
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={loadUsersList}
					disabled={loading}
				>
					{#if loading}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-4" aria-hidden="true" />
					{/if}
					<span>Refresh</span>
				</Button>
				<Button type="button" size="sm" onclick={() => (activeModal = { kind: 'create' })}>
					<Plus class="size-4" aria-hidden="true" />
					<span>Create User</span>
				</Button>
			</div>
		</div>

		<section aria-label="User summary" class="rounded-lg border border-border bg-card px-4 py-2.5">
			<dl class="flex flex-wrap items-center gap-x-6 gap-y-2">
				{#each summaryMetrics as metric, idx (metric.label)}
					<div class="flex items-baseline gap-2 {idx > 0 ? 'sm:border-l sm:border-border sm:pl-6' : ''}">
						<dt class="text-xs font-medium text-muted-foreground">{metric.label}</dt>
						<dd class="text-base font-semibold tabular-nums {metric.tone}">{metric.value}</dd>
					</div>
				{/each}
			</dl>
		</section>

		<div class="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
			<form autocomplete="off" class="flex w-full gap-2 lg:max-w-sm" onsubmit={onSearchSubmit} role="search">
				<label class="sr-only" for="users-search">Search username</label>
				<div class="relative min-w-0 flex-1">
					<Search
						class="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground"
						aria-hidden="true"
					/>
					<input
						id="users-search"
						type="search"
						value={searchValue}
						oninput={(event) => onSearchInput(event.currentTarget.value)}
						placeholder="Search username"
						class="h-8 w-full rounded-md border border-input bg-card pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>
				<Button type="submit" size="sm" variant="outline">Search</Button>
			</form>

			<div class="flex flex-wrap items-center gap-2">
				<label class="sr-only" for="users-role-filter">Role</label>
				<Select
					id="users-role-filter"
					aria-label="Filter by role"
					options={ROLE_FILTER_OPTIONS}
					value={roleFilter}
					onchange={(val) => {
						roleFilter = val as UserRole | '';
						void loadUsersList();
					}}
				/>

				<label class="sr-only" for="users-status-filter">Status</label>
				<Select
					id="users-status-filter"
					aria-label="Filter by status"
					options={STATUS_FILTER_OPTIONS}
					value={statusFilter}
					onchange={(val) => {
						statusFilter = val as UserStatus | '';
						void loadUsersList();
					}}
				/>

				{#if hasFilters}
					<Button type="button" size="sm" variant="ghost" onclick={clearFilters}>
						Clear filters
					</Button>
				{/if}
			</div>
		</div>

		{#if statusNotice}
			<div
				role="status"
				data-testid="users-status-notice"
				class="flex items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-700 dark:text-emerald-300"
			>
				<div class="flex items-center gap-2">
					<Check class="size-4 shrink-0" aria-hidden="true" />
					<span>{statusNotice}</span>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-xs"
					aria-label="Dismiss notice"
					onclick={() => (statusNotice = null)}
				>
					<X class="size-3.5" aria-hidden="true" />
				</Button>
			</div>
		{/if}

		{#if error}
			<div
				role="alert"
				data-testid="users-error"
				class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
			>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{error}</span>
				</div>
				<Button type="button" size="sm" variant="outline" onclick={loadUsersList}>Retry</Button>
			</div>
		{/if}

		{#if loading && users.length === 0}
			<div
				role="status"
				aria-live="polite"
				aria-busy="true"
				class="rounded-lg border border-border bg-card px-4 py-12 text-center text-sm text-muted-foreground"
			>
				Loading users…
			</div>
		{:else if users.length === 0}
			<div class="rounded-lg border border-border bg-card px-6 py-12 text-center">
				{#if hasFilters}
					<p class="text-sm font-medium text-foreground">No users match these filters</p>
					<p class="mt-1 text-sm text-muted-foreground">Try widening your search or clearing filters.</p>
					<div class="mt-4">
						<Button type="button" size="sm" variant="outline" onclick={clearFilters}>
							Clear filters
						</Button>
					</div>
				{:else}
					<p class="text-sm font-medium text-foreground">No users found</p>
				{/if}
			</div>
		{:else}
			<div class="overflow-hidden rounded-lg border border-border bg-card">
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm">
						<caption class="sr-only">Workspace users</caption>
						<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
							<tr>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">User</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">Role</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">Scope</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">Status</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">2FA</th>
								<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium xl:table-cell">Sessions</th>
								<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium lg:table-cell">Last Login</th>
								<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium 2xl:table-cell">Created</th>
								<th scope="col" class="px-3 py-2.5 text-right align-middle font-medium">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each users as row (row.id)}
								{@const isSelf = row.id === currentUser?.id}
								{@const scope = scopeSummary(row)}
								{@const actionItems = userActionItems(row, isSelf)}
								<tr class="transition-colors hover:bg-muted/20" data-testid={`user-row-${row.id}`}>
									<td class="px-3 py-2.5 align-middle font-medium text-foreground whitespace-nowrap">
										<div class="flex items-center gap-2">
											<span class="font-mono text-xs sm:text-sm">{row.username}</span>
											{#if isSelf}
												<Badge variant="outline" class="text-[11px]">You</Badge>
											{/if}
										</div>
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap">
										<div class="inline-flex items-center gap-1.5">
											<Badge variant={roleBadgeVariant(row.role)} class="capitalize text-[11px]">
												{row.role}
											</Badge>
											{#if row.is_owner === true}
												<Badge
													variant="secondary"
													class="border border-primary/25 bg-primary/10 text-[11px] font-medium text-primary"
													data-testid={`user-owner-badge-${row.id}`}
													title="Primary owner account — cannot be deleted, disabled, or demoted"
												>
													Owner
												</Badge>
											{/if}
										</div>
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap" data-testid={`user-scope-${row.id}`}>
										{#if scope.kind === 'all'}
											<Badge
												variant="outline"
												class="text-[11px] text-muted-foreground"
												title={scope.titleText}
											>
												{scope.label}
											</Badge>
										{:else if scope.kind === 'none'}
											<Badge
												variant="secondary"
												class="bg-amber-500/15 text-[11px] text-amber-700 dark:text-amber-300"
												title={scope.titleText}
											>
												{scope.label}
											</Badge>
										{:else}
											<div class="flex flex-col gap-0.5">
												<Badge
													variant="secondary"
													class="bg-sky-500/15 text-[11px] tabular-nums text-sky-700 dark:text-sky-300"
													title={scope.titleText}
												>
													{scope.label}
												</Badge>
												<span
													class="max-w-[14rem] truncate text-[11px] text-muted-foreground"
													title={scope.titleText}
												>
													{scope.namesText}
												</span>
											</div>
										{/if}
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap">
										{#if row.status === 'active'}
											<Badge
												variant="secondary"
												class="bg-emerald-500/15 text-[11px] text-emerald-700 dark:text-emerald-300"
											>
												active
											</Badge>
										{:else}
											<Badge variant="destructive" class="text-[11px]">disabled</Badge>
										{/if}
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap" data-testid={`user-2fa-${row.id}`}>
										{#if row.totpEnabled}
											<Badge
												variant="secondary"
												class="bg-emerald-500/15 text-[11px] text-emerald-700 dark:text-emerald-300"
											>
												Enabled
											</Badge>
										{:else}
											<Badge variant="outline" class="text-[11px] text-muted-foreground">Off</Badge>
										{/if}
									</td>
									<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap xl:table-cell">
										{row.activeSessions}
									</td>
									<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap lg:table-cell">
										{#if row.lastLoginAt}
											<time
												datetime={row.lastLoginAt}
												title={formatUtcTime(row.lastLoginAt) ?? row.lastLoginAt}
											>
												{formatRelativeTime(row.lastLoginAt, now) ?? formatAbsoluteTime(row.lastLoginAt) ?? row.lastLoginAt}
											</time>
										{:else}
											<span>Never</span>
										{/if}
									</td>
									<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap 2xl:table-cell">
										<time
											datetime={row.createdAt}
											title={formatUtcTime(row.createdAt) ?? row.createdAt}
										>
											{formatRelativeTime(row.createdAt, now) ?? formatAbsoluteTime(row.createdAt) ?? row.createdAt}
										</time>
									</td>
									<td class="px-3 py-2.5 text-right align-middle whitespace-nowrap">
										<div class="inline-flex flex-nowrap items-center justify-end gap-1.5">
											{#if canManageUsers && row.role !== 'admin'}
												<Button
													type="button"
													variant="outline"
													size="xs"
													class="h-7 px-2.5 text-xs"
													data-testid={`user-scope-btn-${row.id}`}
													aria-label="Scope"
													title={`Manage server access scope for ${row.username}`}
													onclick={() => (scopeModalUser = row)}
												>
													Scope
												</Button>
											{/if}
											<ActionMenu
												label={`Actions for ${row.username}`}
												triggerTestId={`user-actions-btn-${row.id}`}
												items={actionItems}
											/>
										</div>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
	{/if}
</div>

<UserModals
	modal={activeModal}
	onClose={() => (activeModal = null)}
	onSuccess={handleModalSuccess}
/>

<UserScopeModal
	user={scopeModalUser}
	onClose={() => (scopeModalUser = null)}
	onSuccess={handleModalSuccess}
/>
