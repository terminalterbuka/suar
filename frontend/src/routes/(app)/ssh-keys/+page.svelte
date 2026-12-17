<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		Check,
		Copy,
		Eye,
		KeyRound,
		Loader2,
		Lock,
		Plus,
		RefreshCw,
		Search,
		ShieldAlert,
		X
	} from '@lucide/svelte';
	import { ApiError, type CurrentUserWithPermissions } from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import SSHKeyDetailModal from '$lib/components/ssh-keys/SSHKeyDetailModal.svelte';
	import SSHKeyModal, { type SSHKeyModalState } from '$lib/components/ssh-keys/SSHKeyModal.svelte';
	import SSHKeyRotateModal from '$lib/components/ssh-keys/SSHKeyRotateModal.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { formatAbsoluteTime, formatRelativeTime, formatUtcTime } from '$lib/fleet/format';
	import {
		deleteSSHKey,
		formatSSHKeyApiError,
		formatSSHKeyType,
		listSSHKeys
	} from '$lib/ssh-keys/client';
	import type { SSHKey } from '$lib/ssh-keys/types';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canReadKeys = $derived(hasPermission(currentUser, 'ssh_keys.read'));
	const canManageKeys = $derived(hasPermission(currentUser, 'ssh_keys.manage'));

	let keys = $state<SSHKey[]>([]);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);
	let searchQuery = $state('');
	let now = $state(new Date());

	let activeModal = $state<SSHKeyModalState | null>(null);
	let rotateTarget = $state<SSHKey | null>(null);
	let detailTarget = $state<SSHKey | null>(null);
	let deleteTarget = $state<SSHKey | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let copiedKeyId = $state<number | null>(null);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	let requestSeq = 0;
	let requestController: AbortController | null = null;
	let destroyed = false;

	const filteredKeys = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		if (!q) return keys;
		return keys.filter(
			(k) =>
				k.name.toLowerCase().includes(q) ||
				(k.description ?? '').toLowerCase().includes(q) ||
				k.fingerprintSha256.toLowerCase().includes(q)
		);
	});

	function sshKeyActionItems(row: SSHKey): ActionMenuItem[] {
		if (!canManageKeys) return [];
		return [
			{
				id: 'view',
				label: 'View',
				title: `View ${row.name}`,
				onclick: () => (detailTarget = row)
			},
			{
				id: 'edit',
				label: 'Edit',
				title: `Edit ${row.name}`,
				onclick: () => (activeModal = { kind: 'edit', key: row })
			},
			{
				id: 'rotate',
				label: 'Rotate',
				title: `Rotate ${row.name}`,
				onclick: () => (rotateTarget = row)
			},
			{
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				title:
					row.attachedServerCount > 0
						? `Attached to ${row.attachedServerCount} server(s). Detach before deleting.`
						: `Delete ${row.name}`,
				onclick: () => openDeleteConfirm(row)
			}
		];
	}

	const summaryMetrics = $derived([
		{
			label: 'Total Keys',
			value: keys.length,
			tone: 'text-foreground'
		},
		{
			label: 'Attached Servers',
			value: keys.reduce((sum, item) => sum + item.attachedServerCount, 0),
			tone: 'text-foreground'
		},
		{
			label: 'Ed25519 Keys',
			value: keys.filter((item) => item.keyType.toLowerCase().includes('ed25519')).length,
			tone: 'text-emerald-600 dark:text-emerald-400'
		},
		{
			label: 'Passphrase Protected',
			value: keys.filter((item) => item.hasPassphrase).length,
			tone: 'text-foreground'
		}
	]);

	function resetCopyTimer() {
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	async function loadKeys(): Promise<void> {
		if (!canReadKeys || destroyed) return;
		const seq = ++requestSeq;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		loading = true;
		error = null;

		try {
			const res = await listSSHKeys(undefined, { signal: controller.signal });
			if (seq !== requestSeq || destroyed) return;
			keys = res;
			now = new Date();
		} catch (err) {
			if (seq !== requestSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = formatSSHKeyApiError(err, 'Failed to load SSH keys.');
		} finally {
			if (seq === requestSeq && !destroyed) {
				loading = false;
			}
		}
	}

	async function copyPublicKey(item: SSHKey) {
		if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
		try {
			await navigator.clipboard.writeText(item.publicKey);
			copiedKeyId = item.id;
			resetCopyTimer();
			copyTimer = setTimeout(() => {
				copiedKeyId = null;
				copyTimer = null;
			}, 2000);
		} catch {
			// Ignore clipboard permission denials in restricted contexts.
		}
	}

	async function handleKeySaved(saved: SSHKey, action: 'created' | 'generated' | 'updated') {
		if (action === 'generated') {
			statusNotice = `Generated Ed25519 key "${saved.name}".`;
		} else if (action === 'created') {
			statusNotice = `Imported SSH key "${saved.name}".`;
		} else {
			statusNotice = `Updated SSH key "${saved.name}".`;
		}
		await loadKeys();
	}

	async function handleKeyRotated(updated: SSHKey) {
		statusNotice = `Rotated SSH key "${updated.name}".`;
		await loadKeys();
	}

	function openDeleteConfirm(item: SSHKey) {
		deleteTarget = item;
		deleteError = null;
		deleteBusy = false;
	}

	async function confirmDelete() {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		const target = deleteTarget;
		try {
			await deleteSSHKey(target.id);
			deleteTarget = null;
			statusNotice = `Deleted SSH key "${target.name}".`;
			await loadKeys();
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			deleteError = formatSSHKeyApiError(err, 'Failed to delete SSH key.');
		} finally {
			deleteBusy = false;
		}
	}

	onMount(() => {
		if (canReadKeys) {
			void loadKeys();
		}
	});

	onDestroy(() => {
		destroyed = true;
		requestSeq++;
		requestController?.abort();
		resetCopyTimer();
	});
</script>

<svelte:head>
	<title>SSH Keys · Suar</title>
</svelte:head>

<div class="w-full space-y-4">
	{#if !canReadKeys}
		<div
			class="flex flex-col items-center gap-3 rounded-lg border border-border bg-card py-16 text-center"
			data-testid="ssh-keys-access-denied"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<div class="space-y-1">
				<h1 class="text-base font-semibold text-foreground">Access denied</h1>
				<p class="text-sm text-muted-foreground">
					You do not have permission to view the SSH key vault.
				</p>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto('/')}>Back to Fleet</Button>
		</div>
	{:else}
		<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">SSH Keys</h1>
				<p class="mt-0.5 text-sm text-muted-foreground">
					Centralized SSH key vault for generating, importing, and rotating server credentials.
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={loadKeys}
					disabled={loading}
				>
					{#if loading}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-4" aria-hidden="true" />
					{/if}
					<span>Refresh</span>
				</Button>
				{#if canManageKeys}
					<Button type="button" size="sm" onclick={() => (activeModal = { kind: 'create' })}>
						<Plus class="size-4" aria-hidden="true" />
						<span>Add SSH Key</span>
					</Button>
				{/if}
			</div>
		</div>

		<section
			aria-label="SSH key summary"
			class="rounded-lg border border-border bg-card px-4 py-2.5"
		>
			<dl class="flex flex-wrap items-center gap-x-6 gap-y-2">
				{#each summaryMetrics as metric, idx (metric.label)}
					<div class="flex items-baseline gap-2 {idx > 0 ? 'sm:border-l sm:border-border sm:pl-6' : ''}">
						<dt class="text-xs font-medium text-muted-foreground">{metric.label}</dt>
						<dd class="text-base font-semibold tabular-nums {metric.tone}">{metric.value}</dd>
					</div>
				{/each}
			</dl>
		</section>

		<div class="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
			<div class="relative w-full sm:max-w-sm">
				<label class="sr-only" for="ssh-keys-search">Search SSH keys</label>
				<Search
					class="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground"
					aria-hidden="true"
				/>
				<input
					id="ssh-keys-search"
					type="search"
					bind:value={searchQuery}
					placeholder="Filter by name, description, or SHA-256 fingerprint"
					class="h-8 w-full rounded-md border border-input bg-card pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				/>
			</div>
			<div class="flex items-center gap-2 text-xs tabular-nums text-muted-foreground">
				{#if searchQuery.trim()}
					<span>{filteredKeys.length} of {keys.length} keys</span>
					<Button type="button" size="xs" variant="ghost" onclick={() => (searchQuery = '')}>
						Clear
					</Button>
				{:else}
					<span>{keys.length} key{keys.length === 1 ? '' : 's'}</span>
				{/if}
			</div>
		</div>

		{#if statusNotice}
			<div
				role="status"
				data-testid="ssh-keys-status-notice"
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
				data-testid="ssh-keys-error"
				class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
			>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{error}</span>
				</div>
				<Button type="button" size="sm" variant="outline" onclick={loadKeys}>Retry</Button>
			</div>
		{/if}

		{#if loading && keys.length === 0}
			<div
				role="status"
				aria-live="polite"
				aria-busy="true"
				class="rounded-lg border border-border bg-card px-4 py-12 text-center text-sm text-muted-foreground"
			>
				Loading SSH keys…
			</div>
		{:else if keys.length === 0}
			<div class="flex flex-col items-center justify-center rounded-lg border border-border bg-card px-6 py-12 text-center">
				<div class="mb-3 rounded-full bg-muted p-3 text-muted-foreground">
					<KeyRound class="size-5" aria-hidden="true" />
				</div>
				<p class="text-sm font-medium text-foreground">No SSH keys in the vault</p>
				{#if currentUser?.accessScope === 'restricted'}
					<p class="mt-1 max-w-md text-xs text-muted-foreground">
						SSH keys accessible to your restricted server scope will appear here once assigned.
					</p>
				{:else if !canManageKeys}
					<p class="mt-1 max-w-md text-xs text-muted-foreground">
						Shared SSH keys registered by an administrator will appear here.
					</p>
				{:else}
					<p class="mt-1 max-w-md text-xs text-muted-foreground">
						Generate an Ed25519 key pair or import an existing private key to reuse across servers.
					</p>
				{/if}
				{#if canManageKeys}
					<div class="mt-4">
						<Button type="button" size="sm" onclick={() => (activeModal = { kind: 'create' })}>
							<Plus class="size-4" aria-hidden="true" />
							<span>Add SSH Key</span>
						</Button>
					</div>
				{/if}
			</div>
		{:else if filteredKeys.length === 0}
			<div class="rounded-lg border border-border bg-card px-6 py-12 text-center">
				<p class="text-sm font-medium text-foreground">
					No SSH keys match "{searchQuery.trim()}"
				</p>
				<p class="mt-1 text-xs text-muted-foreground">
					Try searching by key name, description, or SHA-256 fingerprint.
				</p>
				<div class="mt-4">
					<Button type="button" size="sm" variant="outline" onclick={() => (searchQuery = '')}>
						Clear search
					</Button>
				</div>
			</div>
		{:else}
			<div class="overflow-hidden rounded-lg border border-border bg-card">
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm">
						<caption class="sr-only">Central SSH Key Vault</caption>
						<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
							<tr>
								<th scope="col" class="px-4 py-2.5 align-middle font-medium">Name &amp; Description</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">Type</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">Fingerprint</th>
								<th scope="col" class="px-3 py-2.5 align-middle font-medium">Servers</th>
								<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium md:table-cell">Updated</th>
								<th scope="col" class="px-4 py-2.5 text-right align-middle font-medium">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each filteredKeys as row (row.id)}
								{@const isCopied = copiedKeyId === row.id}
								<tr class="transition-colors hover:bg-muted/20" data-testid={`ssh-key-row-${row.id}`}>
									<td class="px-4 py-2.5 align-middle">
										<div class="min-w-0">
											<button
												type="button"
												onclick={() => (detailTarget = row)}
												class="text-left font-medium text-foreground hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
											>
												{row.name}
											</button>
											{#if row.description}
												<p class="mt-0.5 max-w-xs truncate text-xs text-muted-foreground">
													{row.description}
												</p>
											{/if}
										</div>
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap">
										<Badge variant="secondary" class="text-[11px] font-medium uppercase">
											{formatSSHKeyType(row.keyType)}
										</Badge>
									</td>
									<td class="px-3 py-2.5 align-middle">
										<span
											class="inline-block max-w-[16rem] truncate font-mono text-xs text-muted-foreground"
											title={row.fingerprintSha256}
										>
											{row.fingerprintSha256}
										</span>
									</td>
									<td class="px-3 py-2.5 align-middle whitespace-nowrap">
										<div class="inline-flex items-center gap-2">
											<span class="text-xs font-medium tabular-nums text-foreground">
												{row.attachedServerCount}
											</span>
											{#if row.hasPassphrase}
												<span
													class="inline-flex items-center gap-1 rounded border border-border bg-muted/40 px-1.5 py-0.5 text-[10px] text-muted-foreground"
													title="Passphrase protected"
													aria-label="Passphrase protected"
												>
													<Lock class="size-2.5" aria-hidden="true" />
													<span>Encrypted</span>
												</span>
											{/if}
										</div>
									</td>
									<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap md:table-cell">
										<time
											datetime={row.updatedAt}
											title={formatUtcTime(row.updatedAt) ?? row.updatedAt}
										>
											{formatRelativeTime(row.updatedAt, now) ?? formatAbsoluteTime(row.updatedAt) ?? row.updatedAt}
										</time>
									</td>
									<td class="px-4 py-2.5 text-right align-middle whitespace-nowrap">
										<div class="inline-flex flex-nowrap items-center justify-end gap-1.5">
											<Button
												type="button"
												variant="outline"
												size="xs"
												class="h-7 px-2.5 text-xs"
												onclick={() => copyPublicKey(row)}
												aria-label={`Copy Public Key for ${row.name}`}
											>
												{#if isCopied}
													<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
													<span>Copied!</span>
												{:else}
													<Copy class="size-3.5" aria-hidden="true" />
													<span>Copy Public Key</span>
												{/if}
											</Button>
											{#if canManageKeys}
												<ActionMenu
													label={`More actions for ${row.name}`}
													triggerTestId={`ssh-key-actions-btn-${row.id}`}
													items={sshKeyActionItems(row)}
												/>
											{:else}
												<Button
													type="button"
													variant="outline"
													size="xs"
													class="h-7 px-2 text-xs"
													onclick={() => (detailTarget = row)}
													aria-label={`View ${row.name}`}
												>
													<Eye class="size-3.5" aria-hidden="true" />
													<span>View</span>
												</Button>
											{/if}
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

<SSHKeyModal
	modal={activeModal}
	onClose={() => (activeModal = null)}
	onSaved={handleKeySaved}
/>

<SSHKeyRotateModal
	sshKey={rotateTarget}
	onClose={() => (rotateTarget = null)}
	onRotated={handleKeyRotated}
/>

<SSHKeyDetailModal
	sshKey={detailTarget}
	onClose={() => (detailTarget = null)}
/>

{#if deleteTarget}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="ssh-key-delete-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-md gap-0 border-destructive/30 py-0 shadow-lg">
			<Card.Header class="border-b border-border px-5 py-4">
				<Card.Title id="ssh-key-delete-title" class="text-base text-destructive">
					Delete SSH Key
				</Card.Title>
				<Card.Description class="mt-0.5 text-xs">
					Are you sure you want to delete
					<span class="font-semibold text-foreground">{deleteTarget.name}</span>?
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-3 px-5 py-4">
				{#if deleteTarget.attachedServerCount > 0}
					<div
						class="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
					>
						<AlertTriangle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
						<span>
							This key is currently attached to
							<span class="font-semibold tabular-nums">{deleteTarget.attachedServerCount}</span>
							server{deleteTarget.attachedServerCount === 1 ? '' : 's'}. Reassign those servers before deleting it.
						</span>
					</div>
				{/if}

				{#if deleteError}
					<div
						role="alert"
						data-testid="ssh-key-delete-error"
						class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{deleteError}</span>
					</div>
				{/if}

				<p class="text-xs text-muted-foreground">
					This permanently removes the encrypted private key and public key metadata from the vault.
				</p>
			</Card.Content>
			<Card.Footer class="flex items-center justify-end gap-2 border-t border-border px-5 py-3">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={() => {
						deleteTarget = null;
						deleteError = null;
					}}
					disabled={deleteBusy}
				>
					Cancel
				</Button>
				<Button
					type="button"
					variant="destructive"
					size="sm"
					onclick={confirmDelete}
					disabled={deleteBusy}
				>
					{#if deleteBusy}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						<span>Deleting…</span>
					{:else}
						<span>Confirm Delete</span>
					{/if}
				</Button>
			</Card.Footer>
		</Card.Root>
	</div>
{/if}
