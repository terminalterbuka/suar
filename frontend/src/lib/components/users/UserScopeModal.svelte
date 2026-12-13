<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertCircle, Folder, Loader2, Shield, Tag as TagIcon, X } from '@lucide/svelte';
	import { ApiError, listGroups, listTags, type Group, type Tag } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { formatUserApiError, updateUserScope } from '$lib/users/client';
	import type { AccessScope, UpdateUserScopeInput, UserRecord } from '$lib/users/types';

	let {
		user,
		onClose,
		onSuccess
	}: {
		user: UserRecord | null;
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	} = $props();

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let loadingOptions = $state(false);
	let loadError = $state<string | null>(null);
	let optionsLoaded = $state(false);
	let availableGroups = $state<Group[]>([]);
	let availableTags = $state<Tag[]>([]);

	let accessScope = $state<AccessScope>('all');
	let selectedGroupIds = $state<number[]>([]);
	let selectedTagIds = $state<number[]>([]);

	let prevUser: UserRecord | null = null;
	let loadSeq = 0;
	let loadController: AbortController | null = null;
	let destroyed = false;

	function toggleId(list: number[], id: number): number[] {
		return list.includes(id) ? list.filter((item) => item !== id) : [...list, id];
	}

	async function loadScopeOptions(): Promise<void> {
		const seq = ++loadSeq;
		loadController?.abort();
		const controller = new AbortController();
		loadController = controller;
		loadingOptions = true;
		loadError = null;

		try {
			const [groups, tags] = await Promise.all([
				listGroups(undefined, { signal: controller.signal }),
				listTags(undefined, { signal: controller.signal })
			]);
			if (seq !== loadSeq || destroyed) return;
			availableGroups = groups;
			availableTags = tags;
			optionsLoaded = true;
		} catch (err) {
			if (seq !== loadSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			loadError = formatUserApiError(err, 'Failed to load server groups and tags.');
		} finally {
			if (seq === loadSeq && !destroyed) {
				loadingOptions = false;
			}
		}
	}

	function selectScope(next: AccessScope): void {
		accessScope = next;
		if (next === 'restricted' && !optionsLoaded && !loadingOptions) {
			void loadScopeOptions();
		}
	}

	$effect(() => {
		const current = user;
		if (current === prevUser) return;
		prevUser = current;
		loadController?.abort();
		loadSeq++;
		errorMsg = null;
		loadError = null;
		busy = false;
		loadingOptions = false;
		optionsLoaded = false;
		availableGroups = [];
		availableTags = [];

		if (!current) {
			accessScope = 'all';
			selectedGroupIds = [];
			selectedTagIds = [];
			return;
		}

		accessScope = current.accessScope === 'restricted' ? 'restricted' : 'all';
		selectedGroupIds = (current.allowedGroups ?? []).map((g) => g.id);
		selectedTagIds = (current.allowedTags ?? []).map((t) => t.id);

		if (accessScope === 'restricted') {
			void loadScopeOptions();
		}
	});

	onDestroy(() => {
		destroyed = true;
		loadSeq++;
		loadController?.abort();
	});

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!user || busy) return;
		if (accessScope === 'restricted' && (loadingOptions || loadError !== null)) return;

		errorMsg = null;
		busy = true;

		const targetUser = user;
		const payload: UpdateUserScopeInput =
			accessScope === 'all'
				? { accessScope: 'all', groupIds: [], tagIds: [] }
				: {
						accessScope: 'restricted',
						groupIds: selectedGroupIds,
						tagIds: selectedTagIds
					};

		try {
			const updated = await updateUserScope(targetUser.id, payload);
			const effectiveScope = updated.accessScope ?? payload.accessScope;
			const username = updated.username ?? targetUser.username;
			const summaryLabel =
				effectiveScope === 'restricted' ? 'restricted server scope' : 'all servers';
			await onSuccess(`Updated access scope for "${username}" to ${summaryLabel}.`);
		} catch (err) {
			errorMsg = formatUserApiError(err, 'Unable to update user access scope.');
		} finally {
			busy = false;
		}
	}
</script>

<svelte:window
	onkeydown={(event) => {
		if (user && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if user}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="user-scope-modal-title"
		data-testid="user-scope-modal"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-lg gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div class="space-y-0.5">
					<div class="flex items-center gap-2">
						<Shield class="size-4 text-muted-foreground" aria-hidden="true" />
						<Card.Title id="user-scope-modal-title" class="text-base">
							Server access scope
						</Card.Title>
					</div>
					<Card.Description class="flex items-center gap-2 text-xs">
						<span class="font-mono text-foreground">{user.username}</span>
						<Badge variant="outline" class="text-[11px] capitalize">{user.role}</Badge>
					</Card.Description>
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
				<Card.Content class="space-y-4 px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="user-scope-modal-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					<fieldset class="space-y-2">
						<legend class="text-xs font-medium text-foreground">Access mode</legend>
						<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
							<label
								class="flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2.5 text-xs transition-colors {accessScope ===
								'all'
									? 'border-primary bg-primary/5 text-foreground'
									: 'border-border bg-background text-muted-foreground hover:bg-muted/40'}"
							>
								<input
									type="radio"
									name="user-access-scope"
									value="all"
									checked={accessScope === 'all'}
									onchange={() => selectScope('all')}
									disabled={busy}
									class="mt-0.5 size-3.5 accent-primary"
								/>
								<span class="space-y-0.5">
									<span class="block font-medium text-foreground">All Servers</span>
									<span class="block text-[11px] text-muted-foreground">
										Unrestricted access across all servers permitted by role.
									</span>
								</span>
							</label>

							<label
								class="flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2.5 text-xs transition-colors {accessScope ===
								'restricted'
									? 'border-primary bg-primary/5 text-foreground'
									: 'border-border bg-background text-muted-foreground hover:bg-muted/40'}"
							>
								<input
									type="radio"
									name="user-access-scope"
									value="restricted"
									checked={accessScope === 'restricted'}
									onchange={() => selectScope('restricted')}
									disabled={busy}
									class="mt-0.5 size-3.5 accent-primary"
								/>
								<span class="space-y-0.5">
									<span class="block font-medium text-foreground">
										Restricted to Groups &amp; Tags
									</span>
									<span class="block text-[11px] text-muted-foreground">
										Grant access only to servers matching selected groups or tags.
									</span>
								</span>
							</label>
						</div>
					</fieldset>

					{#if accessScope === 'restricted'}
						{#if loadingOptions}
							<div
								role="status"
								aria-live="polite"
								aria-busy="true"
								data-testid="user-scope-loading"
								class="flex items-center gap-2 rounded-md border border-border bg-muted/30 px-3 py-4 text-xs text-muted-foreground"
							>
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading server groups and tags…</span>
							</div>
						{:else if loadError}
							<div
								role="alert"
								data-testid="user-scope-load-error"
								class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs text-destructive"
							>
								<div class="flex items-center gap-2">
									<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
									<span>{loadError}</span>
								</div>
								<Button type="button" variant="outline" size="xs" onclick={loadScopeOptions}>
									Retry
								</Button>
							</div>
						{:else}
							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
								<fieldset class="rounded-md border border-border bg-muted/20 p-3">
									<div class="mb-2 flex items-center justify-between gap-2">
										<legend class="flex items-center gap-1.5 text-xs font-semibold text-foreground">
											<Folder class="size-3.5 text-muted-foreground" aria-hidden="true" />
											<span>Server Groups</span>
										</legend>
										<Badge
											variant="secondary"
											class="text-[11px] tabular-nums"
											data-testid="scope-groups-count"
										>
											{selectedGroupIds.length} selected
										</Badge>
									</div>
									{#if availableGroups.length === 0}
										<p class="py-1 text-xs text-muted-foreground">No server groups defined.</p>
									{:else}
										<div class="max-h-44 space-y-1 overflow-y-auto pr-1">
											{#each availableGroups as group (group.id)}
												<label
													class="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs text-foreground transition-colors hover:bg-muted/60"
												>
													<input
														type="checkbox"
														checked={selectedGroupIds.includes(group.id)}
														onchange={() =>
															(selectedGroupIds = toggleId(selectedGroupIds, group.id))}
														disabled={busy}
														class="size-3.5 rounded border-input accent-primary"
													/>
													<span class="truncate">{group.name}</span>
												</label>
											{/each}
										</div>
									{/if}
								</fieldset>

								<fieldset class="rounded-md border border-border bg-muted/20 p-3">
									<div class="mb-2 flex items-center justify-between gap-2">
										<legend class="flex items-center gap-1.5 text-xs font-semibold text-foreground">
											<TagIcon class="size-3.5 text-muted-foreground" aria-hidden="true" />
											<span>Server Tags</span>
										</legend>
										<Badge
											variant="secondary"
											class="text-[11px] tabular-nums"
											data-testid="scope-tags-count"
										>
											{selectedTagIds.length} selected
										</Badge>
									</div>
									{#if availableTags.length === 0}
										<p class="py-1 text-xs text-muted-foreground">No server tags defined.</p>
									{:else}
										<div class="max-h-44 space-y-1 overflow-y-auto pr-1">
											{#each availableTags as tag (tag.id)}
												<label
													class="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs text-foreground transition-colors hover:bg-muted/60"
												>
													<input
														type="checkbox"
														checked={selectedTagIds.includes(tag.id)}
														onchange={() => (selectedTagIds = toggleId(selectedTagIds, tag.id))}
														disabled={busy}
														class="size-3.5 rounded border-input accent-primary"
													/>
													<span class="truncate">{tag.name}</span>
												</label>
											{/each}
										</div>
									{/if}
								</fieldset>
							</div>

							{#if selectedGroupIds.length === 0 && selectedTagIds.length === 0}
								<p class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
									No groups or tags selected — this user will have no access to any servers.
								</p>
							{/if}
						{/if}
					{/if}

					<p class="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
						Saving scope changes immediately disconnects active Terminal and Log streams for this user.
					</p>
				</Card.Content>

				<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					<Button
						type="submit"
						size="sm"
						disabled={busy || (accessScope === 'restricted' && (loadingOptions || loadError !== null))}
					>
						{#if busy}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						{/if}
						<span>Save scope</span>
					</Button>
				</Card.Footer>
			</form>
		</Card.Root>
	</div>
{/if}
