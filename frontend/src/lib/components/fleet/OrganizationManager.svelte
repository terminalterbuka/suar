<script lang="ts">
	import { AlertCircle, Folder, Pencil, Plus, Tag as TagIcon, Trash2, X } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import WatchlistEditor from '$lib/components/watchlist/WatchlistEditor.svelte';
	import { page } from '$app/state';
	import { hasPermission } from '$lib/auth/permissions';
	import AlertSnoozeModal from '$lib/components/alerts/AlertSnoozeModal.svelte';
	import { createAlertSnooze } from '$lib/api/snooze';
	import {
		getGroupWatchlist,
		putGroupWatchlist,
		type WatchlistItemInput
	} from '$lib/api/watchlist';
	import * as Card from '$lib/components/ui/card';
	import {
		ApiError,
		createGroup,
		createTag,
		deleteGroup,
		deleteTag,
		updateGroup,
		updateTag,
		type Group,
		type Tag
	} from '$lib/api/client';

	let {
		open,
		groups,
		tags,
		onClose,
		onChanged
	}: {
		open: boolean;
		groups: Group[];
		tags: Tag[];
		onClose: () => void;
		onChanged: () => Promise<void> | void;
	} = $props();

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let newGroupName = $state('');
	let newGroupDescription = $state('');
	let editingGroupId = $state<number | null>(null);
	let editGroupName = $state('');
	let editGroupDescription = $state('');
	let watchlistGroup = $state<Group | null>(null);
	let watchlistItems = $state<WatchlistItemInput[]>([]);
	let watchlistSaving = $state(false);
	let watchlistError = $state<string | null>(null);
	const canManageAlerts = $derived(hasPermission(page.data?.user, 'alerts.manage'));
	let snoozeGroup = $state<Group | null>(null);
	let snoozeBusy = $state(false);

	async function handleGroupSnoozeSubmit(payload: {
		scopeType: 'server' | 'group';
		targetId: number;
		durationMinutes: number | null;
		reason: string;
	}) {
		snoozeBusy = true;
		errorMsg = null;
		try {
			await createAlertSnooze(payload);
			snoozeGroup = null;
		} catch (err) {
			errorMsg = err instanceof Error ? err.message : 'Unable to snooze group alerts.';
		} finally {
			snoozeBusy = false;
		}
	}

	async function openGroupWatchlist(group: Group) {
		watchlistGroup = group;
		watchlistItems = [];
		watchlistError = null;
		try {
			const res = await getGroupWatchlist(group.id);
			watchlistItems = res.items.map((it) => ({
				runtime: it.runtime,
				unitName: it.unitName,
				displayName: it.displayName,
				enabled: it.enabled
			}));
		} catch (err) {
			watchlistError = err instanceof Error ? err.message : 'Unable to load group watchlist.';
		}
	}

	async function saveGroupWatchlist(payload: { items: WatchlistItemInput[] }) {
		if (!watchlistGroup) return;
		watchlistSaving = true;
		watchlistError = null;
		try {
			const res = await putGroupWatchlist(watchlistGroup.id, { items: payload.items });
			watchlistItems = res.items.map((it) => ({
				runtime: it.runtime,
				unitName: it.unitName,
				displayName: it.displayName,
				enabled: it.enabled
			}));
			watchlistGroup = null;
		} catch (err) {
			watchlistError = err instanceof Error ? err.message : 'Unable to save group watchlist.';
		} finally {
			watchlistSaving = false;
		}
	}
	let confirmDeleteGroupId = $state<number | null>(null);

	let newTagName = $state('');
	let editingTagId = $state<number | null>(null);
	let editTagName = $state('');
	let confirmDeleteTagId = $state<number | null>(null);

	let wasOpen = false;
	$effect(() => {
		if (open && !wasOpen) {
			errorMsg = null;
			newGroupName = '';
			newGroupDescription = '';
			newTagName = '';
			editingGroupId = null;
			confirmDeleteGroupId = null;
			editingTagId = null;
			confirmDeleteTagId = null;
		}
		wasOpen = open;
	});

	async function runMutation(action: () => Promise<void>, fallbackMessage: string) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			await action();
			await onChanged();
		} catch (e) {
			errorMsg = e instanceof ApiError ? e.message : fallbackMessage;
		} finally {
			busy = false;
		}
	}

	async function handleCreateGroup(event: SubmitEvent) {
		event.preventDefault();
		const name = newGroupName.trim();
		if (!name) {
			errorMsg = 'Group name is required.';
			return;
		}
		const desc = newGroupDescription.trim();
		await runMutation(async () => {
			await createGroup(desc ? { name, description: desc } : { name });
			newGroupName = '';
			newGroupDescription = '';
		}, 'Failed to create group.');
	}

	function startEditGroup(group: Group) {
		editingGroupId = group.id;
		editGroupName = group.name;
		editGroupDescription = group.description ?? '';
		confirmDeleteGroupId = null;
		errorMsg = null;
	}

	async function handleSaveGroup(event: SubmitEvent, id: number) {
		event.preventDefault();
		const name = editGroupName.trim();
		if (!name) {
			errorMsg = 'Group name is required.';
			return;
		}
		await runMutation(async () => {
			await updateGroup(id, { name, description: editGroupDescription.trim() });
			editingGroupId = null;
		}, 'Failed to update group.');
	}

	function handleDeleteGroup(id: number) {
		return runMutation(async () => {
			await deleteGroup(id);
			confirmDeleteGroupId = null;
			if (editingGroupId === id) editingGroupId = null;
		}, 'Failed to delete group.');
	}

	async function handleCreateTag(event: SubmitEvent) {
		event.preventDefault();
		const name = newTagName.trim();
		if (!name) {
			errorMsg = 'Tag name is required.';
			return;
		}
		await runMutation(async () => {
			await createTag({ name });
			newTagName = '';
		}, 'Failed to create tag.');
	}

	function startEditTag(tag: Tag) {
		editingTagId = tag.id;
		editTagName = tag.name;
		confirmDeleteTagId = null;
		errorMsg = null;
	}

	async function handleSaveTag(event: SubmitEvent, id: number) {
		event.preventDefault();
		const name = editTagName.trim();
		if (!name) {
			errorMsg = 'Tag name is required.';
			return;
		}
		await runMutation(async () => {
			await updateTag(id, { name });
			editingTagId = null;
		}, 'Failed to update tag.');
	}

	function handleDeleteTag(id: number) {
		return runMutation(async () => {
			await deleteTag(id);
			confirmDeleteTagId = null;
			if (editingTagId === id) editingTagId = null;
		}, 'Failed to delete tag.');
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:window
	onkeydown={(event) => {
		if (open && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if open}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="org-manager-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
	>
		<Card.Root class="flex max-h-[85vh] w-full max-w-3xl flex-col shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b pb-4">
				<div>
					<Card.Title id="org-manager-title">Groups &amp; tags</Card.Title>
					<Card.Description>Organize fleet inventory with groups and lightweight tags.</Card.Description>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="sm"
					onclick={onClose}
					disabled={busy}
					aria-label="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			<Card.Content class="flex-1 space-y-4 overflow-y-auto pt-4">
				{#if errorMsg}
					<div
						role="alert"
						class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{errorMsg}</span>
					</div>
				{/if}

				<div class="grid grid-cols-1 gap-6 md:grid-cols-2">
					<!-- Groups -->
					<section aria-labelledby="org-groups-heading" class="space-y-3">
						<div class="flex items-center gap-1.5">
							<Folder class="size-4 text-muted-foreground" aria-hidden="true" />
							<h3 id="org-groups-heading" class="text-sm font-semibold">Groups</h3>
						</div>

						<form onsubmit={handleCreateGroup} class="space-y-2 rounded-md border bg-muted/20 p-2.5">
							<input
								type="text"
								aria-label="New group name"
								placeholder="Group name"
								maxlength={64}
								bind:value={newGroupName}
								disabled={busy}
								class={inputClass}
							/>
							<div class="flex gap-2">
								<input
									type="text"
									aria-label="New group description"
									placeholder="Description (optional)"
									maxlength={255}
									bind:value={newGroupDescription}
									disabled={busy}
									class={inputClass}
								/>
								<Button type="submit" size="sm" disabled={busy}>
									<Plus class="size-3.5" aria-hidden="true" />
									Add group
								</Button>
							</div>
						</form>

						{#if groups.length === 0}
							<p class="py-3 text-xs text-muted-foreground">No groups created yet.</p>
						{:else}
							<ul class="divide-y rounded-md border">
								{#each groups as group (group.id)}
									<li class="p-2.5 text-xs">
										{#if editingGroupId === group.id}
											<form onsubmit={(e) => handleSaveGroup(e, group.id)} class="space-y-2">
												<input
													type="text"
													aria-label="Edit group name"
													maxlength={64}
													bind:value={editGroupName}
													disabled={busy}
													class={inputClass}
												/>
												<input
													type="text"
													aria-label="Edit group description"
													placeholder="Description (optional)"
													maxlength={255}
													bind:value={editGroupDescription}
													disabled={busy}
													class={inputClass}
												/>
												<div class="flex items-center justify-end gap-1.5">
													<Button
														type="button"
														variant="ghost"
														size="sm"
														onclick={() => (editingGroupId = null)}
														disabled={busy}
													>
														Cancel
													</Button>
													<Button type="submit" size="sm" disabled={busy}>Save</Button>
												</div>
											</form>
										{:else if confirmDeleteGroupId === group.id}
											<div class="flex items-center justify-between gap-2">
												<span class="text-destructive">Delete <strong class="font-medium">{group.name}</strong>?</span>
												<div class="flex items-center gap-1.5">
													<Button
														type="button"
														variant="ghost"
														size="sm"
														onclick={() => (confirmDeleteGroupId = null)}
														disabled={busy}
													>
														Cancel
													</Button>
													<Button
														type="button"
														variant="destructive"
														size="sm"
														onclick={() => handleDeleteGroup(group.id)}
														disabled={busy}
													>
														Confirm
													</Button>
												</div>
											</div>
										{:else}
											<div class="flex items-start justify-between gap-2">
												<div class="min-w-0">
													<div class="truncate font-medium text-foreground">{group.name}</div>
													{#if group.description}
														<div class="truncate text-[11px] text-muted-foreground">{group.description}</div>
													{/if}
												</div>
												<div class="flex shrink-0 items-center gap-1">
													{#if canManageAlerts}
														<Button
															type="button"
															variant="outline"
															size="sm"
															data-testid={`group-snooze-btn-${group.id}`}
															onclick={() => (snoozeGroup = group)}
															disabled={busy}
														>
															Snooze
														</Button>
													{/if}
													<Button
														type="button"
														variant="outline"
														size="sm"
														data-testid={`group-watchlist-btn-${group.id}`}
														onclick={() => void openGroupWatchlist(group)}
														disabled={busy}
													>
														Watchlist
													</Button>
													<Button
														type="button"
														variant="ghost"
														size="sm"
														aria-label="Edit group {group.name}"
														onclick={() => startEditGroup(group)}
														disabled={busy}
													>
														<Pencil class="size-3.5" aria-hidden="true" />
													</Button>
													<Button
														type="button"
														variant="ghost"
														size="sm"
														aria-label="Delete group {group.name}"
														onclick={() => {
															confirmDeleteGroupId = group.id;
															editingGroupId = null;
															errorMsg = null;
														}}
														disabled={busy}
													>
														<Trash2 class="size-3.5" aria-hidden="true" />
													</Button>
												</div>
											</div>
										{/if}
									</li>
								{/each}
							</ul>
						{/if}
					</section>

					<!-- Tags -->
					<section aria-labelledby="org-tags-heading" class="space-y-3">
						<div class="flex items-center gap-1.5">
							<TagIcon class="size-4 text-muted-foreground" aria-hidden="true" />
							<h3 id="org-tags-heading" class="text-sm font-semibold">Tags</h3>
						</div>

						<form onsubmit={handleCreateTag} class="flex gap-2 rounded-md border bg-muted/20 p-2.5">
							<input
								type="text"
								aria-label="New tag name"
								placeholder="Tag name"
								maxlength={64}
								bind:value={newTagName}
								disabled={busy}
								class={inputClass}
							/>
							<Button type="submit" size="sm" disabled={busy}>
								<Plus class="size-3.5" aria-hidden="true" />
								Add tag
							</Button>
						</form>

						{#if tags.length === 0}
							<p class="py-3 text-xs text-muted-foreground">No tags created yet.</p>
						{:else}
							<ul class="divide-y rounded-md border">
								{#each tags as tag (tag.id)}
									<li class="p-2.5 text-xs">
										{#if editingTagId === tag.id}
											<form onsubmit={(e) => handleSaveTag(e, tag.id)} class="flex items-center gap-1.5">
												<input
													type="text"
													aria-label="Edit tag name"
													maxlength={64}
													bind:value={editTagName}
													disabled={busy}
													class={inputClass}
												/>
												<Button
													type="button"
													variant="ghost"
													size="sm"
													onclick={() => (editingTagId = null)}
													disabled={busy}
												>
													Cancel
												</Button>
												<Button type="submit" size="sm" disabled={busy}>Save</Button>
											</form>
										{:else if confirmDeleteTagId === tag.id}
											<div class="flex items-center justify-between gap-2">
												<span class="text-destructive">Delete <strong class="font-medium">{tag.name}</strong>?</span>
												<div class="flex items-center gap-1.5">
													<Button
														type="button"
														variant="ghost"
														size="sm"
														onclick={() => (confirmDeleteTagId = null)}
														disabled={busy}
													>
														Cancel
													</Button>
													<Button
														type="button"
														variant="destructive"
														size="sm"
														onclick={() => handleDeleteTag(tag.id)}
														disabled={busy}
													>
														Confirm
													</Button>
												</div>
											</div>
										{:else}
											<div class="flex items-center justify-between gap-2">
												<span class="truncate font-medium text-foreground">{tag.name}</span>
												<div class="flex shrink-0 items-center gap-1">
													<Button
														type="button"
														variant="ghost"
														size="sm"
														aria-label="Rename tag {tag.name}"
														onclick={() => startEditTag(tag)}
														disabled={busy}
													>
														<Pencil class="size-3.5" aria-hidden="true" />
													</Button>
													<Button
														type="button"
														variant="ghost"
														size="sm"
														aria-label="Delete tag {tag.name}"
														onclick={() => {
															confirmDeleteTagId = tag.id;
															editingTagId = null;
															errorMsg = null;
														}}
														disabled={busy}
													>
														<Trash2 class="size-3.5" aria-hidden="true" />
													</Button>
												</div>
											</div>
										{/if}
									</li>
								{/each}
							</ul>
						{/if}
					</section>
				</div>
			</Card.Content>
		</Card.Root>
	</div>
{/if}

{#if watchlistGroup}
	<ModalShell
		open={true}
		title="Group Watchlist — {watchlistGroup.name}"
		descriptionText="Watched services and containers inherited by servers in this group."
		size="lg"
		busy={watchlistSaving}
		testId="group-watchlist-modal"
		onClose={() => (watchlistGroup = null)}
	>
		<WatchlistEditor
			scope="group"
			items={watchlistItems}
			canEdit={true}
			saving={watchlistSaving}
			error={watchlistError}
			onSave={saveGroupWatchlist}
		/>
	</ModalShell>
{/if}

{#if snoozeGroup}
	<AlertSnoozeModal
		open={true}
		scopeType="group"
		targetId={snoozeGroup.id}
		targetName={snoozeGroup.name}
		busy={snoozeBusy}
		onClose={() => (snoozeGroup = null)}
		onSubmit={handleGroupSnoozeSubmit}
	/>
{/if}
