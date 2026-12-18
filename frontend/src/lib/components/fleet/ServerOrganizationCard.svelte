<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertCircle, Folder, Loader2, Tag as TagIcon } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import {
		ApiError,
		listGroups,
		listTags,
		replaceServerGroups,
		replaceServerTags,
		type Group,
		type OrgRef,
		type Tag
	} from '$lib/api/client';

	let {
		serverId,
		groups,
		tags,
		overviewLoaded,
		loadingOverview = false,
		canOrganize = false,
		onSaved
	}: {
		serverId: number;
		groups: OrgRef[];
		tags: OrgRef[];
		overviewLoaded: boolean;
		loadingOverview?: boolean;
		canOrganize?: boolean;
		onSaved: () => Promise<unknown> | void;
	} = $props();

	let editing = $state(false);
	let loadingOptions = $state(false);
	let saving = $state(false);
	let errorMsg = $state<string | null>(null);
	let availableGroups = $state<Group[]>([]);
	let availableTags = $state<Tag[]>([]);
	let selectedGroupIds = $state<number[]>([]);
	let selectedTagIds = $state<number[]>([]);

	let lastServerId: number | null = null;
	let destroyed = false;

	$effect(() => {
		if (lastServerId === serverId) return;
		lastServerId = serverId;
		editing = false;
		loadingOptions = false;
		saving = false;
		errorMsg = null;
		availableGroups = [];
		availableTags = [];
		selectedGroupIds = [];
		selectedTagIds = [];
	});

	onDestroy(() => {
		destroyed = true;
	});

	function toggleId(list: number[], id: number): number[] {
		return list.includes(id) ? list.filter((item) => item !== id) : [...list, id];
	}

	async function openEditor() {
		const startedFor = serverId;
		editing = true;
		loadingOptions = true;
		errorMsg = null;
		selectedGroupIds = groups.map((g) => g.id);
		selectedTagIds = tags.map((t) => t.id);
		try {
			const [g, t] = await Promise.all([listGroups(), listTags()]);
			if (destroyed || startedFor !== serverId) return;
			availableGroups = g;
			availableTags = t;
		} catch (e) {
			if (destroyed || startedFor !== serverId) return;
			errorMsg = e instanceof ApiError ? e.message : 'Failed to load groups and tags.';
		} finally {
			if (!destroyed && startedFor === serverId) {
				loadingOptions = false;
			}
		}
	}

	async function handleSave(event: SubmitEvent) {
		event.preventDefault();
		if (saving || loadingOptions) return;
		const startedFor = serverId;
		saving = true;
		errorMsg = null;
		try {
			await Promise.all([
				replaceServerGroups(startedFor, selectedGroupIds),
				replaceServerTags(startedFor, selectedTagIds)
			]);
			if (destroyed || startedFor !== serverId) return;
			editing = false;
			await onSaved();
		} catch (e) {
			if (destroyed || startedFor !== serverId) return;
			errorMsg = e instanceof ApiError ? e.message : 'Failed to save groups and tags.';
		} finally {
			if (!destroyed && startedFor === serverId) {
				saving = false;
			}
		}
	}
</script>

<Card.Root data-testid="server-organization-card">
	<Card.Header class="flex flex-row items-start justify-between gap-4">
		<div>
			<div class="flex items-center gap-2">
				<Folder class="size-5 text-muted-foreground" aria-hidden="true" />
				<Card.Title>Groups &amp; Tags</Card.Title>
			</div>
			<Card.Description>Groups and tags assigned to this server</Card.Description>
		</div>
		{#if canOrganize && !editing}
			<Button type="button" variant="outline" size="sm" onclick={openEditor}>
				Edit groups &amp; tags
			</Button>
		{/if}
	</Card.Header>

	<Card.Content class="space-y-4">
		{#if errorMsg}
			<div
				role="alert"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{errorMsg}</span>
			</div>
		{/if}

		{#if editing}
			{#if loadingOptions}
				<div class="flex items-center gap-2 py-2 text-xs text-muted-foreground" aria-busy="true">
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Loading available groups and tags…</span>
				</div>
			{:else}
				<form onsubmit={handleSave} class="space-y-4">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<fieldset class="space-y-2">
							<legend class="text-xs font-semibold text-foreground">Groups</legend>
							{#if availableGroups.length === 0}
								<p class="text-xs text-muted-foreground">No groups defined.</p>
							{:else}
								<div class="space-y-1.5">
									{#each availableGroups as group (group.id)}
										<label class="flex items-center gap-2 text-xs text-foreground">
											<input
												type="checkbox"
												checked={selectedGroupIds.includes(group.id)}
												onchange={() => (selectedGroupIds = toggleId(selectedGroupIds, group.id))}
												disabled={saving}
												class="size-3.5 rounded border-input"
											/>
											<span>{group.name}</span>
										</label>
									{/each}
								</div>
							{/if}
						</fieldset>

						<fieldset class="space-y-2">
							<legend class="text-xs font-semibold text-foreground">Tags</legend>
							{#if availableTags.length === 0}
								<p class="text-xs text-muted-foreground">No tags defined.</p>
							{:else}
								<div class="space-y-1.5">
									{#each availableTags as tag (tag.id)}
										<label class="flex items-center gap-2 text-xs text-foreground">
											<input
												type="checkbox"
												checked={selectedTagIds.includes(tag.id)}
												onchange={() => (selectedTagIds = toggleId(selectedTagIds, tag.id))}
												disabled={saving}
												class="size-3.5 rounded border-input"
											/>
											<span>{tag.name}</span>
										</label>
									{/each}
								</div>
							{/if}
						</fieldset>
					</div>

					<div class="flex items-center gap-2 pt-1">
						<Button type="submit" size="sm" disabled={saving}>
							{#if saving}
								<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								<span>Saving…</span>
							{:else}
								<span>Save groups &amp; tags</span>
							{/if}
						</Button>
						<Button
							type="button"
							variant="ghost"
							size="sm"
							onclick={() => {
								editing = false;
								errorMsg = null;
							}}
							disabled={saving}
						>
							Cancel
						</Button>
					</div>
				</form>
			{/if}
		{:else if !overviewLoaded}
			<p class="text-xs text-muted-foreground">
				{loadingOverview ? 'Loading groups and tags…' : 'Groups and tags unavailable.'}
			</p>
		{:else}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div class="space-y-1.5">
					<div class="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
						<Folder class="size-3.5" aria-hidden="true" />
						<span>Groups</span>
					</div>
					{#if groups.length === 0}
						<p class="text-xs text-muted-foreground">No groups assigned</p>
					{:else}
						<div class="flex flex-wrap gap-1.5">
							{#each groups as group (group.id)}
								<Badge variant="secondary">{group.name}</Badge>
							{/each}
						</div>
					{/if}
				</div>

				<div class="space-y-1.5">
					<div class="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
						<TagIcon class="size-3.5" aria-hidden="true" />
						<span>Tags</span>
					</div>
					{#if tags.length === 0}
						<p class="text-xs text-muted-foreground">No tags assigned</p>
					{:else}
						<div class="flex flex-wrap gap-1.5">
							{#each tags as tag (tag.id)}
								<Badge variant="outline">{tag.name}</Badge>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		{/if}
	</Card.Content>
</Card.Root>
