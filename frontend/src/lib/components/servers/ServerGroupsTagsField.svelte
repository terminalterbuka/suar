<script lang="ts">
	import type { Group, Tag } from '$lib/api/client';

	interface Props {
		availableGroups: Group[];
		availableTags: Tag[];
		selectedGroupIds: number[];
		selectedTagIds: number[];
		disabled?: boolean;
		readonly?: boolean;
		error?: string | null;
	}

	let {
		availableGroups,
		availableTags,
		selectedGroupIds = $bindable<number[]>([]),
		selectedTagIds = $bindable<number[]>([]),
		disabled = false,
		readonly = false,
		error = null
	}: Props = $props();

	function toggleId(list: number[], id: number): number[] {
		return list.includes(id) ? list.filter((item) => item !== id) : [...list, id];
	}
</script>

{#if error}
	<div
		role="alert"
		class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
	>
		{error}
	</div>
{/if}

{#if availableGroups.length > 0 || availableTags.length > 0 || readonly}
	<div class="space-y-2 border-t border-border pt-4" data-testid="server-groups-tags-field">
		<div class="flex items-center justify-between gap-2">
			<div class="text-xs font-semibold text-foreground">Groups &amp; Tags</div>
			{#if readonly}
				<span class="text-[11px] text-muted-foreground">Read-only (requires servers.organize)</span>
			{/if}
		</div>
		<div class="grid grid-cols-1 gap-4 rounded-md border border-border bg-muted/15 p-3 sm:grid-cols-2">
			<fieldset class="space-y-2">
				<legend class="text-xs font-medium text-muted-foreground">Groups</legend>
				{#if availableGroups.length === 0}
					<p class="text-xs text-muted-foreground">No groups defined.</p>
				{:else}
					<div class="max-h-48 space-y-1.5 overflow-y-auto pr-1">
						{#each availableGroups as group (group.id)}
							<label class="flex items-center gap-2 text-xs text-foreground">
								<input
									type="checkbox"
									autocomplete="off"
									checked={selectedGroupIds.includes(group.id)}
									onchange={() => {
										if (readonly || disabled) return;
										selectedGroupIds = toggleId(selectedGroupIds, group.id);
									}}
									disabled={disabled || readonly}
									class="size-3.5 rounded border-input"
								/>
								<span>{group.name}</span>
							</label>
						{/each}
					</div>
				{/if}
			</fieldset>
			<fieldset class="space-y-2">
				<legend class="text-xs font-medium text-muted-foreground">Tags</legend>
				{#if availableTags.length === 0}
					<p class="text-xs text-muted-foreground">No tags defined.</p>
				{:else}
					<div class="max-h-48 space-y-1.5 overflow-y-auto pr-1">
						{#each availableTags as tag (tag.id)}
							<label class="flex items-center gap-2 text-xs text-foreground">
								<input
									type="checkbox"
									autocomplete="off"
									checked={selectedTagIds.includes(tag.id)}
									onchange={() => {
										if (readonly || disabled) return;
										selectedTagIds = toggleId(selectedTagIds, tag.id);
									}}
									disabled={disabled || readonly}
									class="size-3.5 rounded border-input"
								/>
								<span>{tag.name}</span>
							</label>
						{/each}
					</div>
				{/if}
			</fieldset>
		</div>
	</div>
{/if}
