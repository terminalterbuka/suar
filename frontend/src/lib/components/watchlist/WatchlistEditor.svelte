<script lang="ts">
	import { Plus, Trash2 } from '@lucide/svelte';
	import {
		MAX_WATCHLIST_ITEMS,
		validateWatchlistUnitName,
		type WatchlistItem,
		type WatchlistItemInput,
		type WatchlistMode,
		type WatchlistRuntime
	} from '$lib/api/watchlist';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';

	interface Props {
		scope: 'server' | 'group';
		items: WatchlistItemInput[];
		watchlistMode?: WatchlistMode;
		inheritedItems?: WatchlistItem[];
		canEdit: boolean;
		saving?: boolean;
		error?: string | null;
		onSave: (payload: { watchlistMode: WatchlistMode; items: WatchlistItemInput[] }) => void | Promise<void>;
	}

	let {
		scope,
		items,
		watchlistMode = 'inherit',
		inheritedItems = [],
		canEdit,
		saving = false,
		error = null,
		onSave
	}: Props = $props();

	let draftMode = $state<WatchlistMode>('inherit');
	let draftItems = $state<WatchlistItemInput[]>([]);
	let newRuntime = $state<WatchlistRuntime>('systemd');
	let newUnitName = $state('');
	let newDisplayName = $state('');
	let validationError = $state<string | null>(null);

	$effect(() => {
		draftMode = watchlistMode;
		draftItems = items.map((it) => ({ ...it }));
	});

	const atLimit = $derived(draftItems.length >= MAX_WATCHLIST_ITEMS);
	const isDirty = $derived(
		draftMode !== watchlistMode ||
			JSON.stringify(draftItems) !==
				JSON.stringify(
					items.map((it) => ({
						runtime: it.runtime,
						unitName: it.unitName,
						displayName: it.displayName ?? '',
						enabled: it.enabled
					}))
				)
	);

	function handleAdd() {
		validationError = null;
		if (atLimit) {
			validationError = `Maximum of ${MAX_WATCHLIST_ITEMS} items reached.`;
			return;
		}
		const trimmed = newUnitName.trim();
		const err = validateWatchlistUnitName(trimmed);
		if (err) {
			validationError = err;
			return;
		}
		if (draftItems.some((it) => it.runtime === newRuntime && it.unitName === trimmed)) {
			validationError = `${newRuntime}:${trimmed} is already in this watchlist.`;
			return;
		}
		draftItems = [
			...draftItems,
			{
				runtime: newRuntime,
				unitName: trimmed,
				displayName: newDisplayName.trim(),
				enabled: true
			}
		];
		newUnitName = '';
		newDisplayName = '';
	}

	function removeItem(index: number) {
		draftItems = draftItems.filter((_, i) => i !== index);
	}

	function toggleEnabled(index: number) {
		draftItems = draftItems.map((it, i) => (i === index ? { ...it, enabled: !it.enabled } : it));
	}

	function handleSave() {
		onSave({
			watchlistMode: scope === 'server' ? draftMode : 'inherit',
			items: draftItems.map((it) => ({
				runtime: it.runtime,
				unitName: it.unitName,
				displayName: (it.displayName ?? '').trim(),
				enabled: it.enabled
			}))
		});
	}
</script>

<div class="space-y-4" data-testid="watchlist-editor">
	{#if scope === 'server'}
		<div class="flex flex-wrap items-center gap-2" role="radiogroup" aria-label="Watchlist mode">
			<button
				type="button"
				disabled={!canEdit || saving}
				aria-pressed={draftMode === 'inherit'}
				data-testid="watchlist-mode-inherit"
				onclick={() => (draftMode = 'inherit')}
				class="rounded-md border px-3 py-1.5 text-xs font-medium {draftMode === 'inherit'
					? 'border-primary bg-primary text-primary-foreground'
					: 'border-border bg-background text-foreground hover:bg-muted'}"
			>
				Inherit from groups
			</button>
			<button
				type="button"
				disabled={!canEdit || saving}
				aria-pressed={draftMode === 'override'}
				data-testid="watchlist-mode-override"
				onclick={() => (draftMode = 'override')}
				class="rounded-md border px-3 py-1.5 text-xs font-medium {draftMode === 'override'
					? 'border-primary bg-primary text-primary-foreground'
					: 'border-border bg-background text-foreground hover:bg-muted'}"
			>
				Override for this server
			</button>
		</div>

		{#if draftMode === 'inherit' && inheritedItems.length > 0}
			<div class="rounded-md border border-border bg-muted/30 px-3 py-2" data-testid="watchlist-inherited-preview">
				<p class="mb-1 text-[11px] font-medium text-muted-foreground">Inherited from groups</p>
				<div class="flex flex-wrap gap-1.5">
					{#each inheritedItems as it (`${it.runtime}:${it.unitName}`)}
						<Badge variant="outline" class="px-1.5 py-0 text-[10px]">
							{it.runtime}: {it.displayName || it.unitName}
						</Badge>
					{/each}
				</div>
			</div>
		{/if}
	{/if}

	{#if canEdit}
		<div class="flex flex-wrap items-end gap-2">
			<select
				bind:value={newRuntime}
				disabled={saving || atLimit}
				aria-label="Runtime"
				data-testid="watchlist-runtime-select"
				class="h-9 rounded-md border border-input bg-background px-2.5 text-xs text-foreground"
			>
				<option value="systemd">systemd</option>
				<option value="docker">docker</option>
				<option value="podman">podman</option>
			</select>
			<input
				type="text"
				autocomplete="off"
				bind:value={newUnitName}
				disabled={saving || atLimit}
				placeholder={newRuntime === 'systemd' ? 'nginx.service' : 'redis'}
				aria-label="Unit or container name"
				data-testid="watchlist-unit-input"
				class="h-9 min-w-[12rem] flex-1 rounded-md border border-input bg-background px-3 text-xs text-foreground placeholder:text-muted-foreground"
			/>
			<input
				type="text"
				autocomplete="off"
				bind:value={newDisplayName}
				disabled={saving || atLimit}
				placeholder="Display name (optional)"
				aria-label="Display name"
				data-testid="watchlist-display-input"
				class="h-9 min-w-[10rem] flex-1 rounded-md border border-input bg-background px-3 text-xs text-foreground placeholder:text-muted-foreground"
			/>
			<Button
				type="button"
				variant="outline"
				size="sm"
				disabled={saving || atLimit}
				data-testid="watchlist-add-btn"
				onclick={handleAdd}
			>
				<Plus class="size-3.5" aria-hidden="true" />
				Add
			</Button>
		</div>
	{/if}

	{#if validationError}
		<p class="text-xs text-destructive" role="alert" data-testid="watchlist-validation-error">
			{validationError}
		</p>
	{/if}
	{#if error}
		<p class="text-xs text-destructive" role="alert" data-testid="watchlist-save-error">
			{error}
		</p>
	{/if}

	{#if draftItems.length === 0}
		<p class="text-xs text-muted-foreground" data-testid="watchlist-editor-empty">
			No items configured yet.
		</p>
	{:else}
		<div class="divide-y divide-border rounded-md border border-border">
			{#each draftItems as item, idx (`${item.runtime}:${item.unitName}`)}
				<div class="flex items-center justify-between gap-2 px-3 py-2" data-testid={`watchlist-item-row-${idx}`}>
					<div class="flex min-w-0 items-center gap-2">
						<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">{item.runtime}</Badge>
						<span class="truncate text-xs font-medium text-foreground">
							{item.displayName || item.unitName}
						</span>
						{#if item.displayName}
							<span class="truncate font-mono text-[11px] text-muted-foreground">{item.unitName}</span>
						{/if}
					</div>
					{#if canEdit}
						<div class="flex items-center gap-2">
							<label class="flex items-center gap-1 text-[11px] text-muted-foreground">
								<input
									type="checkbox"
									checked={item.enabled}
									disabled={saving}
									onchange={() => toggleEnabled(idx)}
								/>
								Enabled
							</label>
							<button
								type="button"
								disabled={saving}
								aria-label={`Remove ${item.unitName}`}
								data-testid={`watchlist-remove-${idx}`}
								onclick={() => removeItem(idx)}
								class="inline-flex size-7 items-center justify-center rounded border border-border text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
							>
								<Trash2 class="size-3.5" aria-hidden="true" />
							</button>
						</div>
					{/if}
				</div>
			{/each}
		</div>
	{/if}

	{#if canEdit}
		<div class="flex justify-end">
			<Button
				type="button"
				size="sm"
				disabled={!isDirty || saving}
				data-testid="watchlist-save-btn"
				onclick={handleSave}
			>
				{saving ? 'Saving…' : 'Save watchlist'}
			</Button>
		</div>
	{/if}
</div>
