<script lang="ts">
	import { Search } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import type { Group, Tag } from '$lib/api/client';
	import type { FleetFilters } from '$lib/fleet/types';

	let {
		groups,
		tags,
		filters,
		searchValue,
		onSearchInput,
		onSearchSubmit,
		onFilterChange,
		onSortChange,
		onReset
	}: {
		groups: Group[];
		tags: Tag[];
		filters: FleetFilters;
		searchValue: string;
		onSearchInput: (value: string) => void;
		onSearchSubmit: () => void;
		onFilterChange: (key: 'groupId' | 'tagId' | 'health' | 'freshness', value: string) => void;
		onSortChange: (key: 'sort' | 'dir', value: string) => void;
		onReset: () => void;
	} = $props();

	const hasFilters = $derived(
		filters.q !== '' ||
			filters.groupId !== null ||
			filters.tagId !== null ||
			filters.health !== 'all' ||
			filters.freshness !== 'all'
	);

	const selectedGroupValue = $derived(filters.groupId === null ? '' : String(filters.groupId));
	const selectedTagValue = $derived(filters.tagId === null ? '' : String(filters.tagId));

	let groupSelectEl = $state<HTMLSelectElement | null>(null);
	let tagSelectEl = $state<HTMLSelectElement | null>(null);

	$effect(() => {
		const target = selectedGroupValue;
		const ready = target === '' || groups.some((g) => String(g.id) === target);
		if (groupSelectEl) {
			groupSelectEl.value = ready ? target : '';
		}
	});

	$effect(() => {
		const target = selectedTagValue;
		const ready = target === '' || tags.some((t) => String(t.id) === target);
		if (tagSelectEl) {
			tagSelectEl.value = ready ? target : '';
		}
	});

	const selectClass =
		'h-8 min-w-[7rem] max-w-[13rem] truncate rounded-md border border-input bg-background px-2.5 text-xs text-foreground transition-colors hover:border-ring/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<div class="space-y-3 rounded-md border bg-card p-3">
	<form
		class="flex gap-2"
		onsubmit={(event) => {
			event.preventDefault();
			onSearchSubmit();
		}}
		role="search"
	>
		<label class="sr-only" for="fleet-search">Search servers</label>
		<div class="relative min-w-0 flex-1">
			<Search class="pointer-events-none absolute left-2 top-2 size-4 text-muted-foreground" aria-hidden="true" />
			<input
				id="fleet-search"
				type="search"
				value={searchValue}
				oninput={(event) => onSearchInput(event.currentTarget.value)}
				placeholder="Search name, host, user"
				maxlength={512}
				class="h-8 w-full rounded-md border border-input bg-background pl-8 pr-2 text-xs focus-visible:ring-2 focus-visible:ring-ring"
			/>
		</div>
		<Button type="submit" size="sm" variant="outline">Search</Button>
	</form>

	<div class="flex flex-wrap items-center gap-2">
		<label class="sr-only" for="fleet-group">Group</label>
		<select
			bind:this={groupSelectEl}
			id="fleet-group"
			class={selectClass}
			value={selectedGroupValue}
			onchange={(event) => onFilterChange('groupId', event.currentTarget.value)}
		>
			<option value="">All groups</option>
			{#each groups as group (group.id)}
				<option value={String(group.id)}>{group.name}</option>
			{/each}
		</select>

		<label class="sr-only" for="fleet-tag">Tag</label>
		<select
			bind:this={tagSelectEl}
			id="fleet-tag"
			class={selectClass}
			value={selectedTagValue}
			onchange={(event) => onFilterChange('tagId', event.currentTarget.value)}
		>
			<option value="">All tags</option>
			{#each tags as tag (tag.id)}
				<option value={String(tag.id)}>{tag.name}</option>
			{/each}
		</select>

		<label class="sr-only" for="fleet-health">Health</label>
		<select
			id="fleet-health"
			class={selectClass}
			value={filters.health}
			onchange={(event) => onFilterChange('health', event.currentTarget.value)}
		>
			<option value="all">All health</option>
			<option value="online">Online</option>
			<option value="degraded">Degraded</option>
			<option value="offline">Offline</option>
			<option value="unknown">Unknown</option>
		</select>

		<label class="sr-only" for="fleet-freshness">Freshness</label>
		<select
			id="fleet-freshness"
			class={selectClass}
			value={filters.freshness}
			onchange={(event) => onFilterChange('freshness', event.currentTarget.value)}
		>
			<option value="all">All freshness</option>
			<option value="fresh">Fresh</option>
			<option value="stale">Stale</option>
			<option value="unknown">No data</option>
		</select>

		<label class="sr-only" for="fleet-sort">Sort by</label>
		<select
			id="fleet-sort"
			class={selectClass}
			value={filters.sort}
			onchange={(event) => onSortChange('sort', event.currentTarget.value)}
		>
			<option value="name">Name</option>
			<option value="id">ID</option>
			<option value="health">Health</option>
			<option value="checkedAt">Last checked</option>
		</select>

		<label class="sr-only" for="fleet-dir">Direction</label>
		<select
			id="fleet-dir"
			class={selectClass}
			value={filters.dir}
			onchange={(event) => onSortChange('dir', event.currentTarget.value)}
		>
			<option value="asc">Ascending</option>
			<option value="desc">Descending</option>
		</select>

		{#if hasFilters}
			<Button type="button" size="sm" variant="ghost" onclick={onReset}>Clear filters</Button>
		{/if}
	</div>
</div>
