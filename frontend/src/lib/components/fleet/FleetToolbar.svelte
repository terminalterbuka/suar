<script lang="ts">
	import { Search } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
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

	const groupOptions = $derived([
		{ value: '', label: 'All groups' },
		...groups.map((group) => ({ value: String(group.id), label: group.name }))
	]);
	const tagOptions = $derived([
		{ value: '', label: 'All tags' },
		...tags.map((tag) => ({ value: String(tag.id), label: tag.name }))
	]);

	const HEALTH_OPTIONS = [
		{ value: 'all', label: 'All health' },
		{ value: 'online', label: 'Online' },
		{ value: 'degraded', label: 'Degraded' },
		{ value: 'offline', label: 'Offline' },
		{ value: 'unknown', label: 'Unknown' }
	];
	const FRESHNESS_OPTIONS = [
		{ value: 'all', label: 'All freshness' },
		{ value: 'fresh', label: 'Current' },
		{ value: 'stale', label: 'Stale' },
		{ value: 'unknown', label: 'No data' }
	];
	const SORT_OPTIONS = [
		{ value: 'name', label: 'Name' },
		{ value: 'id', label: 'ID' },
		{ value: 'health', label: 'Health' },
		{ value: 'checkedAt', label: 'Last checked' }
	];
	const DIR_OPTIONS = [
		{ value: 'asc', label: 'Ascending' },
		{ value: 'desc', label: 'Descending' }
	];
</script>

<div class="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
	<form
		class="flex w-full gap-2 lg:max-w-sm"
		onsubmit={(event) => {
			event.preventDefault();
			onSearchSubmit();
		}}
		role="search"
	>
		<label class="sr-only" for="fleet-search">Search servers</label>
		<div class="relative min-w-0 flex-1">
			<Search class="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground" aria-hidden="true" />
			<input
				id="fleet-search"
				type="search"
				value={searchValue}
				oninput={(event) => onSearchInput(event.currentTarget.value)}
				placeholder="Search name, host, user"
				maxlength={512}
				class="h-8 w-full rounded-md border border-input bg-card pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			/>
		</div>
		<Button type="submit" size="sm" variant="outline">Search</Button>
	</form>

	<div class="flex flex-wrap items-center gap-2">
		<label class="sr-only" for="fleet-group">Group</label>
		<Select
			id="fleet-group"
			class="max-w-[12rem]"
			placeholder="All groups"
			options={groupOptions}
			value={selectedGroupValue}
			onchange={(value) => onFilterChange('groupId', value)}
		/>

		<label class="sr-only" for="fleet-tag">Tag</label>
		<Select
			id="fleet-tag"
			class="max-w-[12rem]"
			placeholder="All tags"
			options={tagOptions}
			value={selectedTagValue}
			onchange={(value) => onFilterChange('tagId', value)}
		/>

		<label class="sr-only" for="fleet-health">Health</label>
		<Select
			id="fleet-health"
			options={HEALTH_OPTIONS}
			value={filters.health}
			onchange={(value) => onFilterChange('health', value)}
		/>

		<label class="sr-only" for="fleet-freshness">Freshness</label>
		<Select
			id="fleet-freshness"
			options={FRESHNESS_OPTIONS}
			value={filters.freshness}
			onchange={(value) => onFilterChange('freshness', value)}
		/>

		<label class="sr-only" for="fleet-sort">Sort by</label>
		<Select
			id="fleet-sort"
			options={SORT_OPTIONS}
			value={filters.sort}
			onchange={(value) => onSortChange('sort', value)}
		/>

		<label class="sr-only" for="fleet-dir">Direction</label>
		<Select
			id="fleet-dir"
			options={DIR_OPTIONS}
			value={filters.dir}
			onchange={(value) => onSortChange('dir', value)}
		/>

		{#if hasFilters}
			<Button type="button" size="sm" variant="ghost" onclick={onReset}>Clear filters</Button>
		{/if}
	</div>
</div>
