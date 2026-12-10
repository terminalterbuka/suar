<script lang="ts">
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import type { FleetPagination as Pagination } from '$lib/fleet/types';

	let {
		pagination,
		onPage,
		onPageSize
	}: {
		pagination: Pagination;
		onPage: (page: number) => void;
		onPageSize: (size: number) => void;
	} = $props();
</script>

<div class="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-muted/20 px-4 py-2">
	<div class="flex items-center gap-2 text-xs text-muted-foreground">
		<label for="fleet-page-size">Rows per page</label>
		<Select
			id="fleet-page-size"
			size="xs"
			options={[
				{ value: '25', label: '25' },
				{ value: '50', label: '50' },
				{ value: '100', label: '100' }
			]}
			value={String(pagination.pageSize)}
			onchange={(value) => onPageSize(Number(value))}
		/>
		<span class="tabular-nums">
			{pagination.total} server{pagination.total === 1 ? '' : 's'}
		</span>
	</div>
	<div class="flex items-center gap-2">
		<Button
			type="button"
			variant="outline"
			size="sm"
			disabled={pagination.page <= 1}
			onclick={() => onPage(pagination.page - 1)}
		>
			Previous
		</Button>
		<span class="text-xs tabular-nums text-muted-foreground">
			Page {pagination.page} of {Math.max(pagination.totalPages, 1)}
		</span>
		<Button
			type="button"
			variant="outline"
			size="sm"
			disabled={pagination.page >= pagination.totalPages}
			onclick={() => onPage(pagination.page + 1)}
		>
			Next
		</Button>
	</div>
</div>
