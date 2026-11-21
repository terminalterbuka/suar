<script lang="ts">
	import { Button } from '$lib/components/ui/button';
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

<div class="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-card px-4 py-2">
	<div class="flex items-center gap-2 text-xs text-muted-foreground">
		<label for="fleet-page-size">Rows per page</label>
		<select
			id="fleet-page-size"
			class="h-7 rounded-md border border-input bg-background px-2 text-xs"
			value={pagination.pageSize}
			onchange={(event) => onPageSize(Number(event.currentTarget.value))}
		>
			<option value={25}>25</option>
			<option value={50}>50</option>
			<option value={100}>100</option>
		</select>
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
