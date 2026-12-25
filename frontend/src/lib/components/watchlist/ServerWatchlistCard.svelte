<script lang="ts">
	import type {
		ServerWatchlistResponse,
		ServiceHealthStatus,
		ServiceStatus,
		WatchlistItemInput,
		WatchlistMode
	} from '$lib/api/watchlist';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import WatchlistEditor from './WatchlistEditor.svelte';

	interface Props {
		watchlist: ServerWatchlistResponse | null;
		loading?: boolean;
		canEdit: boolean;
		saving?: boolean;
		error?: string | null;
		onSave: (payload: { watchlistMode: WatchlistMode; items: WatchlistItemInput[] }) => void | Promise<void>;
	}

	let {
		watchlist,
		loading = false,
		canEdit,
		saving = false,
		error = null,
		onSave
	}: Props = $props();

	let configuring = $state(false);

	const statusByKey = $derived.by(() => {
		const map = new Map<string, ServiceStatus>();
		for (const st of watchlist?.statuses ?? []) {
			map.set(`${st.runtime}:${st.unitName}`, st);
		}
		return map;
	});

	const summaryCounts = $derived.by(() => {
		const items = watchlist?.effectiveItems ?? [];
		let active = 0;
		let down = 0;
		for (const it of items) {
			const st = statusByKey.get(`${it.runtime}:${it.unitName}`)?.status ?? 'unknown';
			if (st === 'active') active++;
			else if (st !== 'unknown') down++;
		}
		return { total: items.length, active, down };
	});

	function statusPillClass(status: ServiceHealthStatus): string {
		if (status === 'active') {
			return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
		}
		if (status === 'failed') {
			return 'border-destructive/30 bg-destructive/10 text-destructive';
		}
		if (status === 'inactive' || status === 'not_found' || status === 'unavailable') {
			return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
		}
		return 'text-muted-foreground';
	}

	function statusLabel(status: ServiceHealthStatus): string {
		if (status === 'unknown') return 'Pending first check';
		return status.replace('_', ' ');
	}

	async function handleSave(payload: { watchlistMode: WatchlistMode; items: WatchlistItemInput[] }) {
		await onSave(payload);
		configuring = false;
	}
</script>

<Card.Root data-testid="server-watchlist-card">
	<Card.Header class="flex flex-row items-center justify-between gap-2 space-y-0">
		<div class="space-y-1">
			<div class="flex flex-wrap items-center gap-2">
				<Card.Title class="text-base">Services &amp; Containers</Card.Title>
				{#if watchlist}
					<Badge variant="outline" class="px-1.5 py-0 text-[10px] capitalize">
						{watchlist.watchlistMode}
					</Badge>
				{/if}
			</div>
			{#if watchlist && summaryCounts.total > 0}
				<p class="text-xs text-muted-foreground" data-testid="watchlist-summary-text">
					{#if summaryCounts.down > 0}
						{summaryCounts.down} down · {summaryCounts.active}/{summaryCounts.total} active
					{:else}
						{summaryCounts.active}/{summaryCounts.total} active
					{/if}
				</p>
			{/if}
		</div>
		{#if canEdit && !loading && !error}
			<Button
				type="button"
				variant="outline"
				size="sm"
				data-testid="watchlist-configure-btn"
				onclick={() => (configuring = !configuring)}
			>
				{configuring ? 'Close' : 'Configure'}
			</Button>
		{/if}
	</Card.Header>

	<Card.Content class="space-y-3">
		{#if loading && !watchlist}
			<p class="text-xs text-muted-foreground">Loading watchlist…</p>
		{:else if configuring}
			<WatchlistEditor
				scope="server"
				items={(watchlist?.serverItems ?? []).map((it) => ({
					runtime: it.runtime,
					unitName: it.unitName,
					displayName: it.displayName,
					enabled: it.enabled
				}))}
				watchlistMode={watchlist?.watchlistMode ?? 'inherit'}
				inheritedItems={(watchlist?.effectiveItems ?? []).filter((it) => it.source === 'group')}
				{canEdit}
				{saving}
				{error}
				onSave={handleSave}
			/>
		{:else if !watchlist || watchlist.effectiveItems.length === 0}
			<div class="rounded-md border border-dashed border-border px-4 py-6 text-center" data-testid="watchlist-empty-state">
				<p class="text-xs text-muted-foreground">No watched services or containers configured.</p>
				{#if canEdit && !loading && !error}
					<Button
						type="button"
						variant="outline"
						size="sm"
						class="mt-3"
						data-testid="watchlist-empty-add-btn"
						onclick={() => (configuring = true)}
					>
						Add service
					</Button>
				{/if}
			</div>
		{:else}
			<div class="divide-y divide-border rounded-md border border-border">
				{#each watchlist.effectiveItems as item (`${item.runtime}:${item.unitName}`)}
					{@const st = statusByKey.get(`${item.runtime}:${item.unitName}`)}
					{@const status = st?.status ?? 'unknown'}
					<div
						class="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
						data-testid={`watchlist-status-row-${item.runtime}-${item.unitName}`}
					>
						<div class="min-w-0 space-y-0.5">
							<div class="flex flex-wrap items-center gap-1.5">
								<span class="truncate text-xs font-medium text-foreground">
									{item.displayName || item.unitName}
								</span>
								<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">
									{item.runtime}
								</Badge>
								{#if item.source}
									<Badge variant="secondary" class="px-1.5 py-0 text-[10px] capitalize">
										{item.source}
									</Badge>
								{/if}
							</div>
							{#if st?.detail}
								<p class="truncate font-mono text-[11px] text-muted-foreground">{st.detail}</p>
							{/if}
						</div>
						<Badge variant="outline" class="px-2 py-0.5 text-[11px] capitalize {statusPillClass(status)}">
							{statusLabel(status)}
						</Badge>
					</div>
				{/each}
			</div>
		{/if}
	</Card.Content>
</Card.Root>
