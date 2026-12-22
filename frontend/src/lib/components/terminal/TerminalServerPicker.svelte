<script lang="ts">
	import { RefreshCw, Route, Search, Server, X } from '@lucide/svelte';
	import type { TerminalTab, WorkspaceServerSummary } from '$lib/terminal/workspace';
	import { filterAndSortWorkspaceServers } from '$lib/terminal/workspace';

	export interface PickerServer extends WorkspaceServerSummary {
		port: number;
		status?: string;
		jumpHopCount?: number;
		hiddenFromFleet?: boolean;
	}

	interface Props {
		servers: PickerServer[];
		tabs: TerminalTab[];
		loading?: boolean;
		error?: string | null;
		open?: boolean;
		onSelectServer: (server: PickerServer) => void;
		onRefresh?: () => void;
		onClose?: () => void;
	}

	let {
		servers,
		tabs,
		loading = false,
		error = null,
		open = true,
		onSelectServer,
		onRefresh,
		onClose
	}: Props = $props();

	let query = $state('');
	let showHidden = $state(false);

	const hiddenCount = $derived(servers.filter((s) => s.hiddenFromFleet).length);
	const visibleServers = $derived(showHidden ? servers : servers.filter((s) => !s.hiddenFromFleet));
	const filteredServers = $derived(filterAndSortWorkspaceServers(visibleServers, query));

	const sessionCountByServer = $derived.by(() => {
		const map = new Map<number, number>();
		for (const tab of tabs) {
			map.set(tab.serverId, (map.get(tab.serverId) ?? 0) + 1);
		}
		return map;
	});

	function statusDotClass(status?: string): string {
		if (status === 'online' || status === 'reachable') return 'bg-emerald-500';
		if (status === 'warning' || status === 'degraded') return 'bg-amber-500';
		if (status === 'offline' || status === 'unreachable') return 'bg-destructive';
		return 'bg-muted-foreground/45';
	}
</script>

{#if open}
	<aside
		class="fixed inset-y-0 left-0 z-40 flex w-72 shrink-0 flex-col border-r border-border bg-card shadow-lg lg:static lg:z-auto lg:w-64 lg:rounded-lg lg:border lg:shadow-none"
		data-testid="terminal-server-picker"
		aria-label="Server picker"
	>
		<div class="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
			<div class="flex items-center gap-1.5 text-xs font-semibold text-foreground">
				<Server class="size-3.5 text-muted-foreground" aria-hidden="true" />
				<span>Servers</span>
			</div>
			<div class="flex items-center gap-1">
				<button
					type="button"
					class="inline-flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					data-testid="picker-refresh"
					aria-label="Refresh servers"
					onclick={() => onRefresh?.()}
				>
					<RefreshCw class="size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				</button>
				<button
					type="button"
					class="inline-flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring lg:hidden"
					aria-label="Close server picker"
					onclick={() => onClose?.()}
				>
					<X class="size-3.5" aria-hidden="true" />
				</button>
			</div>
		</div>

		<div class="border-b border-border p-2">
			<div class="relative">
				<Search
					class="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
					aria-hidden="true"
				/>
				<input
					type="search"
					autocomplete="off"
					bind:value={query}
					placeholder="Search name, IP, group, tag..."
					aria-label="Search servers"
					data-testid="picker-search"
					class="h-8 w-full rounded-md border border-input bg-background pr-2.5 pl-8 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				/>
			</div>
			{#if hiddenCount > 0}
				<button
					type="button"
					data-testid="picker-show-hidden-toggle"
					aria-pressed={showHidden}
					onclick={() => (showHidden = !showHidden)}
					class="mt-1.5 inline-flex items-center gap-1 rounded border border-border px-2 py-0.5 text-[11px] font-medium text-muted-foreground hover:bg-muted hover:text-foreground"
				>
					<span>Show hidden ({hiddenCount})</span>
				</button>
			{/if}
		</div>

		<div class="min-h-0 flex-1 overflow-y-auto p-1.5">
			{#if error}
				<div class="space-y-2 p-2 text-center text-xs text-muted-foreground" data-testid="picker-error">
					<p>{error}</p>
					<button
						type="button"
						class="inline-flex h-7 items-center gap-1 rounded border border-input bg-background px-2.5 text-xs font-medium text-foreground hover:bg-muted"
						onclick={() => onRefresh?.()}
					>
						<RefreshCw class="size-3" aria-hidden="true" />
						Retry
					</button>
				</div>
			{:else if loading && servers.length === 0}
				<p class="p-3 text-center text-xs text-muted-foreground">Loading servers…</p>
			{:else if filteredServers.length === 0}
				<p class="p-3 text-center text-xs text-muted-foreground" data-testid="picker-empty">
					No matching servers
				</p>
			{:else}
				<ul class="space-y-0.5" data-testid="picker-list">
					{#each filteredServers as srv (srv.id)}
						{@const openCount = sessionCountByServer.get(srv.id) ?? 0}
						<li>
							<button
								type="button"
								class="flex w-full items-start justify-between gap-2 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
								data-testid="picker-server-{srv.id}"
								onclick={() => onSelectServer(srv)}
							>
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-1.5">
										<span
											class="size-1.5 shrink-0 rounded-full {statusDotClass(srv.status)}"
											aria-hidden="true"
										></span>
										<span class="truncate text-xs font-medium text-foreground">{srv.name}</span>
									</div>
									<div class="mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground">
										<span class="truncate font-mono">{srv.hostname}:{srv.port}</span>
										{#if (srv.jumpHopCount ?? 0) > 0}
											<span class="inline-flex shrink-0 items-center gap-0.5">
												<Route class="size-2.5" aria-hidden="true" />
												{srv.jumpHopCount}
											</span>
										{/if}
									</div>
								</div>
								{#if openCount > 0}
									<span
										class="mt-0.5 inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-full bg-primary/10 px-1 text-[10px] font-semibold tabular-nums text-primary"
										title="{openCount} open session(s)"
									>
										{openCount}
									</span>
								{/if}
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	</aside>
{/if}
