<script lang="ts">
	import { Server, Terminal } from '@lucide/svelte';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import {
		filterAndSortWorkspaceServers,
		formatTabLabel,
		type TerminalTab
	} from '$lib/terminal/workspace';
	import type { PickerServer } from './TerminalServerPicker.svelte';

	interface Props {
		open: boolean;
		tabs: TerminalTab[];
		servers: PickerServer[];
		onClose: () => void;
		onSelectTab: (tabId: string) => void;
		onSelectServer: (server: PickerServer) => void;
	}

	let { open, tabs, servers, onClose, onSelectTab, onSelectServer }: Props = $props();

	let query = $state('');
	let activeIndex = $state(0);

	type QuickItem =
		| { kind: 'tab'; key: string; label: string; sub: string; tabId: string }
		| { kind: 'server'; key: string; label: string; sub: string; server: PickerServer };

	const items = $derived.by((): QuickItem[] => {
		const needle = query.trim().toLowerCase();
		const tabItems: QuickItem[] = tabs
			.filter((t) => {
				if (!needle) return true;
				return (
					formatTabLabel(t).toLowerCase().includes(needle) ||
					t.hostname.toLowerCase().includes(needle)
				);
			})
			.map((t) => ({
				kind: 'tab',
				key: `tab:${t.tabId}`,
				label: formatTabLabel(t),
				sub: `Open tab · ${t.hostname}`,
				tabId: t.tabId
			}));

		const serverItems: QuickItem[] = filterAndSortWorkspaceServers(servers, query).map((s) => ({
			kind: 'server',
			key: `srv:${s.id}`,
			label: s.name,
			sub: `${s.hostname}:${s.port}`,
			server: s
		}));

		return [...tabItems, ...serverItems];
	});

	$effect(() => {
		if (open) {
			query = '';
			activeIndex = 0;
		}
	});

	$effect(() => {
		if (activeIndex >= items.length) {
			activeIndex = Math.max(0, items.length - 1);
		}
	});

	function choose(item: QuickItem) {
		if (item.kind === 'tab') {
			onSelectTab(item.tabId);
		} else {
			onSelectServer(item.server);
		}
		onClose();
	}

	function handleKeyDown(event: KeyboardEvent) {
		if (event.key === 'ArrowDown') {
			event.preventDefault();
			if (items.length > 0) activeIndex = (activeIndex + 1) % items.length;
			return;
		}
		if (event.key === 'ArrowUp') {
			event.preventDefault();
			if (items.length > 0) activeIndex = (activeIndex - 1 + items.length) % items.length;
			return;
		}
		if (event.key === 'Enter' && items[activeIndex]) {
			event.preventDefault();
			choose(items[activeIndex]);
		}
	}
</script>

{#if open}
	<ModalShell
		{open}
		title="Quick Connect"
		testId="terminal-quick-connect-modal"
		{onClose}
	>
		<div class="space-y-3" data-testid="quick-connect-body">
			<input
				type="search"
				autocomplete="off"
				bind:value={query}
				placeholder="Type server name, IP, group, or tag..."
				aria-label="Quick Connect search"
				data-testid="quick-connect-input"
				onkeydown={handleKeyDown}
				class="h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			/>

			{#if items.length === 0}
				<p class="py-6 text-center text-xs text-muted-foreground">No matching tabs or servers</p>
			{:else}
				<ul class="max-h-72 space-y-0.5 overflow-y-auto" role="listbox">
					{#each items as item, idx (item.key)}
						<li>
							<button
								type="button"
								role="option"
								aria-selected={idx === activeIndex}
								class="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs transition-colors {idx === activeIndex
									? 'bg-muted text-foreground'
									: 'text-foreground hover:bg-muted/60'}"
								data-testid="quick-connect-item-{item.key}"
								onclick={() => choose(item)}
							>
								{#if item.kind === 'tab'}
									<Terminal class="size-3.5 shrink-0 text-emerald-500" aria-hidden="true" />
								{:else}
									<Server class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
								{/if}
								<div class="min-w-0 flex-1">
									<div class="truncate font-medium">{item.label}</div>
									<div class="truncate font-mono text-[11px] text-muted-foreground">{item.sub}</div>
								</div>
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	</ModalShell>
{/if}
