<script lang="ts">
	import {
		Columns2,
		FolderOpen,
		PanelLeft,
		RotateCw,
		Search,
		X
	} from '@lucide/svelte';
	import {
		formatTabLabel,
		type TerminalTab,
		type WorkspaceLayoutMode
	} from '$lib/terminal/workspace';

	interface Props {
		tabs: TerminalTab[];
		layoutMode: WorkspaceLayoutMode;
		primaryTabId: string | null;
		secondaryTabId: string | null;
		pickerOpen: boolean;
		canReadFiles?: boolean;
		sftpOpen?: boolean;
		hasActiveTab?: boolean;
		activeTabStatus?: TerminalTab['status'] | null;
		onSelectTab: (tabId: string) => void;
		onCloseTab: (tabId: string) => void;
		onToggleSplit: () => void;
		onTogglePicker: () => void;
		onToggleSftp?: () => void;
		onOpenQuickConnect: () => void;
		onReconnectActive?: () => void;
	}

	let {
		tabs,
		layoutMode,
		primaryTabId,
		secondaryTabId,
		pickerOpen,
		canReadFiles = false,
		sftpOpen = false,
		hasActiveTab = false,
		activeTabStatus = null,
		onSelectTab,
		onCloseTab,
		onToggleSplit,
		onTogglePicker,
		onToggleSftp,
		onOpenQuickConnect,
		onReconnectActive
	}: Props = $props();

	function statusDotClass(status: TerminalTab['status']): string {
		if (status === 'connected') return 'bg-emerald-500';
		if (status === 'connecting') return 'bg-amber-500';
		if (status === 'error') return 'bg-destructive';
		return 'bg-muted-foreground/45';
	}

	function isVisibleTab(tabId: string): boolean {
		if (layoutMode === 'single') return tabId === primaryTabId;
		return tabId === primaryTabId || tabId === secondaryTabId;
	}
</script>

<div
	class="flex items-center justify-between gap-2 rounded-lg border border-border bg-card px-2 py-1.5"
	data-testid="terminal-tab-bar"
>
	<div class="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
		<button
			type="button"
			class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="toggle-server-picker"
			aria-pressed={pickerOpen}
			aria-label="Toggle server picker"
			onclick={onTogglePicker}
		>
			<PanelLeft class="size-4" aria-hidden="true" />
		</button>

		<div class="flex min-w-0 items-center gap-1" role="tablist" aria-label="Open terminal tabs">
			{#each tabs as tab (tab.tabId)}
				{@const visible = isVisibleTab(tab.tabId)}
				<div
					class="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border px-2 text-xs transition-colors {visible
						? 'border-primary/40 bg-muted font-medium text-foreground'
						: 'border-transparent bg-transparent text-muted-foreground hover:bg-muted/60 hover:text-foreground'}"
					data-testid="workspace-tab-{tab.tabId}"
					data-tab-active={visible ? 'true' : 'false'}
				>
					<button
						type="button"
						role="tab"
						aria-selected={visible}
						class="inline-flex items-center gap-1.5 focus-visible:outline-none"
						onclick={() => onSelectTab(tab.tabId)}
					>
						<span
							class="size-1.5 shrink-0 rounded-full {statusDotClass(tab.status)}"
							aria-hidden="true"
						></span>
						<span class="max-w-[140px] truncate">{formatTabLabel(tab)}</span>
					</button>
					<button
						type="button"
						class="inline-flex h-4 w-4 items-center justify-center rounded hover:bg-background/80"
						aria-label="Close {formatTabLabel(tab)}"
						data-testid="close-tab-{tab.tabId}"
						onclick={() => onCloseTab(tab.tabId)}
					>
						<X class="size-3" aria-hidden="true" />
					</button>
				</div>
			{/each}
		</div>
	</div>

	<div class="flex shrink-0 items-center gap-1">
		{#if activeTabStatus === 'disconnected' || activeTabStatus === 'error'}
			<button
				type="button"
				class="inline-flex h-7 items-center gap-1 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground hover:bg-muted"
				data-testid="workspace-reconnect-active"
				onclick={() => onReconnectActive?.()}
			>
				<RotateCw class="size-3" aria-hidden="true" />
				<span class="hidden sm:inline">Reconnect</span>
			</button>
		{/if}

		{#if canReadFiles}
			<button
				type="button"
				class="inline-flex h-7 items-center gap-1 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground hover:bg-muted disabled:opacity-45 {sftpOpen
					? 'border-primary/40 bg-muted'
					: ''}"
				data-testid="toggle-sftp-drawer"
				aria-pressed={sftpOpen}
				disabled={!hasActiveTab}
				onclick={() => onToggleSftp?.()}
			>
				<FolderOpen class="size-3.5" aria-hidden="true" />
				<span class="hidden sm:inline">SFTP</span>
			</button>
		{/if}

		<button
			type="button"
			class="hidden h-7 items-center gap-1 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground hover:bg-muted lg:inline-flex {layoutMode === 'split'
				? 'border-primary/40 bg-muted'
				: ''}"
			data-testid="toggle-split-mode"
			aria-pressed={layoutMode === 'split'}
			onclick={onToggleSplit}
		>
			<Columns2 class="size-3.5" aria-hidden="true" />
			<span>Split</span>
		</button>

		<button
			type="button"
			class="inline-flex h-7 items-center gap-1.5 rounded-md border border-input bg-background px-2.5 text-xs font-medium text-foreground hover:bg-muted"
			data-testid="open-quick-connect"
			onclick={onOpenQuickConnect}
		>
			<Search class="size-3.5" aria-hidden="true" />
			<span class="hidden sm:inline">Quick Connect</span>
		</button>
	</div>
</div>
