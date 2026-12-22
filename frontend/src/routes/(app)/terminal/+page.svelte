<script lang="ts">
	import { page } from '$app/state';
	import { onDestroy, onMount, tick } from 'svelte';
	import { AlertCircle, Search, ShieldAlert, Terminal as TerminalIcon } from '@lucide/svelte';
	import { getFleetOverview, listServers, type CurrentUserWithPermissions } from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';
	import TerminalQuickConnectModal from '$lib/components/terminal/TerminalQuickConnectModal.svelte';
	import TerminalServerPicker, {
		type PickerServer
	} from '$lib/components/terminal/TerminalServerPicker.svelte';
	import TerminalSession from '$lib/components/terminal/TerminalSession.svelte';
	import TerminalSftpDrawer from '$lib/components/terminal/TerminalSftpDrawer.svelte';
	import TerminalTabBar from '$lib/components/terminal/TerminalTabBar.svelte';
	import {
		MAX_TERMINAL_TABS,
		activateTab,
		closeTab,
		createInitialWorkspaceState,
		hasActiveSessions,
		openServerTab,
		toggleSplitMode,
		updateTabStatus,
		type PaneId,
		type TerminalConnectionStatus
	} from '$lib/terminal/workspace';

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canConnect = $derived(hasPermission(currentUser, 'servers.connect'));
	const canReadFiles = $derived(hasPermission(currentUser, 'files.read'));
	const canWriteFiles = $derived(hasPermission(currentUser, 'files.write'));

	let ws = $state(createInitialWorkspaceState());
	let servers = $state<PickerServer[]>([]);
	let loadingServers = $state(false);
	let serversError = $state<string | null>(null);
	let pickerOpen = $state(true);
	let sftpOpen = $state(false);
	let quickConnectOpen = $state(false);
	let limitNotice = $state<string | null>(null);

	let sessionRefs: Record<string, TerminalSession | null> = {};

	const activeTabId = $derived(
		ws.layoutMode === 'split' && ws.activePane === 'secondary'
			? ws.secondaryTabId
			: ws.primaryTabId
	);

	const activeTab = $derived(
		activeTabId ? (ws.tabs.find((t) => t.tabId === activeTabId) ?? null) : null
	);

	async function loadServers() {
		if (!canConnect) return;
		loadingServers = true;
		serversError = null;
		try {
			// Load fleet overview for groups/tags/health plus fallback to listServers.
			const fleet = await getFleetOverview({ pageSize: 100 }).catch(() => null);
			if (fleet) {
				servers = fleet.servers.map((row) => ({
					id: row.id,
					name: row.name,
					hostname: row.hostname,
					port: row.port,
					status: row.health,
					groups: row.groups,
					tags: row.tags,
					jumpHopCount: row.jumpHostId ? 1 : 0,
					hiddenFromFleet: row.hiddenFromFleet
				}));
			} else {
				const list = await listServers();
				servers = list.map((s) => ({
					id: s.id,
					name: s.name,
					hostname: s.hostname,
					port: s.port,
					status: s.status,
					jumpHopCount: s.jumpHostIds?.length ?? (s.jumpHostId ? 1 : 0),
					hiddenFromFleet: s.hiddenFromFleet
				}));
			}
		} catch {
			serversError = 'Unable to load servers.';
		} finally {
			loadingServers = false;
		}
	}

	async function syncVisibleLayouts() {
		await tick();
		if (ws.primaryTabId) sessionRefs[ws.primaryTabId]?.fit();
		if (ws.layoutMode === 'split' && ws.secondaryTabId) {
			sessionRefs[ws.secondaryTabId]?.fit();
		}
		if (activeTabId) {
			sessionRefs[activeTabId]?.focus();
		}
	}

	function handleOpenServer(srv: PickerServer, targetPane?: PaneId) {
		limitNotice = null;
		const res = openServerTab(
			ws,
			{ id: srv.id, name: srv.name, hostname: srv.hostname },
			targetPane
		);
		if (!res.ok) {
			limitNotice = `Maximum ${MAX_TERMINAL_TABS} concurrent terminal sessions reached. Close an existing tab first.`;
			return;
		}
		ws = res.state;
		if (typeof window !== 'undefined' && window.innerWidth < 1024) {
			pickerOpen = false;
		}
		void syncVisibleLayouts();
	}

	function handleSelectTab(tabId: string) {
		ws = activateTab(ws, tabId);
		void syncVisibleLayouts();
	}

	function handleCloseTab(tabId: string) {
		limitNotice = null;
		delete sessionRefs[tabId];
		ws = closeTab(ws, tabId);
		if (ws.tabs.length === 0) {
			sftpOpen = false;
		}
		void syncVisibleLayouts();
	}

	function handleToggleSftp() {
		if (!activeTab) return;
		sftpOpen = !sftpOpen;
		void syncVisibleLayouts();
	}

	function handleToggleSplit() {
		ws = toggleSplitMode(ws);
		void syncVisibleLayouts();
	}

	function handleTogglePicker() {
		pickerOpen = !pickerOpen;
		void syncVisibleLayouts();
	}

	function handleStatusChange(tabId: string, status: TerminalConnectionStatus) {
		ws = updateTabStatus(ws, tabId, status);
	}

	function handleReconnectActive() {
		if (activeTabId) {
			sessionRefs[activeTabId]?.reconnect();
		}
	}

	function handleWindowKeyDown(event: KeyboardEvent) {
		if (!canConnect) return;
		// Quick Connect: Ctrl+Shift+K / Cmd+Shift+K
		if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === 'k') {
			event.preventDefault();
			quickConnectOpen = !quickConnectOpen;
			return;
		}
		// Tab switching: Alt+1 .. Alt+8 (never capture Ctrl+C/W/T/R/A/D/L)
		if (event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
			const num = Number(event.key);
			if (Number.isInteger(num) && num >= 1 && num <= MAX_TERMINAL_TABS) {
				const target = ws.tabs[num - 1];
				if (target) {
					event.preventDefault();
					handleSelectTab(target.tabId);
				}
			}
		}
	}

	function handleBeforeUnload(event: BeforeUnloadEvent) {
		if (!hasActiveSessions(ws)) return;
		event.preventDefault();
		event.returnValue = '';
	}

	function isTabVisibleInPane(tabId: string, pane: PaneId): boolean {
		if (pane === 'primary') return ws.primaryTabId === tabId;
		return ws.layoutMode === 'split' && ws.secondaryTabId === tabId;
	}

	onMount(async () => {
		window.addEventListener('keydown', handleWindowKeyDown);
		window.addEventListener('beforeunload', handleBeforeUnload);
		if (!canConnect) return;
		await loadServers();
		const deepParam = page.url.searchParams.get('server');
		if (deepParam) {
			const parsedId = Number(deepParam);
			if (Number.isInteger(parsedId) && parsedId > 0) {
				const match = servers.find((s) => s.id === parsedId);
				if (match) {
					handleOpenServer(match);
				}
			}
		}
	});

	onDestroy(() => {
		if (typeof window !== 'undefined') {
			window.removeEventListener('keydown', handleWindowKeyDown);
			window.removeEventListener('beforeunload', handleBeforeUnload);
		}
	});
</script>

<svelte:head>
	<title>Terminal Workspace — Suar</title>
</svelte:head>

{#if !canConnect}
	<div
		class="mx-auto flex max-w-xl flex-col items-center justify-center gap-2 py-12 text-center"
		data-testid="terminal-workspace-denied"
	>
		<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
		<h1 class="text-lg font-semibold text-foreground">Access denied</h1>
		<p class="text-sm text-muted-foreground">
			You do not have permission to open terminal sessions.
		</p>
	</div>
{:else}
	<div
		class="flex h-[calc(100vh-5rem)] min-h-[540px] flex-col gap-2"
		data-testid="terminal-workspace"
	>
		<TerminalTabBar
			tabs={ws.tabs}
			layoutMode={ws.layoutMode}
			primaryTabId={ws.primaryTabId}
			secondaryTabId={ws.secondaryTabId}
			{pickerOpen}
			{canReadFiles}
			{sftpOpen}
			hasActiveTab={activeTab !== null}
			activeTabStatus={activeTab?.status ?? null}
			onSelectTab={handleSelectTab}
			onCloseTab={handleCloseTab}
			onToggleSplit={handleToggleSplit}
			onTogglePicker={handleTogglePicker}
			onToggleSftp={handleToggleSftp}
			onOpenQuickConnect={() => (quickConnectOpen = true)}
			onReconnectActive={handleReconnectActive}
		/>

		{#if limitNotice}
			<div
				class="flex items-center gap-2 rounded-lg border border-amber-700/35 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-800 dark:text-amber-300"
				role="status"
				data-testid="terminal-limit-banner"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{limitNotice}</span>
			</div>
		{/if}

		<div class="relative flex min-h-0 flex-1 gap-2">
			<TerminalServerPicker
				{servers}
				tabs={ws.tabs}
				loading={loadingServers}
				error={serversError}
				open={pickerOpen}
				onSelectServer={(srv) => handleOpenServer(srv)}
				onRefresh={() => void loadServers()}
				onClose={() => (pickerOpen = false)}
			/>

			<div class="flex min-h-0 min-w-0 flex-1 flex-col">
				{#if ws.tabs.length === 0}
					<div
						class="flex flex-1 flex-col items-center justify-center gap-3 rounded-lg border border-border bg-card p-6 text-center"
						data-testid="terminal-workspace-empty"
					>
						<TerminalIcon class="size-8 text-muted-foreground" aria-hidden="true" />
						<div class="space-y-1">
							<h1 class="text-base font-semibold text-foreground">Terminal Workspace</h1>
							<p class="text-xs text-muted-foreground">
								Select a server from the sidebar or use Quick Connect to open up to {MAX_TERMINAL_TABS} concurrent sessions.
							</p>
						</div>
						<button
							type="button"
							class="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground hover:bg-primary/90"
							onclick={() => (quickConnectOpen = true)}
						>
							<Search class="size-3.5" aria-hidden="true" />
							Quick Connect
						</button>
						<p class="text-[11px] text-muted-foreground">
							Shortcuts: <kbd class="rounded border border-border px-1">Ctrl+Shift+K</kbd> Quick Connect ·
							<kbd class="rounded border border-border px-1">Alt+1–8</kbd> Switch tabs
						</p>
					</div>
				{:else}
					<div
						class="grid min-h-0 flex-1 gap-2 {ws.layoutMode === 'split'
							? 'grid-cols-1 lg:grid-cols-2'
							: 'grid-cols-1'}"
						data-testid="terminal-panes-grid"
						data-layout-mode={ws.layoutMode}
					>
						{#each ws.tabs as tab (tab.tabId)}
							{@const visiblePrimary = isTabVisibleInPane(tab.tabId, 'primary')}
							{@const visibleSecondary = isTabVisibleInPane(tab.tabId, 'secondary')}
							{@const isVisible = visiblePrimary || visibleSecondary}
							{@const paneId: PaneId = visibleSecondary ? 'secondary' : 'primary'}
							{@const isFocusedPane = ws.layoutMode === 'split' && ws.activePane === paneId}
							<!-- svelte-ignore a11y_no_static_element_interactions -->
							<div
								class="relative min-h-0 min-w-0 rounded-lg {isVisible
									? ''
									: 'hidden'} {ws.layoutMode === 'split' && visiblePrimary
									? 'lg:col-start-1 lg:row-start-1'
									: ''} {ws.layoutMode === 'split' && visibleSecondary
									? 'lg:col-start-2 lg:row-start-1'
									: ''} {isFocusedPane ? 'ring-2 ring-primary/50' : ''}"
								data-testid="mounted-tab-{tab.tabId}"
								data-pane={visiblePrimary ? 'primary' : visibleSecondary ? 'secondary' : 'hidden'}
								data-visible={isVisible ? 'true' : 'false'}
								onmousedown={() => {
									if (ws.layoutMode === 'split' && isVisible) {
										ws = { ...ws, activePane: paneId };
									}
								}}
							>
								<TerminalSession
									bind:this={sessionRefs[tab.tabId]}
									serverId={tab.serverId}
									serverName={tab.serverName}
									active={isVisible}
									showHeader={ws.layoutMode === 'split'}
									onStatusChange={(s) => handleStatusChange(tab.tabId, s)}
								/>
							</div>
						{/each}

						{#if ws.layoutMode === 'split' && ws.secondaryTabId === null}
							<!-- svelte-ignore a11y_no_static_element_interactions -->
							<div
								class="relative min-h-0 min-w-0 rounded-lg lg:col-start-2 lg:row-start-1 {ws.activePane === 'secondary'
									? 'ring-2 ring-primary/50'
									: ''}"
								data-testid="terminal-pane-secondary"
								onmousedown={() => {
									ws = { ...ws, activePane: 'secondary' };
								}}
							>
								<div
									class="flex h-full flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border bg-card/50 p-6 text-center text-xs text-muted-foreground"
									data-testid="terminal-secondary-empty"
								>
									<p>Select a server from the picker or press Ctrl+Shift+K to open a session here.</p>
								</div>
							</div>
						{/if}
					</div>
				{/if}
			</div>

			{#if canReadFiles && activeTab}
				<TerminalSftpDrawer
					serverId={activeTab.serverId}
					serverName={activeTab.serverName}
					open={sftpOpen}
					canWrite={canWriteFiles}
					onClose={() => {
						sftpOpen = false;
						void syncVisibleLayouts();
					}}
				/>
			{/if}
		</div>

		<TerminalQuickConnectModal
			open={quickConnectOpen}
			tabs={ws.tabs}
			{servers}
			onClose={() => (quickConnectOpen = false)}
			onSelectTab={handleSelectTab}
			onSelectServer={(srv) => handleOpenServer(srv)}
		/>
	</div>
{/if}
