<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		AlertCircle,
		CheckCircle2,
		Edit,
		FolderOpen,
		LayoutGrid,
		List,
		Loader2,
		Plus,
		RefreshCw,
		ScrollText,
		Search,
		Server as ServerIcon,
		ShieldAlert,
		ShieldCheck,
		Terminal,
		XCircle
	} from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import AlertSnoozeModal from '$lib/components/alerts/AlertSnoozeModal.svelte';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { getNetworkSummary, type ServerNetworkSummaryItem } from '$lib/api/network';
	import {
		bulkAssignGroup,
		bulkDeleteServers,
		bulkSetFleetVisibility,
		bulkSnoozeServers,
		bulkUpdateTags
	} from '$lib/api/servers-bulk';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import {
		ApiError,
		getFleetOverview,
		listGroups,
		listServers,
		listTags,
		testServer,
		type CurrentUserWithPermissions,
		type Group,
		type ServerResponse,
		type Tag,
		type TestResultResponse
	} from '$lib/api/client';
	import { hasPermission } from '$lib/auth/permissions';

	const VIEW_MODE_STORAGE_KEY = 'suar:servers:view-mode';
	type ServerStatusFilter = 'all' | 'reachable' | 'unreachable' | 'unknown';

	let servers = $state<ServerResponse[]>([]);
	let groups = $state<Group[]>([]);
	let tags = $state<Tag[]>([]);
	let serverOrgMeta = $state<
		Record<number, { groups: Array<{ id: number; name: string }>; tags: Array<{ id: number; name: string }> }>
	>({});
	let networkSummaryByServer = $state<Record<number, ServerNetworkSummaryItem>>({});
	let loading = $state(true);
	let error = $state<string | null>(null);
	let requestSeq = 0;
	let requestController: AbortController | null = null;
	let destroyed = false;
	let testingId = $state<number | null>(null);
	let testFeedback = $state<Record<number, TestResultResponse>>({});
	let searchQuery = $state('');
	let selectedGroupId = $state('');
	let selectedTagId = $state('');
	let selectedStatus = $state<ServerStatusFilter>('all');
	let viewMode = $state<'list' | 'grid'>('list');

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canCreate = $derived(hasPermission(currentUser, 'servers.create'));
	const canConnect = $derived(hasPermission(currentUser, 'servers.connect'));
	const canReadLogs = $derived(hasPermission(currentUser, 'logs.read'));
	const canReadFiles = $derived(hasPermission(currentUser, 'files.read'));
	const canUpdate = $derived(hasPermission(currentUser, 'servers.update'));
	const canOrganize = $derived(hasPermission(currentUser, 'servers.organize'));
	const canManageAlerts = $derived(hasPermission(currentUser, 'alerts.manage'));
	const canDelete = $derived(hasPermission(currentUser, 'servers.delete'));
	const canBulkSelect = $derived(canUpdate || canOrganize || canManageAlerts || canDelete);
	const hasRowActions = $derived(canConnect || canReadLogs || canReadFiles || canUpdate);

	let selectedIds = $state<number[]>([]);
	let bulkNotice = $state<string | null>(null);
	let bulkError = $state<string | null>(null);
	let bulkBusy = $state(false);
	let bulkSnoozeOpen = $state(false);
	let bulkGroupOpen = $state(false);
	let bulkGroupTarget = $state<string>('');
	let bulkTagsOpen = $state(false);
	let bulkAddTagIds = $state<number[]>([]);
	let bulkRemoveTagIds = $state<number[]>([]);
	let bulkDeleteOpen = $state(false);
	const selectedServers = $derived(servers.filter((s) => selectedIds.includes(s.id)));

	function toggleServerSelection(id: number): void {
		if (selectedIds.includes(id)) {
			selectedIds = selectedIds.filter((x) => x !== id);
		} else {
			selectedIds = [...selectedIds, id];
		}
	}

	function toggleSelectAllVisible(): void {
		if (allVisibleSelected) {
			selectedIds = selectedIds.filter((id) => !visibleIds.includes(id));
		} else {
			const merged = new Set([...selectedIds, ...visibleIds]);
			selectedIds = Array.from(merged);
		}
	}

	function clearSelection(): void {
		selectedIds = [];
	}

	function pruneStaleSelections(nextServers: ServerResponse[]): void {
		const valid = new Set(nextServers.map((s) => s.id));
		selectedIds = selectedIds.filter((id) => valid.has(id));
	}

	async function runBulkAction(fn: () => Promise<string>): Promise<void> {
		if (bulkBusy || selectedIds.length === 0) return;
		bulkBusy = true;
		bulkError = null;
		bulkNotice = null;
		try {
			const msg = await fn();
			bulkNotice = msg;
			selectedIds = [];
			bulkSnoozeOpen = false;
			bulkGroupOpen = false;
			bulkTagsOpen = false;
			bulkDeleteOpen = false;
			await load();
		} catch (err) {
			bulkError = err instanceof Error ? err.message : 'Bulk action failed.';
		} finally {
			bulkBusy = false;
		}
	}

	function toggleTagId(list: number[], id: number): number[] {
		return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
	}

	const groupOptions = $derived([
		{ value: '', label: 'All groups' },
		...groups.map((g) => ({ value: String(g.id), label: g.name }))
	]);
	const tagOptions = $derived([
		{ value: '', label: 'All tags' },
		...tags.map((t) => ({ value: String(t.id), label: t.name }))
	]);
	const STATUS_OPTIONS = [
		{ value: 'all', label: 'All statuses' },
		{ value: 'reachable', label: 'Reachable' },
		{ value: 'unreachable', label: 'Unreachable' },
		{ value: 'unknown', label: 'Unknown' }
	];

	const hasActiveFilters = $derived(
		searchQuery.trim() !== '' ||
			selectedGroupId !== '' ||
			selectedTagId !== '' ||
			selectedStatus !== 'all'
	);

	const filteredServers = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		const gid = selectedGroupId ? Number(selectedGroupId) : null;
		const tid = selectedTagId ? Number(selectedTagId) : null;

		return servers.filter((s) => {
			if (selectedStatus !== 'all' && s.status !== selectedStatus) return false;
			if (gid !== null) {
				const meta = serverOrgMeta[s.id];
				if (!meta || !meta.groups.some((g) => g.id === gid)) return false;
			}
			if (tid !== null) {
				const meta = serverOrgMeta[s.id];
				if (!meta || !meta.tags.some((t) => t.id === tid)) return false;
			}
			if (!q) return true;
			return (
				s.name.toLowerCase().includes(q) ||
				s.hostname.toLowerCase().includes(q) ||
				s.username.toLowerCase().includes(q) ||
				(s.os?.toLowerCase().includes(q) ?? false)
			);
		});
	});

	const visibleIds = $derived(filteredServers.map((s) => s.id));
	const selectedVisibleCount = $derived(
		visibleIds.filter((id) => selectedIds.includes(id)).length
	);
	const allVisibleSelected = $derived(
		visibleIds.length > 0 && selectedVisibleCount === visibleIds.length
	);
	const someVisibleSelected = $derived(
		selectedVisibleCount > 0 && selectedVisibleCount < visibleIds.length
	);

	function setViewMode(mode: 'list' | 'grid') {
		viewMode = mode;
		try {
			window.localStorage?.setItem(VIEW_MODE_STORAGE_KEY, mode);
		} catch {
			// Ignore storage errors
		}
	}

	function clearFilters() {
		searchQuery = '';
		selectedGroupId = '';
		selectedTagId = '';
		selectedStatus = 'all';
	}

	async function load() {
		const seq = ++requestSeq;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		loading = true;
		error = null;
		try {
			const [srvList, fleetRes, groupList, tagList, netSummary] = await Promise.all([
				listServers(undefined, { signal: controller.signal }),
				typeof getFleetOverview === 'function'
					? getFleetOverview({ pageSize: 100 }, undefined, { signal: controller.signal }).catch(() => null)
					: Promise.resolve(null),
				typeof listGroups === 'function'
					? listGroups(undefined, { signal: controller.signal }).catch(() => [])
					: Promise.resolve([]),
				typeof listTags === 'function'
					? listTags(undefined, { signal: controller.signal }).catch(() => [])
					: Promise.resolve([]),
				typeof getNetworkSummary === 'function'
					? getNetworkSummary(undefined, { signal: controller.signal }).catch(() => null)
					: Promise.resolve(null)
			]);
			if (seq !== requestSeq || destroyed) return;
			servers = srvList;
			pruneStaleSelections(srvList);
			groups = groupList;
			tags = tagList;
			if (netSummary?.items) {
				const byServer: Record<number, ServerNetworkSummaryItem> = {};
				for (const item of netSummary.items) {
					byServer[item.serverId] = item;
				}
				networkSummaryByServer = byServer;
			}
			if (fleetRes) {
				const allFleetRows = [...(fleetRes.servers ?? [])];
				const totalFleet = fleetRes.pagination?.total ?? allFleetRows.length;
				const pageSize = fleetRes.pagination?.pageSize || 100;
				const totalPages = fleetRes.pagination?.totalPages ?? Math.ceil(totalFleet / pageSize);
				if (totalPages > 1 && typeof getFleetOverview === 'function') {
					const BATCH_SIZE = 4;
					for (let startPage = 2; startPage <= totalPages; startPage += BATCH_SIZE) {
						const endPage = Math.min(totalPages, startPage + BATCH_SIZE - 1);
						const pageNums: number[] = [];
						for (let p = startPage; p <= endPage; p++) {
							pageNums.push(p);
						}
						const extraPages = await Promise.all(
							pageNums.map((p) =>
								getFleetOverview({ page: p, pageSize }, undefined, {
									signal: controller.signal
								}).catch(() => null)
							)
						);
						if (seq !== requestSeq || destroyed) return;
						for (const pageRes of extraPages) {
							if (pageRes?.servers) {
								allFleetRows.push(...pageRes.servers);
							}
						}
					}
				}
				const meta: Record<
					number,
					{ groups: Array<{ id: number; name: string }>; tags: Array<{ id: number; name: string }> }
				> = {};
				for (const row of allFleetRows) {
					meta[row.id] = {
						groups: (row.groups ?? []).map((g) => ({ id: g.id, name: g.name })),
						tags: (row.tags ?? []).map((t) => ({ id: t.id, name: t.name }))
					};
				}
				serverOrgMeta = meta;
			}
		} catch (e) {
			if (seq !== requestSeq || destroyed) return;
			if (e instanceof ApiError && e.code === 'aborted') return;
			if (e instanceof ApiError && e.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = e instanceof ApiError ? e.message : 'Failed to load servers.';
		} finally {
			if (seq === requestSeq && !destroyed) {
				loading = false;
			}
		}
	}

	async function handleTest(server: ServerResponse) {
		if (testingId !== null) return;
		testingId = server.id;
		try {
			const res = await testServer(server.id);
			testFeedback[server.id] = res;
			// Refresh list in background to update status / specs
			const updated = await listServers();
			servers = updated;
		} catch (e) {
			error = e instanceof ApiError ? e.message : 'Connectivity test failed.';
		} finally {
			testingId = null;
		}
	}

	function statusVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'reachable':
				return 'default';
			case 'unreachable':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	function hostKeyVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'trusted':
				return 'secondary';
			case 'changed':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	function credentialVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'ok':
				return 'secondary';
			case 'unavailable':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	onMount(() => {
		try {
			const stored = window.localStorage?.getItem(VIEW_MODE_STORAGE_KEY);
			if (stored === 'list' || stored === 'grid') {
				viewMode = stored;
			}
		} catch {
			// Ignore storage errors
		}
		void load();
		return () => {
			destroyed = true;
			requestSeq++;
			requestController?.abort();
		};
	});
</script>

<svelte:head>
	<title>Servers · Suar</title>
</svelte:head>

<div class="w-full space-y-4">
	<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Servers</h1>
			<p class="mt-0.5 text-sm text-muted-foreground">Managed Linux server inventory and connection status.</p>
		</div>
		<div class="flex items-center gap-2">
			<Button variant="outline" size="sm" onclick={load} disabled={loading}>
				<RefreshCw class="size-4 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				Refresh
			</Button>
			{#if canCreate}
				<Button size="sm" onclick={() => goto('/servers/new')}>
					<Plus class="size-4" aria-hidden="true" />
					Add Server
				</Button>
			{/if}
		</div>
	</div>

	{#if error}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{/if}

	{#if loading && servers.length === 0}
		<div class="flex items-center justify-center rounded-lg border border-border bg-card py-16">
			<div class="flex items-center gap-2 text-sm text-muted-foreground">
				<Loader2 class="size-5 animate-spin" aria-hidden="true" />
				<span>Loading server inventory...</span>
			</div>
		</div>
	{:else if servers.length === 0}
		<Card.Root>
			<Card.Content class="flex flex-col items-center justify-center py-16 text-center">
				<div class="mb-4 rounded-full bg-muted p-3 text-muted-foreground">
					<ServerIcon class="size-6" aria-hidden="true" />
				</div>
				{#if currentUser?.accessScope === 'restricted'}
					<h2 class="text-lg font-medium">No servers assigned to your scope</h2>
					<p class="mt-1 max-w-md text-sm text-muted-foreground">
						Your account has restricted server access and currently matches no servers. Contact an administrator to assign server groups or tags.
					</p>
				{:else if !canCreate}
					<h2 class="text-lg font-medium">No servers registered yet.</h2>
				{:else}
					<h2 class="text-lg font-medium">No servers registered</h2>
					<p class="mt-1 max-w-md text-sm text-muted-foreground">
						Add your remote Linux servers to monitor reachability, verify SSH host keys, and inspect system capabilities.
					</p>
					<Button class="mt-6" size="sm" onclick={() => goto('/servers/new')}>
						<Plus class="size-4" aria-hidden="true" />
						Add Server
					</Button>
				{/if}
			</Card.Content>
		</Card.Root>
	{:else}
		<div class="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
			<div class="flex flex-1 flex-wrap items-center gap-2">
				<div class="relative w-full sm:max-w-xs">
					<label class="sr-only" for="servers-search">Filter servers</label>
					<Search class="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground" aria-hidden="true" />
					<input
						id="servers-search"
						type="search"
						bind:value={searchQuery}
						placeholder="Filter by name, host, user, OS..."
						class="h-8 w-full rounded-md border border-input bg-card pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>

				<label class="sr-only" for="servers-group-filter">Group</label>
				<Select
					id="servers-group-filter"
					aria-label="Group"
					class="max-w-[11rem]"
					options={groupOptions}
					value={selectedGroupId}
					onchange={(val) => (selectedGroupId = val)}
				/>

				<label class="sr-only" for="servers-tag-filter">Tag</label>
				<Select
					id="servers-tag-filter"
					aria-label="Tag"
					class="max-w-[11rem]"
					options={tagOptions}
					value={selectedTagId}
					onchange={(val) => (selectedTagId = val)}
				/>

				<label class="sr-only" for="servers-status-filter">Status</label>
				<Select
					id="servers-status-filter"
					aria-label="Status"
					class="max-w-[10rem]"
					options={STATUS_OPTIONS}
					value={selectedStatus}
					onchange={(val) => (selectedStatus = val as ServerStatusFilter)}
				/>

				{#if hasActiveFilters}
					<Button type="button" size="sm" variant="ghost" onclick={clearFilters}>
						Clear filters
					</Button>
				{/if}
			</div>

			<div class="flex items-center justify-between gap-3 lg:justify-end">
				<div class="text-xs tabular-nums text-muted-foreground">
					{filteredServers.length === servers.length
						? `${servers.length} server${servers.length === 1 ? '' : 's'}`
						: `${filteredServers.length} of ${servers.length} servers`}
				</div>

				<div
					role="group"
					aria-label="View mode"
					class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5"
				>
					<button
						type="button"
						aria-label="List view"
						aria-pressed={viewMode === 'list'}
						onclick={() => setViewMode('list')}
						class={`inline-flex items-center gap-1 rounded-xs px-2 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							viewMode === 'list'
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						<List class="size-3.5" aria-hidden="true" />
						<span>List</span>
					</button>
					<button
						type="button"
						aria-label="Grid view"
						aria-pressed={viewMode === 'grid'}
						onclick={() => setViewMode('grid')}
						class={`inline-flex items-center gap-1 rounded-xs px-2 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							viewMode === 'grid'
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						<LayoutGrid class="size-3.5" aria-hidden="true" />
						<span>Grid</span>
					</button>
				</div>
			</div>
		</div>

		{#if bulkNotice}
			<div
				role="status"
				data-testid="bulk-action-notice"
				class="flex items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-200"
			>
				<span>{bulkNotice}</span>
				<button type="button" class="text-[11px] underline" onclick={() => (bulkNotice = null)}>Dismiss</button>
			</div>
		{/if}

		{#if bulkError}
			<div
				role="alert"
				data-testid="bulk-action-error"
				class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<span>{bulkError}</span>
				<button type="button" class="text-[11px] underline" onclick={() => (bulkError = null)}>Dismiss</button>
			</div>
		{/if}

		{#if canBulkSelect && selectedIds.length > 0}
			<div
				data-testid="servers-bulk-bar"
				class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3.5 py-2 text-xs"
			>
				<div class="flex items-center gap-2">
					<span class="font-semibold text-foreground tabular-nums">{selectedIds.length} selected</span>
					<button
						type="button"
						class="text-muted-foreground underline hover:text-foreground"
						onclick={clearSelection}
					>
						Clear
					</button>
				</div>
				<div class="flex flex-wrap items-center gap-1.5">
					{#if canManageAlerts}
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-7 px-2.5 text-xs"
							disabled={bulkBusy}
							onclick={() => (bulkSnoozeOpen = true)}
						>
							Snooze alerts
						</Button>
					{/if}
					{#if canUpdate}
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-7 px-2.5 text-xs"
							disabled={bulkBusy}
							onclick={() =>
								void runBulkAction(async () => {
									const res = await bulkSetFleetVisibility(selectedIds, true);
									return `Hidden ${res.affected} server${res.affected === 1 ? '' : 's'} from Fleet.`;
								})}
						>
							Hide from Fleet
						</Button>
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-7 px-2.5 text-xs"
							disabled={bulkBusy}
							onclick={() =>
								void runBulkAction(async () => {
									const res = await bulkSetFleetVisibility(selectedIds, false);
									return `Shown ${res.affected} server${res.affected === 1 ? '' : 's'} in Fleet.`;
								})}
						>
							Show in Fleet
						</Button>
					{/if}
					{#if canOrganize}
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-7 px-2.5 text-xs"
							disabled={bulkBusy}
							onclick={() => {
								bulkGroupTarget = '';
								bulkGroupOpen = true;
							}}
						>
							Assign Group
						</Button>
						<Button
							type="button"
							variant="outline"
							size="sm"
							class="h-7 px-2.5 text-xs"
							disabled={bulkBusy}
							onclick={() => {
								bulkAddTagIds = [];
								bulkRemoveTagIds = [];
								bulkTagsOpen = true;
							}}
						>
							Manage Tags
						</Button>
					{/if}
					{#if canDelete}
						<Button
							type="button"
							variant="destructive"
							size="sm"
							class="h-7 px-2.5 text-xs"
							disabled={bulkBusy}
							onclick={() => {
								bulkError = null;
								bulkDeleteOpen = true;
							}}
						>
							Delete
						</Button>
					{/if}
				</div>
			</div>
		{/if}

		{#if filteredServers.length === 0}
			<div class="rounded-lg border border-border bg-card px-6 py-12 text-center">
				<p class="text-sm font-medium">
					{searchQuery.trim() ? `No servers match "${searchQuery.trim()}"` : 'No servers match these filters'}
				</p>
				<p class="mt-1 text-sm text-muted-foreground">Try adjusting the search query, group, tag, or status filter.</p>
				<div class="mt-4">
					<Button size="sm" variant="outline" onclick={clearFilters}>Clear filter</Button>
				</div>
			</div>
		{:else if viewMode === 'grid'}
			<div class="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3" data-testid="servers-grid">
				{#each filteredServers as s (s.id)}
					{@const org = serverOrgMeta[s.id]}
					<Card.Root class="flex flex-col justify-between">
						<Card.Content class="space-y-3 p-4">
							<div class="flex items-start justify-between gap-2">
								<div class="min-w-0">
									<a
										href="/servers/{s.id}"
										class="block truncate text-sm font-semibold text-foreground transition-colors hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										{s.name}
									</a>
									<div class="mt-0.5 truncate font-mono text-xs text-muted-foreground">
										{s.username}@{s.hostname}:{s.port}
									</div>
								</div>
								<Badge
									variant={statusVariant(s.status)}
									class={s.status === 'reachable'
										? 'shrink-0 border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
										: 'shrink-0'}
								>
									{#if s.status === 'reachable'}
										<CheckCircle2 class="mr-1 size-3" aria-hidden="true" />
									{:else if s.status === 'unreachable'}
										<XCircle class="mr-1 size-3" aria-hidden="true" />
									{/if}
									{s.status}
								</Badge>
							</div>

							<div class="flex flex-wrap items-center gap-1.5">
								<Badge
									variant={hostKeyVariant(s.hostKeyStatus)}
									class={s.hostKeyStatus === 'trusted'
										? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/25 dark:bg-emerald-500/15 dark:text-emerald-300'
										: ''}
								>
									{#if s.hostKeyStatus === 'trusted'}
										<ShieldCheck class="mr-1 size-3" aria-hidden="true" />
									{:else if s.hostKeyStatus === 'changed'}
										<ShieldAlert class="mr-1 size-3" aria-hidden="true" />
									{/if}
									{s.hostKeyStatus}
								</Badge>
								<Badge variant={credentialVariant(s.credentialStatus)}>
									{s.credentialStatus === 'ok' ? 'configured' : s.credentialStatus}
								</Badge>
								{#if s.jumpHostName}
									<span class="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
										via {s.jumpHostName}
									</span>
								{/if}
								{#if networkSummaryByServer[s.id]?.driftPortCount > 0}
									<Badge
										variant="outline"
										data-testid="server-network-drift-badge-{s.id}"
										class="border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] text-amber-800 dark:text-amber-300"
									>
										Port drift ({networkSummaryByServer[s.id].driftPortCount})
									</Badge>
								{/if}
								{#if networkSummaryByServer[s.id]?.firewallStatus === 'inactive'}
									<Badge
										variant="outline"
										data-testid="server-network-fw-badge-{s.id}"
										class="border-destructive/30 bg-destructive/10 px-1.5 py-0 text-[10px] text-destructive"
									>
										Firewall off
									</Badge>
								{/if}
							</div>

							<div class="text-xs text-muted-foreground">
								{#if s.os}
									<span>{s.os} ({s.architecture ?? 'unknown'})</span>
								{:else}
									<span class="text-muted-foreground">OS not detected</span>
								{/if}
							</div>

							{#if org && (org.groups.length > 0 || org.tags.length > 0)}
								<div class="flex flex-wrap items-center gap-1">
									{#each org.groups as g (g.id)}
										<Badge variant="secondary" class="px-1.5 py-0 text-[10px] font-normal">
											{g.name}
										</Badge>
									{/each}
									{#each org.tags as t (t.id)}
										<Badge variant="outline" class="px-1.5 py-0 text-[10px] font-normal">
											#{t.name}
										</Badge>
									{/each}
								</div>
							{/if}

							{#if testFeedback[s.id]}
								<div class="text-[11px] text-muted-foreground">
									{testFeedback[s.id].reason} (<span class="font-mono tabular-nums">{testFeedback[s.id].latencyMs} ms</span>)
								</div>
							{/if}
						</Card.Content>

						{#if hasRowActions}
							<div class="flex flex-wrap items-center justify-end gap-1.5 border-t border-border bg-muted/20 px-4 py-2.5">
								{#if canConnect}
									<Button
										variant="outline"
										size="sm"
										class="h-7 px-2.5 text-xs"
										onclick={() => handleTest(s)}
										disabled={testingId === s.id}
									>
										{testingId === s.id ? 'Testing...' : 'Test'}
									</Button>
									<a
										href={`/servers/${s.id}/terminal`}
										title="Terminal"
										aria-label="Terminal"
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<Terminal class="size-3.5" aria-hidden="true" />
									</a>
								{/if}
								{#if canReadLogs}
									<a
										href={`/servers/${s.id}/logs`}
										title="Logs"
										aria-label="Logs"
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<ScrollText class="size-3.5" aria-hidden="true" />
									</a>
								{/if}
								{#if canReadFiles}
									<a
										href={`/servers/${s.id}/files`}
										title="Files"
										aria-label="Files"
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<FolderOpen class="size-3.5" aria-hidden="true" />
									</a>
								{/if}
								{#if canUpdate}
									<a
										href={`/servers/${s.id}/edit`}
										title="Edit"
										aria-label="Edit"
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<Edit class="size-3.5" aria-hidden="true" />
									</a>
								{/if}
							</div>
						{/if}
					</Card.Root>
				{/each}
			</div>
		{:else}
			<div class="overflow-hidden rounded-lg border border-border bg-card">
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm">
						<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
							<tr>
								{#if canBulkSelect}
									<th scope="col" class="w-10 px-4 py-2.5">
										<input
											type="checkbox"
											aria-label="Select all visible servers"
											data-testid="servers-select-all"
											checked={allVisibleSelected}
											indeterminate={someVisibleSelected}
											onchange={toggleSelectAllVisible}
											class="size-3.5 rounded border-input"
										/>
									</th>
								{/if}
								<th scope="col" class="px-4 py-2.5 font-medium">Server</th>
								<th scope="col" class="px-4 py-2.5 font-medium">Endpoint</th>
								<th scope="col" class="px-4 py-2.5 font-medium">Status</th>
								<th scope="col" class="px-4 py-2.5 font-medium">Host Key</th>
								<th scope="col" class="px-4 py-2.5 font-medium">Credentials</th>
								<th scope="col" class="px-4 py-2.5 font-medium">OS / Arch</th>
								{#if hasRowActions}
									<th scope="col" class="px-4 py-2.5 text-right font-medium">Actions</th>
								{/if}
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each filteredServers as s (s.id)}
								<tr class="transition-colors hover:bg-muted/20">
									{#if canBulkSelect}
										<td class="w-10 px-4 py-2.5">
											<input
												type="checkbox"
												aria-label={`Select ${s.name}`}
												data-testid={`server-select-${s.id}`}
												checked={selectedIds.includes(s.id)}
												onchange={() => toggleServerSelection(s.id)}
												class="size-3.5 rounded border-input"
											/>
										</td>
									{/if}
									<td class="px-4 py-2.5">
										<a
											href="/servers/{s.id}"
											class="font-medium text-foreground transition-colors hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										>
											{s.name}
										</a>
										{#if networkSummaryByServer[s.id]?.driftPortCount > 0 || networkSummaryByServer[s.id]?.firewallStatus === 'inactive'}
											<div class="mt-0.5 flex flex-wrap items-center gap-1">
												{#if networkSummaryByServer[s.id]?.driftPortCount > 0}
													<Badge
														variant="outline"
														data-testid="server-network-drift-badge-{s.id}"
														class="border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] text-amber-800 dark:text-amber-300"
													>
														Port drift ({networkSummaryByServer[s.id].driftPortCount})
													</Badge>
												{/if}
												{#if networkSummaryByServer[s.id]?.firewallStatus === 'inactive'}
													<Badge
														variant="outline"
														data-testid="server-network-fw-badge-{s.id}"
														class="border-destructive/30 bg-destructive/10 px-1.5 py-0 text-[10px] text-destructive"
													>
														Firewall off
													</Badge>
												{/if}
											</div>
										{/if}
									</td>
									<td class="px-4 py-2.5 font-mono text-xs text-muted-foreground">
										<div>{s.username}@{s.hostname}:{s.port}</div>
										{#if s.jumpHostName}
											<div
												data-testid="server-jump-host-badge-{s.id}"
												class="mt-0.5 inline-flex max-w-[12rem] items-center truncate rounded bg-muted px-1.5 py-0.5 font-sans text-[10px] font-medium text-muted-foreground"
												title={`Via jump host: ${s.jumpHostName}`}
											>
												via {s.jumpHostName}
											</div>
										{/if}
									</td>
									<td class="px-4 py-2.5">
										<Badge
											variant={statusVariant(s.status)}
											class={s.status === 'reachable'
												? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
												: ''}
										>
											{#if s.status === 'reachable'}
												<CheckCircle2 class="mr-1 size-3" aria-hidden="true" />
											{:else if s.status === 'unreachable'}
												<XCircle class="mr-1 size-3" aria-hidden="true" />
											{/if}
											{s.status}
										</Badge>
										{#if testFeedback[s.id]}
											<div class="mt-1 text-[11px] text-muted-foreground">
												{testFeedback[s.id].reason} (<span class="font-mono tabular-nums">{testFeedback[s.id].latencyMs} ms</span>)
											</div>
										{/if}
									</td>
									<td class="px-4 py-2.5">
										<Badge
											variant={hostKeyVariant(s.hostKeyStatus)}
											class={s.hostKeyStatus === 'trusted'
												? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/25 dark:bg-emerald-500/15 dark:text-emerald-300'
												: ''}
										>
											{#if s.hostKeyStatus === 'trusted'}
												<ShieldCheck class="mr-1 size-3" aria-hidden="true" />
											{:else if s.hostKeyStatus === 'changed'}
												<ShieldAlert class="mr-1 size-3" aria-hidden="true" />
											{/if}
											{s.hostKeyStatus}
										</Badge>
									</td>
									<td class="px-4 py-2.5">
										<Badge variant={credentialVariant(s.credentialStatus)}>
											{s.credentialStatus === 'ok' ? 'configured' : s.credentialStatus}
										</Badge>
									</td>
									<td class="px-4 py-2.5 text-xs text-muted-foreground">
										{#if s.os}
											<span>{s.os} ({s.architecture ?? 'unknown'})</span>
										{:else}
											<span class="text-muted-foreground/60">Not detected</span>
										{/if}
									</td>
									{#if hasRowActions}
										<td class="px-4 py-2.5 text-right whitespace-nowrap">
											<div class="inline-flex items-center justify-end gap-1.5">
												{#if canConnect}
													<Button
														variant="outline"
														size="sm"
														class="h-7 px-2.5 text-xs"
														onclick={() => handleTest(s)}
														disabled={testingId === s.id}
													>
														{#if testingId === s.id}
															<Loader2 class="size-3 animate-spin" aria-hidden="true" />
															<span>Testing...</span>
														{:else}
															<span>Test</span>
														{/if}
													</Button>
													<a
														href={`/servers/${s.id}/terminal`}
														title="Terminal"
														aria-label="Terminal"
														class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
													>
														<Terminal class="size-3.5" aria-hidden="true" />
														<span class="sr-only">Terminal</span>
													</a>
												{/if}
												{#if canReadLogs}
													<a
														href={`/servers/${s.id}/logs`}
														title="Logs"
														aria-label="Logs"
														class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
													>
														<ScrollText class="size-3.5" aria-hidden="true" />
														<span class="sr-only">Logs</span>
													</a>
												{/if}
												{#if canReadFiles}
													<a
														href={`/servers/${s.id}/files`}
														title="Files"
														aria-label="Files"
														class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
													>
														<FolderOpen class="size-3.5" aria-hidden="true" />
														<span class="sr-only">Files</span>
													</a>
												{/if}
												{#if canUpdate}
													<a
														href={`/servers/${s.id}/edit`}
														title="Edit"
														aria-label="Edit"
														class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
													>
														<Edit class="size-3.5" aria-hidden="true" />
														<span class="sr-only">Edit</span>
													</a>
												{/if}
											</div>
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</div>
		{/if}
	{/if}
</div>

<AlertSnoozeModal
	open={bulkSnoozeOpen}
	scopeType="server"
	targetId={0}
	targetName={`${selectedIds.length} servers`}
	descriptionOverride={`Suppress alert notifications for ${selectedIds.length} selected server${selectedIds.length === 1 ? '' : 's'}. Monitoring continues in the background.`}
	busy={bulkBusy}
	onClose={() => (bulkSnoozeOpen = false)}
	onSubmit={({ durationMinutes, reason }) =>
		void runBulkAction(async () => {
			const res = await bulkSnoozeServers(selectedIds, durationMinutes, reason);
			return `Snoozed alerts for ${res.affected} server${res.affected === 1 ? '' : 's'}.`;
		})}
/>

<ModalShell
	open={bulkGroupOpen}
	title="Assign group"
	descriptionText={`Set group membership for ${selectedIds.length} selected server${selectedIds.length === 1 ? '' : 's'}.`}
	size="sm"
	busy={bulkBusy}
	testId="bulk-group-modal"
	onClose={() => (bulkGroupOpen = false)}
>
	<form
		autocomplete="off"
		onsubmit={(e) => {
			e.preventDefault();
			const groupId = bulkGroupTarget ? Number(bulkGroupTarget) : null;
			void runBulkAction(async () => {
				const res = await bulkAssignGroup(selectedIds, groupId);
				return groupId === null
					? `Cleared group for ${res.affected} server${res.affected === 1 ? '' : 's'}.`
					: `Updated group for ${res.affected} server${res.affected === 1 ? '' : 's'}.`;
			});
		}}
	>
		<Card.Content class="space-y-3 px-5 py-4">
			<label for="bulk-group-select" class="block text-xs font-medium text-foreground">Group</label>
			<Select
				id="bulk-group-select"
				aria-label="Group"
				value={bulkGroupTarget}
				disabled={bulkBusy}
				options={[
					{ value: '', label: 'No group' },
					...groups.map((g) => ({ value: String(g.id), label: g.name }))
				]}
				onchange={(val) => (bulkGroupTarget = val)}
			/>
		</Card.Content>
		<Card.Footer class="justify-end gap-2 border-t border-border px-5 py-3.5">
			<Button type="button" variant="outline" size="sm" disabled={bulkBusy} onclick={() => (bulkGroupOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" size="sm" disabled={bulkBusy}>Apply group</Button>
		</Card.Footer>
	</form>
</ModalShell>

<ModalShell
	open={bulkTagsOpen}
	title="Manage tags"
	descriptionText={`Add or remove tags for ${selectedIds.length} selected server${selectedIds.length === 1 ? '' : 's'}.`}
	size="md"
	busy={bulkBusy}
	testId="bulk-tags-modal"
	onClose={() => (bulkTagsOpen = false)}
>
	<form
		autocomplete="off"
		onsubmit={(e) => {
			e.preventDefault();
			if (bulkAddTagIds.length === 0 && bulkRemoveTagIds.length === 0) {
				bulkError = 'Select at least one tag to add or remove.';
				return;
			}
			void runBulkAction(async () => {
				const res = await bulkUpdateTags(selectedIds, bulkAddTagIds, bulkRemoveTagIds);
				return `Updated tags for ${res.affected} server${res.affected === 1 ? '' : 's'}.`;
			});
		}}
	>
		<Card.Content class="space-y-4 px-5 py-4 text-xs">
			{#if tags.length === 0}
				<p class="text-muted-foreground">No tags available yet.</p>
			{:else}
				<div class="space-y-1.5">
					<p class="font-medium text-foreground">Add tags</p>
					<div class="flex flex-wrap gap-1.5">
						{#each tags as t (t.id)}
							<button
								type="button"
								onclick={() => (bulkAddTagIds = toggleTagId(bulkAddTagIds, t.id))}
								class="rounded-md border px-2.5 py-1 text-xs {bulkAddTagIds.includes(t.id)
									? 'border-primary bg-primary text-primary-foreground'
									: 'border-border bg-background text-foreground hover:bg-muted'}"
							>
								+ {t.name}
							</button>
						{/each}
					</div>
				</div>
				<div class="space-y-1.5">
					<p class="font-medium text-foreground">Remove tags</p>
					<div class="flex flex-wrap gap-1.5">
						{#each tags as t (t.id)}
							<button
								type="button"
								onclick={() => (bulkRemoveTagIds = toggleTagId(bulkRemoveTagIds, t.id))}
								class="rounded-md border px-2.5 py-1 text-xs {bulkRemoveTagIds.includes(t.id)
									? 'border-destructive bg-destructive text-destructive-foreground'
									: 'border-border bg-background text-foreground hover:bg-muted'}"
							>
								− {t.name}
							</button>
						{/each}
					</div>
				</div>
			{/if}
		</Card.Content>
		<Card.Footer class="justify-end gap-2 border-t border-border px-5 py-3.5">
			<Button type="button" variant="outline" size="sm" disabled={bulkBusy} onclick={() => (bulkTagsOpen = false)}>
				Cancel
			</Button>
			<Button type="submit" size="sm" disabled={bulkBusy || tags.length === 0}>Apply tags</Button>
		</Card.Footer>
	</form>
</ModalShell>

<ModalShell
	open={bulkDeleteOpen}
	title="Delete selected servers"
	descriptionText={`Permanently delete ${selectedIds.length} server${selectedIds.length === 1 ? '' : 's'}? This cannot be undone.`}
	size="sm"
	busy={bulkBusy}
	testId="bulk-delete-modal"
	onClose={() => {
		bulkDeleteOpen = false;
		bulkError = null;
	}}
>
	<Card.Content class="max-h-64 space-y-3 overflow-y-auto px-5 py-4 text-xs">
		{#if bulkError}
			<div
				role="alert"
				data-testid="bulk-delete-error"
				class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				{bulkError}
			</div>
		{/if}
		<ul class="list-disc space-y-1 pl-4 font-mono text-foreground">
			{#each selectedServers as s (s.id)}
				<li>{s.name} ({s.hostname})</li>
			{/each}
		</ul>
	</Card.Content>
	<Card.Footer class="justify-end gap-2 border-t border-border px-5 py-3.5">
		<Button
			type="button"
			variant="outline"
			size="sm"
			disabled={bulkBusy}
			onclick={() => {
				bulkDeleteOpen = false;
				bulkError = null;
			}}
		>
			Cancel
		</Button>
		<Button
			type="button"
			variant="destructive"
			size="sm"
			disabled={bulkBusy}
			onclick={() =>
				void runBulkAction(async () => {
					const res = await bulkDeleteServers(selectedIds);
					return `Deleted ${res.affected} server${res.affected === 1 ? '' : 's'}.`;
				})}
		>
			{bulkBusy ? 'Deleting…' : 'Delete servers'}
		</Button>
	</Card.Footer>
</ModalShell>
