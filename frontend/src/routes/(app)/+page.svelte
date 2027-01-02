<script lang="ts">
	import { afterNavigate, goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import { AlertCircle, FolderTree, Loader2, RefreshCw } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import FleetPagination from '$lib/components/fleet/FleetPagination.svelte';
	import FleetSummary from '$lib/components/fleet/FleetSummary.svelte';
	import FleetTable from '$lib/components/fleet/FleetTable.svelte';
	import FleetToolbar from '$lib/components/fleet/FleetToolbar.svelte';
	import OrganizationManager from '$lib/components/fleet/OrganizationManager.svelte';
	import AlertSnoozeModal from '$lib/components/alerts/AlertSnoozeModal.svelte';
	import {
		clearAlertSnooze,
		createAlertSnooze,
		listActiveAlertSnoozes,
		type AlertSnooze
	} from '$lib/api/snooze';
	import { getStorageSummary, type StorageSummaryItem } from '$lib/api/storage';
	import { hasPermission } from '$lib/auth/permissions';
	import {
		ApiError,
		getFleetOverview,
		listGroups,
		listTags,
		setServerVisibility,
		type CurrentUserWithPermissions,
		type Group,
		type Tag
	} from '$lib/api/client';
	import type {
		FleetOverviewResponse,
		FleetQueryParams,
		FreshnessFilter,
		HealthFilter
	} from '$lib/fleet/types';

	const AUTO_REFRESH_INTERVAL_MS = 30_000;

	const healthOptions: HealthFilter[] = ['all', 'online', 'degraded', 'offline', 'unknown'];
	const freshnessOptions: FreshnessFilter[] = ['all', 'fresh', 'stale', 'unknown'];
	const sortOptions = ['name', 'id', 'health', 'checkedAt'];
	const dirOptions = ['asc', 'desc'];

	let response = $state<FleetOverviewResponse | null>(null);
	let current = $state<FleetQueryParams>({});
	let groups = $state<Group[]>([]);
	let tags = $state<Tag[]>([]);
	let searchValue = $state('');
	let loading = $state(false);
	let backgroundRefreshing = $state(false);
	let error = $state<string | null>(null);
	let now = $state(new Date());
	let autoRefresh = $state(true);
	let tabHidden = $state(typeof document !== 'undefined' ? document.hidden : false);
	let managerOpen = $state(false);

	let requestSeq = 0;
	let requestController: AbortController | null = null;
	let optionsController: AbortController | null = null;
	let searchTimer: ReturnType<typeof setTimeout> | null = null;
	let refreshTimer: ReturnType<typeof setInterval> | null = null;
	let visibilityHandler: (() => void) | null = null;
	let destroyed = false;

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canCreate = $derived(hasPermission(currentUser, 'servers.create'));
	const canReadSSHKeys = $derived(hasPermission(currentUser, 'ssh_keys.read'));
	const canUpdate = $derived(hasPermission(currentUser, 'servers.update'));
	const canConnect = $derived(hasPermission(currentUser, 'servers.connect'));
	const canReadLogs = $derived(hasPermission(currentUser, 'logs.read'));
	const canReadFiles = $derived(hasPermission(currentUser, 'files.read'));
	const canOrganize = $derived(hasPermission(currentUser, 'servers.organize'));
	const canReadAlerts = $derived(hasPermission(currentUser, 'alerts.read'));
	const canManageAlerts = $derived(hasPermission(currentUser, 'alerts.manage'));

	let activeSnoozes = $state<AlertSnooze[]>([]);
	let storageItems = $state<StorageSummaryItem[]>([]);
	let snoozeTarget = $state<{ id: number; name: string } | null>(null);
	let snoozeBusy = $state(false);

	const storageByServerId = $derived.by(() => {
		const map = new Map<number, StorageSummaryItem>();
		for (const item of storageItems) {
			map.set(item.serverId, item);
		}
		return map;
	});

	const snoozedByServerId = $derived.by(() => {
		const map = new Map<number, { label: string; isDirect: boolean }>();
		if (!response) return map;
		const directMap = new Map<number, AlertSnooze>();
		const groupMap = new Map<number, AlertSnooze>();
		for (const z of activeSnoozes) {
			if (z.scopeType === 'server') {
				if (!directMap.has(z.targetId)) directMap.set(z.targetId, z);
			} else if (z.scopeType === 'group') {
				if (!groupMap.has(z.targetId)) groupMap.set(z.targetId, z);
			}
		}
		for (const row of response.servers) {
			const direct = directMap.get(row.id);
			if (direct) {
				map.set(row.id, {
					label: `Snoozed (server)${direct.reason ? `: ${direct.reason}` : ''}`,
					isDirect: true
				});
				continue;
			}
			const grp = row.groups.map((g) => groupMap.get(g.id)).find(Boolean);
			if (grp) {
				map.set(row.id, {
					label: `Snoozed (group ${grp.targetName})${grp.reason ? `: ${grp.reason}` : ''}`,
					isDirect: false
				});
			}
		}
		return map;
	});

	async function refreshSnoozes(options: { background?: boolean } = {}) {
		const reqOpts = options.background ? { background: true } : undefined;
		const [snoozes, summary] = await Promise.all([
			canReadAlerts ? listActiveAlertSnoozes(fetch, reqOpts).catch(() => []) : Promise.resolve([]),
			getStorageSummary(fetch, reqOpts).catch(() => null)
		]);
		activeSnoozes = snoozes;
		if (summary) storageItems = summary.items;
	}

	async function handleFleetSnoozeClick(row: (typeof visibleRows)[number], isDirect: boolean) {
		if (isDirect) {
			const direct = activeSnoozes.find((z) => z.scopeType === 'server' && z.targetId === row.id);
			if (direct) {
				await clearAlertSnooze(direct.id).catch(() => null);
				await refreshSnoozes();
				return;
			}
		}
		snoozeTarget = { id: row.id, name: row.name };
	}

	async function handleFleetSnoozeSubmit(payload: {
		scopeType: 'server' | 'group';
		targetId: number;
		durationMinutes: number | null;
		reason: string;
	}) {
		snoozeBusy = true;
		try {
			await createAlertSnooze(payload);
			snoozeTarget = null;
			await refreshSnoozes();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Unable to snooze alerts.';
		} finally {
			snoozeBusy = false;
		}
	}

	let showHidden = $state(false);
	const hiddenRows = $derived(response?.servers.filter((r) => r.hiddenFromFleet) ?? []);
	const hiddenCount = $derived(hiddenRows.length);
	const hasHiddenIssue = $derived(
		hiddenRows.some((r) => r.health === 'offline' || r.health === 'degraded')
	);
	const visibleRows = $derived(
		showHidden ? (response?.servers ?? []) : (response?.servers.filter((r) => !r.hiddenFromFleet) ?? [])
	);
	const visibleSummary = $derived.by(() => {
		if (!response) return null;
		if (showHidden || hiddenCount === 0) return response.summary;
		return {
			...response.summary,
			total: Math.max(0, response.summary.total - hiddenCount),
			online: Math.max(
				0,
				response.summary.online - hiddenRows.filter((r) => r.health === 'online').length
			),
			degraded: Math.max(
				0,
				response.summary.degraded - hiddenRows.filter((r) => r.health === 'degraded').length
			),
			offline: Math.max(
				0,
				response.summary.offline - hiddenRows.filter((r) => r.health === 'offline').length
			),
			unknown: Math.max(
				0,
				response.summary.unknown - hiddenRows.filter((r) => r.health === 'unknown').length
			)
		};
	});

	async function handleToggleVisibility(row: (typeof visibleRows)[number]) {
		const nextHidden = !row.hiddenFromFleet;
		try {
			await setServerVisibility(row.id, nextHidden);
			if (response) {
				response = {
					...response,
					servers: response.servers.map((s) =>
						s.id === row.id ? { ...s, hiddenFromFleet: nextHidden } : s
					)
				};
			}
		} catch (err) {
			error = err instanceof Error ? err.message : 'Unable to update server visibility.';
		}
	}

	const pageSizeOptions = [25, 50, 100];

	function positive(value: string | null): number | undefined {
		if (value === null) return undefined;
		const parsed = Number(value);
		return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
	}

	function supportedPageSize(value: string | null): number | undefined {
		const parsed = positive(value);
		return parsed !== undefined && pageSizeOptions.includes(parsed) ? parsed : undefined;
	}

	function paramsFromUrl(url: { searchParams: { get(name: string): string | null } }): FleetQueryParams {
		const sp = url.searchParams;
		const q = sp.get('q')?.trim();
		const health = sp.get('health');
		const freshness = sp.get('freshness');
		const sort = sp.get('sort');
		const dir = sp.get('dir');
		return {
			q: q ? q : undefined,
			groupId: positive(sp.get('groupId')),
			tagId: positive(sp.get('tagId')),
			health: healthOptions.includes(health as HealthFilter) ? (health as HealthFilter) : undefined,
			freshness: freshnessOptions.includes(freshness as FreshnessFilter)
				? (freshness as FreshnessFilter)
				: undefined,
			sort: sortOptions.includes(sort ?? '') ? (sort as FleetQueryParams['sort']) : undefined,
			dir: dirOptions.includes(dir ?? '') ? (dir as FleetQueryParams['dir']) : undefined,
			page: positive(sp.get('page')),
			pageSize: supportedPageSize(sp.get('pageSize'))
		};
	}

	function put(url: URL, key: string, value: string | number | null | undefined, fallback: string | number | null) {
		if (value === undefined || value === null || value === '' || value === fallback) {
			url.searchParams.delete(key);
		} else {
			url.searchParams.set(key, String(value));
		}
	}

	function urlFor(params: FleetQueryParams): URL {
		const url = new URL(page.url.href);
		put(url, 'q', params.q, '');
		put(url, 'groupId', params.groupId, null);
		put(url, 'tagId', params.tagId, null);
		put(url, 'health', params.health, 'all');
		put(url, 'freshness', params.freshness, 'all');
		put(url, 'sort', params.sort, 'name');
		put(url, 'dir', params.dir, 'asc');
		put(url, 'page', params.page, 1);
		put(url, 'pageSize', params.pageSize, 25);
		return url;
	}

	function navigate(patch: Partial<FleetQueryParams>, replace = false) {
		// A pending debounced search must not overwrite a newer navigation.
		// The debounce callback clears its own handle before calling navigate,
		// so this does not cancel the navigation it just initiated.
		resetSearchTimer();
		const merged: FleetQueryParams = { ...current, ...patch };
		if (!('page' in patch)) merged.page = 1;
		current = merged;
		goto(
			urlFor(merged),
			replace
				? { replace: true, reset: false }
				: { reset: false }
		);
	}

	async function fetchFleet(options: { background?: boolean } = {}) {
		const background = options.background ?? false;
		if (
			background &&
			(destroyed || loading || backgroundRefreshing || managerOpen || document.hidden || searchTimer !== null)
		) {
			return;
		}
		if (!background) {
			// Back/forward navigation reaches load without going through navigate.
			resetSearchTimer();
			requestController?.abort();
		}
		const seq = ++requestSeq;
		const controller = new AbortController();
		requestController = controller;
		const params = paramsFromUrl(page.url);
		if (background) {
			backgroundRefreshing = true;
		} else {
			current = params;
			loading = true;
			error = null;
		}
		try {
			const result = await getFleetOverview(params, undefined, {
				signal: controller.signal,
				background
			});
			if (seq !== requestSeq) return;
			response = result;
			error = null;
			const searchFocused =
				typeof document !== 'undefined' && document.activeElement?.id === 'fleet-search';
			if (!background && searchTimer === null && !searchFocused) {
				searchValue = result.filters.q;
			}
			now = new Date();
		} catch (e) {
			if (seq !== requestSeq) return;
			if (e instanceof ApiError && e.code === 'aborted') return;
			if (!background) {
				response = null;
			}
			error = e instanceof ApiError ? e.message : 'Failed to load fleet overview.';
		} finally {
			if (seq === requestSeq) {
				loading = false;
				backgroundRefreshing = false;
			}
		}
	}

	function load() {
		return fetchFleet({ background: false });
	}

	function resetSearchTimer() {
		if (searchTimer !== null) clearTimeout(searchTimer);
		searchTimer = null;
	}

	function onSearchInput(value: string) {
		searchValue = Array.from(value).slice(0, 128).join('');
		resetSearchTimer();
		searchTimer = setTimeout(() => {
			searchTimer = null;
			navigate({ q: searchValue.trim() }, true);
		}, 300);
	}

	function onSearchSubmit() {
		resetSearchTimer();
		navigate({ q: searchValue.trim() }, true);
	}

	function onFilterChange(key: 'groupId' | 'tagId' | 'health' | 'freshness', value: string) {
		if (key === 'groupId' || key === 'tagId') {
			navigate({ [key]: value === '' ? undefined : Number(value) }, true);
			return;
		}
		if (key === 'health') {
			navigate({ health: value as HealthFilter }, true);
			return;
		}
		navigate({ freshness: value as FreshnessFilter }, true);
	}

	function onSortChange(key: 'sort' | 'dir', value: string) {
		if (key === 'sort') navigate({ sort: value as FleetQueryParams['sort'] });
		else navigate({ dir: value as FleetQueryParams['dir'] });
	}

	function onReset() {
		searchValue = '';
		navigate({
			q: '', groupId: undefined, tagId: undefined, health: 'all', freshness: 'all'
		}, true);
	}

	async function loadOptions(): Promise<{ groups: Group[]; tags: Tag[] } | null> {
		optionsController?.abort();
		const controller = new AbortController();
		optionsController = controller;
		try {
			const [g, t] = await Promise.all([
				listGroups(undefined, { signal: controller.signal }),
				listTags(undefined, { signal: controller.signal })
			]);
			if (controller.signal.aborted || destroyed) return null;
			groups = g;
			tags = t;
			return { groups: g, tags: t };
		} catch {
			if (controller.signal.aborted || destroyed) return null;
			groups = [];
			tags = [];
			return null;
		}
	}

	async function handleOrganizationChanged() {
		const updated = await loadOptions();
		if (destroyed) return;
		const groupDeleted =
			current.groupId !== undefined &&
			updated !== null &&
			!updated.groups.some((g) => g.id === current.groupId);
		const tagDeleted =
			current.tagId !== undefined &&
			updated !== null &&
			!updated.tags.some((t) => t.id === current.tagId);
		if (groupDeleted || tagDeleted) {
			navigate(
				{
					...(groupDeleted ? { groupId: undefined } : {}),
					...(tagDeleted ? { tagId: undefined } : {})
				},
				true
			);
			return;
		}
		await fetchFleet({ background: true });
	}

	onMount(() => {
		void loadOptions();
		void refreshSnoozes();
		tabHidden = document.hidden;
		visibilityHandler = () => {
			tabHidden = document.hidden;
		};
		document.addEventListener('visibilitychange', visibilityHandler);
		refreshTimer = setInterval(() => {
			if (!autoRefresh || document.hidden || loading || backgroundRefreshing || managerOpen) return;
			void fetchFleet({ background: true });
			void refreshSnoozes({ background: true });
		}, AUTO_REFRESH_INTERVAL_MS);
	});

	afterNavigate(load);

	onDestroy(() => {
		destroyed = true;
		requestSeq++;
		requestController?.abort();
		optionsController?.abort();
		resetSearchTimer();
		if (refreshTimer !== null) {
			clearInterval(refreshTimer);
			refreshTimer = null;
		}
		if (visibilityHandler) {
			document.removeEventListener('visibilitychange', visibilityHandler);
			visibilityHandler = null;
		}
	});

	const hasFilters = $derived(
		(response?.filters.q ?? '') !== '' ||
			response?.filters.groupId != null ||
			response?.filters.tagId != null ||
			(response?.filters.health ?? 'all') !== 'all' ||
			(response?.filters.freshness ?? 'all') !== 'all'
	);
</script>

<svelte:head>
	<title>Fleet · Suar</title>
</svelte:head>

<div class="w-full space-y-4">
	<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight">Fleet</h1>
			<p class="mt-0.5 text-sm text-muted-foreground">Operational overview of managed servers.</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if hiddenCount > 0}
				<Button
					type="button"
					variant={showHidden ? 'secondary' : 'outline'}
					size="sm"
					aria-pressed={showHidden}
					data-testid="fleet-show-hidden-toggle"
					onclick={() => (showHidden = !showHidden)}
				>
					<span>Show hidden ({hiddenCount})</span>
					{#if hasHiddenIssue}
						<span
							data-testid="fleet-hidden-issue-dot"
							aria-label="Hidden server offline or degraded"
							class="ml-1 inline-block size-2 rounded-full bg-destructive"
						></span>
					{/if}
				</Button>
			{/if}
			{#if canOrganize}
				<Button type="button" variant="outline" size="sm" onclick={() => (managerOpen = true)}>
					<FolderTree class="size-4" aria-hidden="true" />
					Manage groups &amp; tags
				</Button>
			{/if}
			<Button
				type="button"
				variant="outline"
				size="sm"
				aria-pressed={autoRefresh}
				onclick={() => (autoRefresh = !autoRefresh)}
			>
				<span>{autoRefresh ? 'Auto 30s' : 'Auto off'}</span>
				{#if autoRefresh && tabHidden}
					<span class="text-[11px] text-muted-foreground">Paused</span>
				{/if}
			</Button>
			<Button variant="outline" size="sm" onclick={load} disabled={loading}>
				{#if loading}
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
				{:else}
					<RefreshCw class="size-4" aria-hidden="true" />
				{/if}
				Reload
			</Button>
		</div>
	</div>

	{#if error}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{error}</span>
			<Button type="button" size="sm" variant="outline" onclick={load}>Retry</Button>
		</div>
	{/if}

	{#if loading && !response}
		<div
			role="status"
			aria-live="polite"
			aria-busy="true"
			class="rounded-lg border border-border bg-card px-4 py-12 text-center text-sm text-muted-foreground"
		>
			Loading fleet overview…
		</div>
	{:else if response}
		{#if visibleSummary}
			<FleetSummary summary={visibleSummary} />
		{/if}
		<FleetToolbar
			{groups}
			{tags}
			filters={response.filters}
			{searchValue}
			onSearchInput={onSearchInput}
			onSearchSubmit={onSearchSubmit}
			onFilterChange={onFilterChange}
			onSortChange={onSortChange}
			onReset={onReset}
		/>

		{@const maintenanceCount = visibleRows.filter((r) => r.in_maintenance === true).length}
		{#if maintenanceCount > 0}
			<div
				data-testid="fleet-maintenance-banner"
				class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-900 dark:text-amber-200"
			>
				<span class="font-medium">
					<span class="font-mono font-semibold tabular-nums">{maintenanceCount}</span> in maintenance
				</span>
				<a
					href="/alerts"
					class="font-medium underline underline-offset-2 hover:opacity-80"
				>
					Manage windows
				</a>
			</div>
		{/if}

		{#if visibleRows.length === 0}
			<div class="rounded-lg border border-border bg-card px-6 py-12 text-center">
				{#if hasFilters}
					<p class="text-sm font-medium">No servers match these filters</p>
					<p class="mt-1 text-sm text-muted-foreground">Try widening the current filters.</p>
					<div class="mt-4"><Button size="sm" variant="outline" onclick={onReset}>Clear filters</Button></div>
				{:else if currentUser?.accessScope === 'restricted'}
					<p class="text-sm font-medium">No servers assigned to your scope</p>
					<p class="mt-1 text-sm text-muted-foreground">
						Your account has restricted server access and currently matches no servers. Contact an administrator to assign server groups or tags.
					</p>
				{:else if !canCreate}
					<p class="text-sm font-medium">No servers registered yet.</p>
				{:else}
					<p class="text-sm font-medium">No servers registered</p>
					<p class="mt-1 text-sm text-muted-foreground">
						Add your first SSH host to start monitoring telemetry, storage, and network posture.
					</p>
					<div class="mt-4 flex flex-wrap items-center justify-center gap-2" data-testid="fleet-first-run-cta">
						<Button size="sm" onclick={() => goto('/servers/new')}>
							+ Add Server
						</Button>
						{#if canReadSSHKeys}
							<Button size="sm" variant="outline" onclick={() => goto('/ssh-keys')}>
								Configure SSH Key Vault
							</Button>
						{/if}
					</div>
				{/if}
			</div>
		{:else}
			<div class="overflow-hidden rounded-lg border border-border bg-card">
				<FleetTable
					rows={visibleRows}
					{now}
					{canConnect}
					{canReadLogs}
					{canReadFiles}
					{canUpdate}
					{canManageAlerts}
					{snoozedByServerId}
					{storageByServerId}
					onToggleVisibility={handleToggleVisibility}
					onSnoozeClick={handleFleetSnoozeClick}
				/>
				<FleetPagination
					pagination={response.pagination}
					onPage={(p) => navigate({ page: p })}
					onPageSize={(size) => navigate({ pageSize: size })}
				/>
			</div>
		{/if}
	{/if}
</div>

{#if canOrganize}
	<OrganizationManager
		open={managerOpen}
		{groups}
		{tags}
		onClose={() => (managerOpen = false)}
		onChanged={handleOrganizationChanged}
	/>
{/if}

{#if snoozeTarget}
	<AlertSnoozeModal
		open={true}
		scopeType="server"
		targetId={snoozeTarget.id}
		targetName={snoozeTarget.name}
		busy={snoozeBusy}
		onClose={() => (snoozeTarget = null)}
		onSubmit={handleFleetSnoozeSubmit}
	/>
{/if}
