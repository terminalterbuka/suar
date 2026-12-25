<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import { AlertCircle, Loader2, RefreshCw, Search, ShieldAlert } from '@lucide/svelte';
	import { ApiError, type CurrentUserWithPermissions } from '$lib/api/client';
	import { listAuditEvents } from '$lib/audit/client';
	import type {
		AuditEventRecord,
		AuditFiltersMetadata,
		AuditPagination
	} from '$lib/audit/types';
	import { hasPermission } from '$lib/auth/permissions';
	import AuditDetailPanel from '$lib/components/audit/AuditDetailPanel.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAuditAction, formatAuditCategory } from '$lib/audit/format';
	import { Select } from '$lib/components/ui/select';
	import { formatAbsoluteTime, formatRelativeTime, formatUtcTime } from '$lib/fleet/format';

	type TimeRangeOption = '24h' | '7d' | '30d' | 'all';

	const CATEGORY_PRESETS = [
		{ value: 'users', label: formatAuditCategory('users') },
		{ value: 'auth', label: formatAuditCategory('auth') },
		{ value: 'files', label: formatAuditCategory('files') },
		{ value: 'logs', label: formatAuditCategory('logs') },
		{ value: 'terminal', label: formatAuditCategory('terminal') },
		{ value: 'monitoring', label: formatAuditCategory('monitoring') },
		{ value: 'runtime', label: formatAuditCategory('runtime') },
		{ value: 'runbooks', label: formatAuditCategory('runbooks') },
		{ value: 'alerts', label: formatAuditCategory('alerts') },
		{ value: 'server_group', label: formatAuditCategory('server_group') },
		{ value: 'server_tag', label: formatAuditCategory('server_tag') },
		{ value: 'ssh_keys', label: formatAuditCategory('ssh_keys') },
		{ value: 'mcp', label: formatAuditCategory('mcp') }
	];

	const SOURCE_OPTIONS: Array<{ value: '' | 'web' | 'mcp'; label: string }> = [
		{ value: '', label: 'All sources' },
		{ value: 'web', label: 'Web' },
		{ value: 'mcp', label: 'MCP' }
	];

	const TIME_RANGE_OPTIONS: Array<{ value: TimeRangeOption; label: string }> = [
		{ value: '24h', label: 'Last 24 hours' },
		{ value: '7d', label: 'Last 7 days' },
		{ value: '30d', label: 'Last 30 days' },
		{ value: 'all', label: 'All time' }
	];

	const PAGE_SIZE_OPTIONS = [
		{ value: '25', label: '25' },
		{ value: '50', label: '50' },
		{ value: '100', label: '100' }
	];

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canReadAudit = $derived(hasPermission(currentUser, 'audit.read'));

	let items = $state<AuditEventRecord[]>([]);
	let pagination = $state<AuditPagination>({ page: 1, pageSize: 25, total: 0, totalPages: 1 });
	let filtersMeta = $state<AuditFiltersMetadata>({ actions: [], users: [] });
	let selectedEvent = $state<AuditEventRecord | null>(null);

	let loading = $state(false);
	let error = $state<string | null>(null);
	let now = $state(new Date());

	let searchValue = $state('');
	let qFilter = $state('');
	let actionFilter = $state('');
	let sourceFilter = $state<'' | 'web' | 'mcp'>('');
	let userIdFilter = $state('');
	let timeRangeFilter = $state<TimeRangeOption>('all');
	let currentPage = $state(1);
	let pageSize = $state(25);

	let requestSeq = 0;
	let requestController: AbortController | null = null;
	let searchTimer: ReturnType<typeof setTimeout> | null = null;
	let destroyed = false;

	const hasFilters = $derived(
		qFilter !== '' ||
			actionFilter !== '' ||
			sourceFilter !== '' ||
			userIdFilter !== '' ||
			timeRangeFilter !== 'all'
	);

	const actionOptions = $derived.by(() => {
		const seen = new Set<string>(['', ...CATEGORY_PRESETS.map((p) => p.value)]);
		const concrete = filtersMeta.actions
			.filter((action) => {
				if (!action || seen.has(action)) return false;
				seen.add(action);
				return true;
			})
			.map((action) => ({ value: action, label: formatAuditAction(action) }));
		return [{ value: '', label: 'All actions' }, ...CATEGORY_PRESETS, ...concrete];
	});

	const actorOptions = $derived([
		{ value: '', label: 'All actors' },
		...filtersMeta.users.map((u) => ({
			value: String(u.id),
			label: `${u.username} (${u.role})`
		}))
	]);

	function fromIsoForRange(range: TimeRangeOption): string | undefined {
		const currentMs = Date.now();
		switch (range) {
			case '24h':
				return new Date(currentMs - 24 * 60 * 60 * 1000).toISOString();
			case '7d':
				return new Date(currentMs - 7 * 24 * 60 * 60 * 1000).toISOString();
			case '30d':
				return new Date(currentMs - 30 * 24 * 60 * 60 * 1000).toISOString();
			case 'all':
				return undefined;
		}
	}

	function resetSearchTimer() {
		if (searchTimer !== null) {
			clearTimeout(searchTimer);
			searchTimer = null;
		}
	}

	async function loadAuditEvents(): Promise<void> {
		if (!canReadAudit || destroyed) return;
		const seq = ++requestSeq;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		loading = true;
		error = null;

		try {
			const res = await listAuditEvents(
				{
					q: qFilter || undefined,
					action: actionFilter || undefined,
					source: sourceFilter || undefined,
					userId: userIdFilter ? Number(userIdFilter) : undefined,
					from: fromIsoForRange(timeRangeFilter),
					page: currentPage,
					pageSize
				},
				undefined,
				{ signal: controller.signal }
			);
			if (seq !== requestSeq || destroyed) return;
			items = res.items ?? [];
			pagination = res.pagination ?? { page: currentPage, pageSize, total: 0, totalPages: 1 };
			filtersMeta = res.filters ?? { actions: [], users: [] };
			if (selectedEvent && !items.some((item) => item.id === selectedEvent?.id)) {
				selectedEvent = null;
			}
			now = new Date();
		} catch (err) {
			if (seq !== requestSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			error = err instanceof ApiError ? err.message : 'Failed to load audit events.';
		} finally {
			if (seq === requestSeq && !destroyed) {
				loading = false;
			}
		}
	}

	function onSearchInput(value: string) {
		searchValue = value;
		resetSearchTimer();
		searchTimer = setTimeout(() => {
			searchTimer = null;
			qFilter = searchValue.trim();
			currentPage = 1;
			void loadAuditEvents();
		}, 250);
	}

	function onSearchSubmit(event: SubmitEvent) {
		event.preventDefault();
		resetSearchTimer();
		qFilter = searchValue.trim();
		currentPage = 1;
		void loadAuditEvents();
	}

	function clearFilters() {
		resetSearchTimer();
		searchValue = '';
		qFilter = '';
		actionFilter = '';
		sourceFilter = '';
		userIdFilter = '';
		timeRangeFilter = 'all';
		currentPage = 1;
		selectedEvent = null;
		void loadAuditEvents();
	}

	function toggleRowSelection(row: AuditEventRecord) {
		selectedEvent = selectedEvent?.id === row.id ? null : row;
	}

	function outcomeVariant(outcome: string): 'secondary' | 'destructive' | 'outline' {
		const normalized = outcome.toLowerCase();
		if (normalized === 'success' || normalized === 'ok' || normalized === 'allowed') {
			return 'secondary';
		}
		if (
			normalized === 'failure' ||
			normalized === 'failed' ||
			normalized === 'denied' ||
			normalized === 'error'
		) {
			return 'destructive';
		}
		return 'outline';
	}

	onMount(() => {
		if (canReadAudit) {
			void loadAuditEvents();
		}
	});

	onDestroy(() => {
		destroyed = true;
		requestSeq++;
		requestController?.abort();
		resetSearchTimer();
	});
</script>

<svelte:head>
	<title>Audit Events · Suar</title>
</svelte:head>

<div class="w-full space-y-4">
	{#if !canReadAudit}
		<div
			class="flex flex-col items-center gap-3 rounded-lg border border-border bg-card py-16 text-center"
			data-testid="audit-access-denied"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<div class="space-y-1">
				<h1 class="text-base font-semibold text-foreground">Access denied</h1>
				<p class="text-sm text-muted-foreground">
					You do not have permission to view audit events.
				</p>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto('/')}>Back to Fleet</Button>
		</div>
	{:else}
		<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">Audit Events</h1>
				<p class="mt-0.5 text-sm text-muted-foreground">
					Chronological trail of authentication, access, and administrative actions.
				</p>
			</div>
			<Button
				type="button"
				variant="outline"
				size="sm"
				onclick={loadAuditEvents}
				disabled={loading}
			>
				{#if loading}
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
				{:else}
					<RefreshCw class="size-4" aria-hidden="true" />
				{/if}
				<span>Refresh</span>
			</Button>
		</div>

		<div class="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
			<form autocomplete="off" class="flex w-full gap-2 lg:max-w-sm" onsubmit={onSearchSubmit} role="search">
				<label class="sr-only" for="audit-search">Search audit events</label>
				<div class="relative min-w-0 flex-1">
					<Search
						class="pointer-events-none absolute left-2.5 top-2 size-4 text-muted-foreground"
						aria-hidden="true"
					/>
					<input
						id="audit-search"
						type="search"
						value={searchValue}
						oninput={(event) => onSearchInput(event.currentTarget.value)}
						placeholder="Search actor, action, correlation ID"
						class="h-8 w-full rounded-md border border-input bg-card pl-8 pr-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
				</div>
				<Button type="submit" size="sm" variant="outline">Search</Button>
			</form>

			<div class="flex flex-wrap items-center gap-2">
				<label class="sr-only" for="audit-action-filter">Action or category</label>
				<Select
					id="audit-action-filter"
					aria-label="Filter by action or category"
					class="max-w-[13rem]"
					options={actionOptions}
					value={actionFilter}
					onchange={(val) => {
						actionFilter = val;
						currentPage = 1;
						void loadAuditEvents();
					}}
				/>

				<label class="sr-only" for="audit-source-filter">Source</label>
				<Select
					id="audit-source-filter"
					aria-label="Filter by source"
					options={SOURCE_OPTIONS}
					value={sourceFilter}
					onchange={(val) => {
						sourceFilter = val as '' | 'web' | 'mcp';
						currentPage = 1;
						void loadAuditEvents();
					}}
				/>

				<label class="sr-only" for="audit-actor-filter">Actor</label>
				<Select
					id="audit-actor-filter"
					aria-label="Filter by actor"
					class="max-w-[12rem]"
					options={actorOptions}
					value={userIdFilter}
					onchange={(val) => {
						userIdFilter = val;
						currentPage = 1;
						void loadAuditEvents();
					}}
				/>

				<label class="sr-only" for="audit-time-filter">Time range</label>
				<Select
					id="audit-time-filter"
					aria-label="Filter by time range"
					options={TIME_RANGE_OPTIONS}
					value={timeRangeFilter}
					onchange={(val) => {
						timeRangeFilter = val as TimeRangeOption;
						currentPage = 1;
						void loadAuditEvents();
					}}
				/>

				{#if hasFilters}
					<Button type="button" size="sm" variant="ghost" onclick={clearFilters}>
						Clear
					</Button>
				{/if}
			</div>
		</div>

		{#if error}
			<div
				role="alert"
				data-testid="audit-error"
				class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
			>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{error}</span>
				</div>
				<Button type="button" size="sm" variant="outline" onclick={loadAuditEvents}>Retry</Button>
			</div>
		{/if}

		{#if loading && items.length === 0}
			<div
				role="status"
				aria-live="polite"
				aria-busy="true"
				class="rounded-lg border border-border bg-card px-4 py-12 text-center text-sm text-muted-foreground"
			>
				Loading audit events…
			</div>
		{:else if items.length === 0}
			<div class="rounded-lg border border-border bg-card px-6 py-12 text-center">
				{#if hasFilters}
					<p class="text-sm font-medium text-foreground">No audit events match these filters</p>
					<p class="mt-1 text-sm text-muted-foreground">Try widening your filters or time range.</p>
					<div class="mt-4">
						<Button type="button" size="sm" variant="outline" onclick={clearFilters}>
							Clear filters
						</Button>
					</div>
				{:else}
					<p class="text-sm font-medium text-foreground">No audit events recorded</p>
				{/if}
			</div>
		{:else}
			<div class="grid grid-cols-1 items-start gap-4 xl:grid-cols-12">
				<div
					class="overflow-hidden rounded-lg border border-border bg-card {selectedEvent
						? 'xl:col-span-8'
						: 'xl:col-span-12'}"
				>
					<div class="overflow-x-auto">
						<table class="w-full text-left text-sm">
							<caption class="sr-only">Audit events</caption>
							<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
								<tr>
									<th scope="col" class="px-4 py-2.5 font-medium">Time</th>
									<th scope="col" class="px-3 py-2.5 font-medium">Actor</th>
									<th scope="col" class="px-3 py-2.5 font-medium">Action</th>
									<th scope="col" class="hidden px-3 py-2.5 font-medium md:table-cell">Resource</th>
									<th scope="col" class="px-3 py-2.5 font-medium">Outcome</th>
									<th
										scope="col"
										class={selectedEvent
											? 'hidden px-4 py-2.5 font-medium 2xl:table-cell'
											: 'hidden px-4 py-2.5 font-medium lg:table-cell'}
									>
										Correlation
									</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each items as row (row.id)}
									{@const isSelected = selectedEvent?.id === row.id}
									<tr
										data-testid={`audit-row-${row.id}`}
										aria-selected={isSelected}
										class="cursor-pointer transition-colors {isSelected
											? 'bg-muted/50'
											: 'hover:bg-muted/20'}"
										onclick={() => toggleRowSelection(row)}
									>
										<td class="px-4 py-2.5 text-xs tabular-nums text-muted-foreground whitespace-nowrap">
											<time
												datetime={row.createdAt}
												title={formatUtcTime(row.createdAt) ?? row.createdAt}
											>
												{formatRelativeTime(row.createdAt, now) ??
													formatAbsoluteTime(row.createdAt) ??
													row.createdAt}
											</time>
										</td>
										<td class="px-3 py-2.5 text-xs whitespace-nowrap">
											<div class="flex items-center gap-1.5">
												<span class="font-mono font-medium text-foreground">
													{row.username ?? 'System'}
												</span>
												{#if row.userRole}
													<span class="hidden text-[11px] text-muted-foreground sm:inline">
														({row.userRole})
													</span>
												{/if}
											</div>
										</td>
										<td class="px-3 py-2.5 align-middle whitespace-nowrap">
											<div class="flex items-center gap-1.5">
												<button
													type="button"
													title={row.action}
													class="text-left text-xs font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
													onclick={(e) => {
														e.stopPropagation();
														toggleRowSelection(row);
													}}
												>
													{formatAuditAction(row.action)}
												</button>
												{#if row.source === 'mcp'}
													<Badge
														variant="secondary"
														data-testid="audit-source-mcp"
														class="bg-sky-500/15 text-[10px] font-semibold uppercase tracking-wide text-sky-700 dark:text-sky-300"
													>
														MCP
													</Badge>
												{/if}
											</div>
										</td>
										<td class="hidden px-3 py-2.5 align-middle font-mono text-xs text-muted-foreground whitespace-nowrap md:table-cell">
											{row.resourceType}{row.resourceId !== null ? ` #${row.resourceId}` : ''}
										</td>
										<td class="px-3 py-2.5 align-middle whitespace-nowrap">
											<Badge variant={outcomeVariant(row.outcome)} class="text-[11px]">
												{row.outcome}
											</Badge>
										</td>
										<td
											class={selectedEvent
												? 'hidden max-w-[10rem] truncate px-4 py-2.5 align-middle font-mono text-xs text-muted-foreground 2xl:table-cell'
												: 'hidden max-w-[10rem] truncate px-4 py-2.5 align-middle font-mono text-xs text-muted-foreground lg:table-cell'}
										>
											{row.correlationId || '—'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>

					<div class="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-muted/20 px-4 py-2">
						<div class="flex items-center gap-2 text-xs text-muted-foreground">
							<label for="audit-page-size">Rows per page</label>
							<Select
								id="audit-page-size"
								size="xs"
								options={PAGE_SIZE_OPTIONS}
								value={String(pagination.pageSize)}
								onchange={(val) => {
									pageSize = Number(val);
									currentPage = 1;
									void loadAuditEvents();
								}}
							/>
							<span class="tabular-nums">
								{pagination.total} event{pagination.total === 1 ? '' : 's'}
							</span>
						</div>
						<div class="flex items-center gap-2">
							<Button
								type="button"
								variant="outline"
								size="sm"
								disabled={pagination.page <= 1 || loading}
								onclick={() => {
									currentPage = pagination.page - 1;
									void loadAuditEvents();
								}}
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
								disabled={pagination.page >= pagination.totalPages || loading}
								onclick={() => {
									currentPage = pagination.page + 1;
									void loadAuditEvents();
								}}
							>
								Next
							</Button>
						</div>
					</div>
				</div>

				{#if selectedEvent}
					<AuditDetailPanel event={selectedEvent} onClose={() => (selectedEvent = null)} />
				{/if}
			</div>
		{/if}
	{/if}
</div>
