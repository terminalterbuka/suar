<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		Ban,
		Check,
		Eye,
		Loader2,
		Play,
		Plus,
		RefreshCw,
		Search,
		ShieldAlert,
		TerminalSquare,
		X
	} from '@lucide/svelte';
	import { ApiError, type CurrentUserWithPermissions } from '$lib/api/client';
	import type { ApprovalRequest } from '$lib/api/approvals';
	import { hasPermission } from '$lib/auth/permissions';
	import RunbookEditorModal, {
		type RunbookEditorModalState
	} from '$lib/components/runbooks/RunbookEditorModal.svelte';
	import RunbookExecuteModal from '$lib/components/runbooks/RunbookExecuteModal.svelte';
	import RunbookRunDetailPanel from '$lib/components/runbooks/RunbookRunDetailPanel.svelte';
	import RunbookSchedulesTab from '$lib/components/runbooks/RunbookSchedulesTab.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import {
		formatAbsoluteTime,
		formatDurationMs,
		formatDurationSeconds,
		formatRelativeTime,
		formatUtcTime,
		parseTimestamp
	} from '$lib/fleet/format';
	import {
		cancelRunbookRun,
		deleteRunbook,
		formatRunStatus,
		formatRunbookApiError,
		formatRunbookScope,
		formatTriggerType,
		listRunbookRuns,
		listRunbooks
	} from '$lib/runbooks/client';
	import type {
		RunDetail,
		Runbook,
		RunbookRun,
		RunbookRunStatus,
		RunbookRunsPagination,
		RunbooksSummary
	} from '$lib/runbooks/types';

	type RunbookTab = 'library' | 'schedules' | 'history';
	const HISTORY_POLL_MS = 2000;

	const RUN_STATUS_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All statuses' },
		{ value: 'running', label: 'Running' },
		{ value: 'completed', label: 'Completed' },
		{ value: 'partial_failed', label: 'Partial Failed' },
		{ value: 'failed', label: 'Failed' },
		{ value: 'timed_out', label: 'Timed Out' },
		{ value: 'skipped_overlap', label: 'Skipped (overlap)' },
		{ value: 'skipped_misfire', label: 'Skipped (misfire)' },
		{ value: 'canceled', label: 'Canceled' }
	];

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canReadRunbooks = $derived(hasPermission(currentUser, 'runbooks.read'));
	const canExecuteRunbooks = $derived(hasPermission(currentUser, 'runbooks.execute'));
	const canManageRunbooks = $derived(hasPermission(currentUser, 'runbooks.manage'));
	const isAdmin = $derived(currentUser?.role === 'admin');
	const hasAnyLibraryAction = $derived(canExecuteRunbooks || canManageRunbooks);
	const isEmptyRestrictedScope = $derived(
		currentUser?.accessScope === 'restricted' &&
			(currentUser.allowedGroups?.length ?? 0) === 0 &&
			(currentUser.allowedTags?.length ?? 0) === 0
	);

	function runbookActionItems(rb: Runbook): ActionMenuItem[] {
		if (!canManageRunbooks) return [];
		return [
			{
				id: 'edit',
				label: 'Edit',
				title: `Edit ${rb.name}`,
				onclick: () => (editorModal = { kind: 'edit', runbook: rb })
			},
			{
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				title: `Delete ${rb.name}`,
				onclick: () => {
					deleteError = null;
					deleteTarget = rb;
				}
			}
		];
	}

	let activeTab = $state<RunbookTab>('library');

	let summary = $state<RunbooksSummary>({
		totalRunbooks: 0,
		activeRuns: 0,
		completed24h: 0,
		failedOrPartial24h: 0
	});
	let runbooks = $state<Runbook[]>([]);
	let runs = $state<RunbookRun[]>([]);
	let pagination = $state<RunbookRunsPagination>({
		page: 1,
		pageSize: 20,
		total: 0,
		totalPages: 1
	});

	let searchQuery = $state('');
	let statusFilter = $state<RunbookRunStatus | ''>('');
	let currentPage = $state(1);
	const pageSize = 20;

	let loadingWorkspace = $state(false);
	let loadingRuns = $state(false);
	let error = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);
	let pendingApprovalBanner = $state<ApprovalRequest | null>(null);
	let now = $state(new Date());

	let editorModal = $state<RunbookEditorModalState | null>(null);
	let executeTarget = $state<Runbook | null>(null);
	let deleteTarget = $state<Runbook | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);
	let cancelBusy = $state<Record<number, boolean>>({});

	let selectedRunId = $state<number | null>(null);
	let selectedRunDetail = $state<RunDetail | null>(null);

	let workspaceSeq = 0;
	let workspaceController: AbortController | null = null;
	let runsSeq = 0;
	let runsController: AbortController | null = null;
	let historyPollTimer: ReturnType<typeof setTimeout> | null = null;
	let destroyed = false;

	const filteredRunbooks = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		if (!q) return runbooks;
		return runbooks.filter(
			(rb) =>
				rb.name.toLowerCase().includes(q) || rb.description.toLowerCase().includes(q)
		);
	});

	const hasRunningRuns = $derived(runs.some((r) => r.status === 'running'));

	const summaryMetrics = $derived([
		{
			label: 'Saved Runbooks',
			value: String(summary.totalRunbooks),
			tone: 'text-foreground'
		},
		{
			label: 'Active Runs',
			value: String(summary.activeRuns),
			tone: summary.activeRuns > 0 ? 'text-sky-700 dark:text-sky-300' : 'text-foreground'
		},
		{
			label: 'Completed (24h)',
			value: String(summary.completed24h),
			tone: 'text-foreground'
		},
		{
			label: 'Failed / Partial (24h)',
			value: String(summary.failedOrPartial24h),
			tone: summary.failedOrPartial24h > 0 ? 'text-destructive' : 'text-foreground'
		}
	]);

	function runStatusBadgeClass(status: RunbookRunStatus | string): string {
		switch (status) {
			case 'completed':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
			case 'running':
				return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:border-sky-400/30 dark:bg-sky-500/15 dark:text-sky-300';
			case 'partial_failed':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
			case 'failed':
				return 'border-destructive/30';
			default:
				return 'border-border bg-muted/60 text-muted-foreground';
		}
	}

	function computeRunDuration(startedAt: string, finishedAt: string | null): string | null {
		const start = parseTimestamp(startedAt);
		const end = parseTimestamp(finishedAt);
		if (!start || !end) return null;
		const ms = Math.max(0, end.getTime() - start.getTime());
		if (ms < 60_000) return formatDurationMs(ms);
		return formatDurationSeconds(ms / 1000);
	}

	async function handleAuthError(err: unknown): Promise<boolean> {
		if (err instanceof ApiError && err.status === 401) {
			await goto('/login?reason=expired');
			return true;
		}
		return false;
	}

	function clearHistoryPoll(): void {
		if (historyPollTimer !== null) {
			clearTimeout(historyPollTimer);
			historyPollTimer = null;
		}
	}

	function scheduleHistoryPoll(): void {
		clearHistoryPoll();
		if (destroyed || activeTab !== 'history' || !hasRunningRuns) return;
		historyPollTimer = setTimeout(() => {
			historyPollTimer = null;
			void loadRuns(true);
		}, HISTORY_POLL_MS);
	}

	async function loadRuns(isPoll = false): Promise<void> {
		if (!canReadRunbooks || destroyed) return;
		const seq = ++runsSeq;
		runsController?.abort();
		const controller = new AbortController();
		runsController = controller;

		if (!isPoll) {
			loadingRuns = true;
		}

		try {
			const res = await listRunbookRuns(
				{
					page: currentPage,
					pageSize,
					status: statusFilter || undefined
				},
				undefined,
				{ signal: controller.signal, background: isPoll }
			);
			if (seq !== runsSeq || destroyed) return;
			runs = res.items ?? [];
			pagination = res.pagination ?? {
				page: currentPage,
				pageSize,
				total: 0,
				totalPages: 1
			};
			now = new Date();
			scheduleHistoryPoll();
		} catch (err) {
			if (seq !== runsSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleAuthError(err)) return;
			error = formatRunbookApiError(err, 'Failed to load execution history.');
		} finally {
			if (seq === runsSeq && !destroyed) {
				loadingRuns = false;
			}
		}
	}

	async function loadWorkspace(): Promise<void> {
		if (!canReadRunbooks || destroyed) return;
		const seq = ++workspaceSeq;
		workspaceController?.abort();
		const controller = new AbortController();
		workspaceController = controller;

		loadingWorkspace = true;
		error = null;

		try {
			const [runbooksRes, runsRes] = await Promise.all([
				listRunbooks(undefined, { signal: controller.signal }),
				listRunbookRuns(
					{
						page: currentPage,
						pageSize,
						status: statusFilter || undefined
					},
					undefined,
					{ signal: controller.signal }
				)
			]);
			if (seq !== workspaceSeq || destroyed) return;
			runbooks = runbooksRes.items ?? [];
			summary = runbooksRes.summary ?? {
				totalRunbooks: runbooks.length,
				activeRuns: 0,
				completed24h: 0,
				failedOrPartial24h: 0
			};
			runs = runsRes.items ?? [];
			pagination = runsRes.pagination ?? {
				page: currentPage,
				pageSize,
				total: 0,
				totalPages: 1
			};
			now = new Date();
			scheduleHistoryPoll();
		} catch (err) {
			if (seq !== workspaceSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleAuthError(err)) return;
			error = formatRunbookApiError(err, 'Failed to load runbooks workspace.');
		} finally {
			if (seq === workspaceSeq && !destroyed) {
				loadingWorkspace = false;
			}
		}
	}

	async function handleEditorSuccess(notice: string): Promise<void> {
		editorModal = null;
		statusNotice = notice;
		await loadWorkspace();
	}

	async function handleExecuted(detail: RunDetail): Promise<void> {
		executeTarget = null;
		pendingApprovalBanner = null;
		activeTab = 'history';
		selectedRunDetail = detail;
		selectedRunId = detail.run.id;
		statusNotice = `Started run #${detail.run.id} for "${detail.run.runbookName}".`;
		await loadWorkspace();
	}

	function handlePendingApproval(approval: ApprovalRequest): void {
		executeTarget = null;
		statusNotice = null;
		pendingApprovalBanner = approval;
	}

	async function confirmDelete(): Promise<void> {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			const target = deleteTarget;
			await deleteRunbook(target.id);
			statusNotice = `Deleted runbook "${target.name}".`;
			deleteTarget = null;
			await loadWorkspace();
		} catch (err) {
			if (await handleAuthError(err)) return;
			deleteError = formatRunbookApiError(err, 'Unable to delete runbook.');
		} finally {
			deleteBusy = false;
		}
	}

	async function handleInlineCancel(run: RunbookRun): Promise<void> {
		if (!canExecuteRunbooks || run.status !== 'running' || cancelBusy[run.id]) return;
		cancelBusy = { ...cancelBusy, [run.id]: true };
		error = null;
		try {
			const updated = await cancelRunbookRun(run.id);
			if (destroyed) return;
			runs = runs.map((item) => (item.id === run.id ? updated.run : item));
			if (selectedRunId === run.id) {
				selectedRunDetail = updated;
			}
			statusNotice = `Canceled run #${run.id}.`;
			await loadWorkspace();
		} catch (err) {
			if (await handleAuthError(err)) return;
			error = formatRunbookApiError(err, 'Unable to cancel runbook run.');
		} finally {
			const next = { ...cancelBusy };
			delete next[run.id];
			cancelBusy = next;
		}
	}

	function inspectRun(run: RunbookRun): void {
		if (selectedRunId === run.id) {
			selectedRunId = null;
			selectedRunDetail = null;
			return;
		}
		selectedRunDetail = null;
		selectedRunId = run.id;
	}

	function handlePanelRunUpdated(updatedRun: RunbookRun): void {
		runs = runs.map((item) => (item.id === updatedRun.id ? updatedRun : item));
		if (updatedRun.status !== 'running' && !runs.some((r) => r.status === 'running')) {
			clearHistoryPoll();
		}
	}

	function switchTab(tab: RunbookTab): void {
		activeTab = tab;
		if (tab === 'history') {
			scheduleHistoryPoll();
		} else {
			clearHistoryPoll();
		}
	}

	onMount(() => {
		if (canReadRunbooks) {
			void loadWorkspace();
		}
	});

	onDestroy(() => {
		destroyed = true;
		workspaceSeq++;
		runsSeq++;
		clearHistoryPoll();
		workspaceController?.abort();
		runsController?.abort();
	});
</script>

<svelte:head>
	<title>Runbooks · Suar</title>
</svelte:head>

<svelte:window
	onkeydown={(event) => {
		if (deleteTarget && event.key === 'Escape' && !deleteBusy) {
			deleteTarget = null;
			deleteError = null;
		}
	}}
/>

<div class="w-full space-y-4">
	{#if !canReadRunbooks}
		<div
			class="flex flex-col items-center gap-3 rounded-lg border border-border bg-card py-16 text-center"
			data-testid="runbooks-access-denied"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<div class="space-y-1">
				<h1 class="text-base font-semibold text-foreground">Access denied</h1>
				<p class="text-sm text-muted-foreground">
					You do not have permission to view runbooks or execution history.
				</p>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto('/')}>Back to Fleet</Button>
		</div>
	{:else}
		<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">Runbooks</h1>
				<p class="mt-0.5 text-sm text-muted-foreground">
					Author reusable shell scripts, execute across fleet targets, and inspect live per-host output.
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={loadWorkspace}
					disabled={loadingWorkspace}
				>
					{#if loadingWorkspace}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-4" aria-hidden="true" />
					{/if}
					<span>Refresh</span>
				</Button>
				{#if canManageRunbooks}
					<Button
						type="button"
						size="sm"
						onclick={() => (editorModal = { kind: 'create' })}
					>
						<Plus class="size-4" aria-hidden="true" />
						<span>New Runbook</span>
					</Button>
				{/if}
			</div>
		</div>

		<section aria-label="Runbooks summary" class="rounded-lg border border-border bg-card px-4 py-2.5">
			<dl class="flex flex-wrap items-center gap-x-6 gap-y-2">
				{#each summaryMetrics as metric, idx (metric.label)}
					<div class="flex items-baseline gap-2 {idx > 0 ? 'sm:border-l sm:border-border sm:pl-6' : ''}">
						<dt class="text-xs font-medium text-muted-foreground">{metric.label}</dt>
						<dd class="text-base font-semibold tabular-nums {metric.tone}">{metric.value}</dd>
					</div>
				{/each}
			</dl>
		</section>

		{#if statusNotice}
			<div
				role="status"
				data-testid="runbooks-status-notice"
				class="flex items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-700 dark:text-emerald-300"
			>
				<div class="flex items-center gap-2">
					<Check class="size-4 shrink-0" aria-hidden="true" />
					<span>{statusNotice}</span>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-xs"
					aria-label="Dismiss notice"
					onclick={() => (statusNotice = null)}
				>
					<X class="size-3.5" aria-hidden="true" />
				</Button>
			</div>
		{/if}

		{#if pendingApprovalBanner}
			<div
				role="status"
				data-testid="runbooks-pending-approval-banner"
				class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-900 dark:text-amber-200"
			>
				<div class="flex flex-wrap items-center gap-2">
					<ShieldAlert class="size-4 shrink-0" aria-hidden="true" />
					<span>
						Runbook execution queued for human approval (request #{pendingApprovalBanner.id}).
					</span>
					<a
						href={`/security?tab=approvals&request=${pendingApprovalBanner.id}`}
						data-testid="runbooks-pending-approval-link"
						class="font-medium underline hover:opacity-80"
					>
						Review in Security Approvals
					</a>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-xs"
					aria-label="Dismiss approval notice"
					onclick={() => (pendingApprovalBanner = null)}
				>
					<X class="size-3.5" aria-hidden="true" />
				</Button>
			</div>
		{/if}

		{#if error}
			<div
				role="alert"
				data-testid="runbooks-error"
				class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
			>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{error}</span>
				</div>
				<Button type="button" size="sm" variant="outline" onclick={loadWorkspace}>Retry</Button>
			</div>
		{/if}

		<div
			role="tablist"
			aria-label="Runbooks workspace views"
			class="flex flex-wrap items-center gap-1 border-b border-border"
		>
			<button
				type="button"
				role="tab"
				id="tab-library"
				aria-selected={activeTab === 'library'}
				aria-controls="panel-library"
				onclick={() => switchTab('library')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'library'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Runbook Library</span>
			</button>

			<button
				type="button"
				role="tab"
				id="tab-schedules"
				aria-selected={activeTab === 'schedules'}
				aria-controls="panel-schedules"
				onclick={() => switchTab('schedules')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'schedules'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Schedules</span>
			</button>
			<button
				type="button"
				role="tab"
				id="tab-history"
				aria-selected={activeTab === 'history'}
				aria-controls="panel-history"
				onclick={() => switchTab('history')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'history'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Execution History</span>
				{#if summary.activeRuns > 0}
					<Badge variant="secondary" class="h-4 px-1.5 text-[10px] tabular-nums">
						{summary.activeRuns}
					</Badge>
				{/if}
			</button>
		</div>

		{#if activeTab === 'library'}
			<div id="panel-library" role="tabpanel" aria-labelledby="tab-library" class="space-y-3">
				<div class="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
					<div class="relative w-full sm:max-w-xs">
						<Search
							class="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
							aria-hidden="true"
						/>
						<input
							type="search"
							aria-label="Search runbooks"
							placeholder="Search runbooks by name or description…"
							bind:value={searchQuery}
							class="h-8 w-full rounded-md border border-input bg-background pr-3 pl-8 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>

					{#if canManageRunbooks}
						<Button
							type="button"
							variant="outline"
							size="sm"
							onclick={() => (editorModal = { kind: 'create' })}
						>
							<Plus class="size-4" aria-hidden="true" />
							<span>New Runbook</span>
						</Button>
					{/if}
				</div>

				{#if loadingWorkspace && runbooks.length === 0}
					<div
						role="status"
						aria-live="polite"
						aria-busy="true"
						class="rounded-lg border border-border bg-card px-4 py-12 text-center text-sm text-muted-foreground"
					>
						Loading runbooks…
					</div>
				{:else if filteredRunbooks.length === 0}
					<div class="flex flex-col items-center gap-2 rounded-lg border border-border bg-card px-6 py-12 text-center">
						<TerminalSquare class="size-7 text-muted-foreground" aria-hidden="true" />
						{#if searchQuery.trim()}
							<p class="text-sm font-medium text-foreground">No runbooks match "{searchQuery.trim()}"</p>
							<p class="text-xs text-muted-foreground">Try clearing or refining your search query.</p>
							<Button type="button" size="sm" variant="outline" class="mt-2" onclick={() => (searchQuery = '')}>
								Clear search
							</Button>
						{:else}
							<p class="text-sm font-medium text-foreground">No runbooks saved yet</p>
							<p class="text-xs text-muted-foreground">
								Create a reusable shell runbook to automate maintenance across your servers.
							</p>
							{#if canManageRunbooks}
								<Button type="button" size="sm" class="mt-2" onclick={() => (editorModal = { kind: 'create' })}>
									<Plus class="size-4" aria-hidden="true" />
									<span>New Runbook</span>
								</Button>
							{/if}
						{/if}
					</div>
				{:else}
					<div class="overflow-hidden rounded-lg border border-border bg-card">
						<div class="overflow-x-auto">
							<table class="w-full text-left text-sm">
								<caption class="sr-only">Saved runbooks</caption>
								<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
									<tr>
										<th scope="col" class="px-4 py-2.5 font-medium">Runbook</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Interpreter</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Default Scope</th>
										<th scope="col" class="hidden px-3 py-2.5 font-medium md:table-cell">Parameters</th>
										<th scope="col" class="hidden px-3 py-2.5 font-medium lg:table-cell">Concurrency & Timeout</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Last Run</th>
										{#if hasAnyLibraryAction}
											<th scope="col" class="px-4 py-2.5 text-right font-medium">Actions</th>
										{/if}
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each filteredRunbooks as rb (rb.id)}
										<tr class="transition-colors hover:bg-muted/20" data-testid={`runbook-row-${rb.id}`}>
											<td class="px-4 py-2.5 align-middle">
												<div class="flex flex-wrap items-center gap-1.5">
													<span class="text-xs font-medium text-foreground">{rb.name}</span>
													{#if rb.mcp_allowed}
														<Badge
															variant="outline"
															data-testid={`runbook-mcp-badge-${rb.id}`}
															class="border-sky-500/40 bg-sky-500/10 text-[10px] text-sky-800 dark:text-sky-300"
														>
															MCP Allowed
														</Badge>
													{/if}
												</div>
												{#if rb.description}
													<div class="max-w-md truncate text-[11px] text-muted-foreground">
														{rb.description}
													</div>
												{/if}
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												<Badge variant="outline" class="font-mono text-[11px]">
													{rb.interpreter}
												</Badge>
											</td>
											<td class="px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap">
												{formatRunbookScope(rb.defaultScopeType, rb.defaultScopeId)}
											</td>
											<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap md:table-cell">
												{(rb.parameters ?? []).length === 0
													? 'None'
													: `${rb.parameters.length} param${rb.parameters.length === 1 ? '' : 's'}`}
											</td>
											<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap lg:table-cell">
												{rb.maxConcurrency}x · {rb.timeoutSeconds}s
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												{#if rb.lastRun}
													<div class="flex items-center gap-1.5">
														<Badge
															variant={rb.lastRun.status === 'failed' ? 'destructive' : 'outline'}
															class="text-[11px] {runStatusBadgeClass(rb.lastRun.status)}"
														>
															{formatRunStatus(rb.lastRun.status)}
														</Badge>
														<span
															class="text-[11px] tabular-nums text-muted-foreground"
															title={formatUtcTime(rb.lastRun.startedAt) ?? rb.lastRun.startedAt}
														>
															{formatRelativeTime(rb.lastRun.startedAt, now) ??
																formatAbsoluteTime(rb.lastRun.startedAt) ??
																rb.lastRun.startedAt}
														</span>
													</div>
												{:else}
													<span class="text-xs text-muted-foreground">Never run</span>
												{/if}
											</td>
											{#if hasAnyLibraryAction}
												<td class="px-4 py-2.5 text-right align-middle whitespace-nowrap">
													<div class="inline-flex items-center justify-end gap-1.5">
														{#if canExecuteRunbooks}
															<Button
																type="button"
																variant="outline"
																size="xs"
																class="h-7 px-2.5 text-xs"
																aria-label={`Run ${rb.name}`}
																onclick={() => (executeTarget = rb)}
															>
																<Play class="size-3" aria-hidden="true" />
																<span>Run</span>
															</Button>
														{/if}
														{#if canManageRunbooks}
															<ActionMenu
																label={`More actions for ${rb.name}`}
																triggerTestId={`runbook-actions-btn-${rb.id}`}
																items={runbookActionItems(rb)}
															/>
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
			</div>
		{:else if activeTab === 'history'}
			<div id="panel-history" role="tabpanel" aria-labelledby="tab-history" class="space-y-3">
				<div class="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
					<div>
						<h2 class="text-sm font-semibold text-foreground">Execution History</h2>
						<p class="text-xs text-muted-foreground">
							Select any run to inspect per-host stdout, exit codes, and applied parameters.
						</p>
					</div>
					<div class="flex flex-wrap items-center gap-2">
						<label class="sr-only" for="runbook-history-status-filter">Run status</label>
						<Select
							id="runbook-history-status-filter"
							aria-label="Filter by run status"
							options={RUN_STATUS_OPTIONS}
							value={statusFilter}
							onchange={(val) => {
								statusFilter = val as RunbookRunStatus | '';
								currentPage = 1;
								void loadRuns(false);
							}}
						/>
						{#if statusFilter !== ''}
							<Button
								type="button"
								size="sm"
								variant="ghost"
								onclick={() => {
									statusFilter = '';
									currentPage = 1;
									void loadRuns(false);
								}}
							>
								Clear
							</Button>
						{/if}
					</div>
				</div>

				{#if loadingRuns && runs.length === 0}
					<div
						role="status"
						aria-live="polite"
						aria-busy="true"
						class="rounded-lg border border-border bg-card px-4 py-12 text-center text-sm text-muted-foreground"
					>
						Loading execution history…
					</div>
				{:else if runs.length === 0}
					<div class="flex flex-col items-center gap-2 rounded-lg border border-border bg-card px-6 py-12 text-center">
						<TerminalSquare class="size-7 text-muted-foreground" aria-hidden="true" />
						{#if statusFilter !== ''}
							<p class="text-sm font-medium text-foreground">No runs match this status filter</p>
							<Button
								type="button"
								size="sm"
								variant="outline"
								class="mt-2"
								onclick={() => {
									statusFilter = '';
									currentPage = 1;
									void loadRuns(false);
								}}
							>
								Clear filter
							</Button>
						{:else if isEmptyRestrictedScope}
							<p class="text-sm font-medium text-foreground">No servers assigned to your scope</p>
							<p class="text-xs text-muted-foreground">
								Runbook executions for assigned server groups or tags will appear here.
							</p>
						{:else}
							<p class="text-sm font-medium text-foreground">No runbook executions yet</p>
							<p class="text-xs text-muted-foreground">
								Execute a runbook from the library to stream live per-host output here.
							</p>
						{/if}
					</div>
				{:else}
					<div class="grid grid-cols-1 items-start gap-4 xl:grid-cols-12">
						<div
							class="overflow-hidden rounded-lg border border-border bg-card {selectedRunId !== null
								? 'xl:col-span-7'
								: 'xl:col-span-12'}"
						>
							<div class="overflow-x-auto">
								<table class="w-full text-left text-sm">
									<caption class="sr-only">Runbook execution history</caption>
									<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
										<tr>
											<th scope="col" class="px-4 py-2.5 font-medium">Runbook</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Status</th>
											<th scope="col" class="hidden px-3 py-2.5 font-medium md:table-cell">Scope</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Targets</th>
											<th scope="col" class="hidden px-3 py-2.5 font-medium sm:table-cell">Started</th>
											<th scope="col" class="px-4 py-2.5 text-right font-medium">Actions</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-border">
										{#each runs as run (run.id)}
											{@const isSelected = selectedRunId === run.id}
											{@const busyCancel = Boolean(cancelBusy[run.id])}
											{@const duration = computeRunDuration(run.startedAt, run.finishedAt)}
											<tr
												data-testid={`run-row-${run.id}`}
												aria-selected={isSelected}
												class="cursor-pointer transition-colors {isSelected
													? 'bg-muted/50'
													: 'hover:bg-muted/20'}"
												onclick={() => inspectRun(run)}
											>
												<td class="px-4 py-2.5 align-middle">
													<div class="text-xs font-medium text-foreground">{run.runbookName}</div>
													<div class="flex flex-wrap items-center gap-1.5 text-[11px] tabular-nums text-muted-foreground">
														<span>#{run.id} · {run.triggeredByUsername || 'System'}</span>
														{#if run.triggerType && run.triggerType !== 'manual'}
															<Badge variant="outline" class="h-4 px-1 text-[9px]">
																{formatTriggerType(run.triggerType)}
															</Badge>
														{/if}
													</div>
													{#if run.skipReason}
														<div class="mt-0.5 text-[10px] text-amber-700 dark:text-amber-300">{run.skipReason}</div>
													{/if}
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<Badge
														variant={run.status === 'failed' ? 'destructive' : 'outline'}
														class="text-[11px] {runStatusBadgeClass(run.status)}"
													>
														{#if run.status === 'running'}
															<Loader2 class="mr-1 size-3 animate-spin" aria-hidden="true" />
														{/if}
														{formatRunStatus(run.status)}
													</Badge>
												</td>
												<td class="hidden px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap md:table-cell">
													{formatRunbookScope(run.scopeType, run.scopeId)}
												</td>
												<td class="px-3 py-2.5 align-middle text-xs tabular-nums whitespace-nowrap">
													<span class="font-medium text-foreground">
														{run.succeededCount}/{run.targetCount}
													</span>
													{#if run.failedCount > 0}
														<span class="ml-1 text-[11px] text-destructive">
															({run.failedCount} failed)
														</span>
													{/if}
													{#if run.canceledCount > 0}
														<span class="ml-1 text-[11px] text-muted-foreground">
															({run.canceledCount} canceled)
														</span>
													{/if}
												</td>
												<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap sm:table-cell">
													<time
														datetime={run.startedAt}
														title={formatUtcTime(run.startedAt) ?? run.startedAt}
													>
														{formatRelativeTime(run.startedAt, now) ??
															formatAbsoluteTime(run.startedAt) ??
															run.startedAt}
													</time>
													{#if duration}
														<div class="text-[11px]">{duration}</div>
													{/if}
												</td>
												<td
													class="px-4 py-2.5 text-right align-middle whitespace-nowrap"
													onclick={(e) => e.stopPropagation()}
												>
													<div class="inline-flex items-center justify-end gap-1.5">
														<Button
															type="button"
															variant="outline"
															size="xs"
															class="h-7 px-2.5 text-xs"
															aria-label={`Inspect run ${run.id}`}
															onclick={() => inspectRun(run)}
														>
															<Eye class="size-3" aria-hidden="true" />
															<span>Inspect</span>
														</Button>
														{#if run.status === 'running' && canExecuteRunbooks}
															<Button
																type="button"
																variant="destructive"
																size="xs"
																class="h-7 px-2.5 text-xs"
																aria-label={`Cancel run ${run.id}`}
																disabled={busyCancel}
																onclick={() => handleInlineCancel(run)}
															>
																{#if busyCancel}
																	<Loader2 class="size-3 animate-spin" aria-hidden="true" />
																{:else}
																	<Ban class="size-3" aria-hidden="true" />
																{/if}
																<span>Cancel</span>
															</Button>
														{/if}
													</div>
												</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>

							<div class="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-muted/20 px-4 py-2">
								<span class="text-xs tabular-nums text-muted-foreground">
									{pagination.total} run{pagination.total === 1 ? '' : 's'}
								</span>
								<div class="flex items-center gap-2">
									<Button
										type="button"
										variant="outline"
										size="sm"
										disabled={pagination.page <= 1 || loadingRuns}
										onclick={() => {
											currentPage = pagination.page - 1;
											void loadRuns(false);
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
										disabled={pagination.page >= pagination.totalPages || loadingRuns}
										onclick={() => {
											currentPage = pagination.page + 1;
											void loadRuns(false);
										}}
									>
										Next
									</Button>
								</div>
							</div>
						</div>

						{#if selectedRunId !== null}
							<div class="xl:col-span-5">
								<RunbookRunDetailPanel
									runId={selectedRunId}
									initialDetail={selectedRunDetail}
									{canExecuteRunbooks}
									onClose={() => {
										selectedRunId = null;
										selectedRunDetail = null;
									}}
									onRunUpdated={handlePanelRunUpdated}
								/>
							</div>
						{/if}
					</div>
				{/if}
			</div>
		{:else if activeTab === 'schedules'}
			<div id="panel-schedules" role="tabpanel" aria-labelledby="tab-schedules">
				<RunbookSchedulesTab
					{runbooks}
					canManage={canManageRunbooks}
					canExecute={canExecuteRunbooks}
					onViewHistory={() => {
						switchTab('history');
					}}
					onRunTriggered={(runId) => {
						selectedRunId = runId;
						selectedRunDetail = null;
						switchTab('history');
						void loadWorkspace();
					}}
				/>
			</div>
		{/if}
	{/if}
</div>

<RunbookEditorModal
	modal={editorModal}
	{isAdmin}
	onClose={() => (editorModal = null)}
	onSuccess={handleEditorSuccess}
/>

<RunbookExecuteModal
	runbook={executeTarget}
	onClose={() => (executeTarget = null)}
	onExecuted={handleExecuted}
	onPendingApproval={handlePendingApproval}
/>

{#if deleteTarget}
	<ModalShell
		open={true}
		title="Delete runbook"
		titleId="runbook-delete-title"
		descriptionText={deleteTarget.name}
		size="sm"
		busy={deleteBusy}
		onClose={() => {
			deleteTarget = null;
			deleteError = null;
		}}
	>
		<Card.Content class="space-y-3 px-5 py-4">
			{#if deleteError}
				<div
					role="alert"
					class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{deleteError}</span>
				</div>
			{/if}
			<p class="text-xs text-muted-foreground">
				Deleting runbook <span class="font-medium text-foreground">{deleteTarget.name}</span> removes
				it from the library. Past execution history snapshots are preserved.
			</p>
		</Card.Content>
		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
			<Button
				type="button"
				variant="outline"
				size="sm"
				onclick={() => {
					deleteTarget = null;
					deleteError = null;
				}}
				disabled={deleteBusy}
			>
				Cancel
			</Button>
			<Button type="button" variant="destructive" size="sm" onclick={confirmDelete} disabled={deleteBusy}>
				{#if deleteBusy}
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				{/if}
				<span>Delete</span>
			</Button>
		</Card.Footer>
	</ModalShell>
{/if}
