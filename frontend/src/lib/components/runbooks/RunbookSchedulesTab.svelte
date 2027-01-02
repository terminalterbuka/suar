<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		CalendarClock,
		History,
		Loader2,
		Pencil,
		Play,
		Plus,
		RefreshCw,
		Search,
		ShieldAlert,
		Trash2
	} from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		formatAbsoluteTime,
		formatRelativeTime,
		formatUtcTime
	} from '$lib/fleet/format';
	import {
		deleteRunbookSchedule,
		formatRunStatus,
		formatRunbookApiError,
		formatRunbookScope,
		listRunbookSchedules,
		runNowRunbookSchedule,
		updateRunbookSchedule
	} from '$lib/runbooks/client';
	import {
		isRunbookPendingApproval,
		type Runbook,
		type RunbookSchedule
	} from '$lib/runbooks/types';
	import RunbookScheduleModal from './RunbookScheduleModal.svelte';

	let {
		runbooks,
		canManage = false,
		canExecute = false,
		onViewHistory,
		onRunTriggered
	}: {
		runbooks: Runbook[];
		canManage?: boolean;
		canExecute?: boolean;
		onViewHistory?: (scheduleId: number) => void;
		onRunTriggered?: (runId: number) => void;
	} = $props();

	let schedules = $state<RunbookSchedule[]>([]);
	let loading = $state(false);
	let errorMsg = $state<string | null>(null);
	let pendingApprovalBanner = $state<{ id: number; scheduleName: string } | null>(null);
	let searchQuery = $state('');
	let modalOpen = $state(false);
	let editingSchedule = $state<RunbookSchedule | null>(null);
	let actionBusyId = $state<number | null>(null);
	let now = $state(Date.now());
	let refreshing = $state(false);
	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let clockTimer: ReturnType<typeof setInterval> | null = null;
	let visibilityHandler: (() => void) | null = null;

	const filtered = $derived.by(() => {
		const q = searchQuery.trim().toLowerCase();
		if (!q) return schedules;
		return schedules.filter(
			(s) =>
				s.name.toLowerCase().includes(q) ||
				s.runbookName.toLowerCase().includes(q) ||
				(s.cronExpr ?? '').toLowerCase().includes(q) ||
				s.timezone.toLowerCase().includes(q)
		);
	});

	function statusBadgeClass(status?: string | null): string {
		switch (status) {
			case 'completed':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'running':
				return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300';
			case 'skipped_overlap':
			case 'skipped_misfire':
			case 'partial_failed':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'failed':
			case 'timed_out':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	async function loadSchedules(background = false) {
		if (background) {
			if (refreshing || loading) return;
			refreshing = true;
		} else {
			loading = true;
		}
		errorMsg = null;
		try {
			const res = await listRunbookSchedules({}, fetch, { background });
			schedules = res.items ?? [];
		} catch (err) {
			errorMsg = formatRunbookApiError(err, 'Failed to load runbook schedules.');
		} finally {
			if (background) {
				refreshing = false;
			} else {
				loading = false;
			}
		}
	}

	async function toggleEnabled(sc: RunbookSchedule) {
		if (!canManage || actionBusyId !== null) return;
		actionBusyId = sc.id;
		errorMsg = null;
		try {
			await updateRunbookSchedule(sc.id, { enabled: !sc.enabled });
			await loadSchedules(true);
		} catch (err) {
			errorMsg = formatRunbookApiError(err, 'Failed to update schedule state.');
		} finally {
			actionBusyId = null;
		}
	}

	async function handleRunNow(sc: RunbookSchedule) {
		if (!canExecute || actionBusyId !== null) return;
		actionBusyId = sc.id;
		errorMsg = null;
		pendingApprovalBanner = null;
		try {
			const res = await runNowRunbookSchedule(sc.id);
			await loadSchedules(true);
			if (isRunbookPendingApproval(res)) {
				pendingApprovalBanner = { id: res.approval.id, scheduleName: sc.name };
			} else {
				onRunTriggered?.(res.run.id);
			}
		} catch (err) {
			errorMsg = formatRunbookApiError(err, 'Failed to trigger schedule.');
		} finally {
			actionBusyId = null;
		}
	}

	async function handleDelete(sc: RunbookSchedule) {
		if (!canManage || actionBusyId !== null) return;
		actionBusyId = sc.id;
		errorMsg = null;
		try {
			await deleteRunbookSchedule(sc.id);
			await loadSchedules(true);
		} catch (err) {
			errorMsg = formatRunbookApiError(err, 'Failed to delete schedule.');
		} finally {
			actionBusyId = null;
		}
	}

	onMount(() => {
		void loadSchedules(false);
		pollTimer = setInterval(() => {
			if (document.hidden || loading || refreshing) return;
			void loadSchedules(true);
		}, 15_000);
		clockTimer = setInterval(() => (now = Date.now()), 30_000);
		visibilityHandler = () => {
			if (!document.hidden && !loading && !refreshing) {
				void loadSchedules(true);
			}
		};
		document.addEventListener('visibilitychange', visibilityHandler);
	});

	onDestroy(() => {
		if (pollTimer) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
		if (clockTimer) {
			clearInterval(clockTimer);
			clockTimer = null;
		}
		if (visibilityHandler) {
			document.removeEventListener('visibilitychange', visibilityHandler);
			visibilityHandler = null;
		}
	});
</script>

<div class="space-y-4" data-testid="runbook-schedules-tab">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="relative w-full max-w-xs">
			<Search class="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
			<input
				type="search"
				autocomplete="off"
				aria-label="Search schedules"
				placeholder="Search schedules…"
				bind:value={searchQuery}
				class="h-8 w-full rounded-md border border-input bg-background pr-3 pl-8 text-xs text-foreground placeholder:text-muted-foreground"
			/>
		</div>
		<div class="flex items-center gap-2">
			<Button type="button" variant="outline" size="sm" onclick={() => void loadSchedules(false)}>
				<RefreshCw class="size-3.5" aria-hidden="true" />
				<span>Refresh</span>
			</Button>
			{#if canManage}
				<Button
					type="button"
					size="sm"
					data-testid="new-schedule-btn"
					disabled={runbooks.length === 0}
					onclick={() => {
						editingSchedule = null;
						modalOpen = true;
					}}
				>
					<Plus class="size-3.5" aria-hidden="true" />
					<span>New Schedule</span>
				</Button>
			{/if}
		</div>
	</div>

	{#if errorMsg}
		<div class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive" role="alert">
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{errorMsg}</span>
		</div>
	{/if}

	{#if pendingApprovalBanner}
		<div
			role="status"
			data-testid="schedule-pending-approval-banner"
			class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200"
		>
			<div class="flex items-center gap-2">
				<ShieldAlert class="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
				<span>
					Schedule <strong>{pendingApprovalBanner.scheduleName}</strong> requires human approval before execution (Request #{pendingApprovalBanner.id}).
				</span>
			</div>
			<a
				href={`/security?tab=approvals&request=${pendingApprovalBanner.id}`}
				class="font-medium underline underline-offset-2 hover:text-foreground"
			>
				Review Approval
			</a>
		</div>
	{/if}

	<div class="overflow-x-auto rounded-lg border border-border bg-card">
		<table class="w-full text-left text-xs">
			<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
				<tr>
					<th class="px-4 py-2.5 font-medium">Schedule</th>
					<th class="px-4 py-2.5 font-medium">Runbook</th>
					<th class="px-4 py-2.5 font-medium">Timing</th>
					<th class="px-4 py-2.5 font-medium">Target</th>
					<th class="px-4 py-2.5 font-medium">Next Run</th>
					<th class="px-4 py-2.5 font-medium">Last Status</th>
					<th class="px-4 py-2.5 font-medium">Enabled</th>
					<th class="px-4 py-2.5 text-right font-medium">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-border">
				{#if loading && schedules.length === 0}
					<tr>
						<td colspan="8" class="px-4 py-8 text-center text-muted-foreground">
							<Loader2 class="mx-auto size-4 animate-spin" />
						</td>
					</tr>
				{:else if filtered.length === 0}
					<tr>
						<td colspan="8" class="px-4 py-8 text-center text-muted-foreground">
							<CalendarClock class="mx-auto mb-2 size-5 opacity-50" aria-hidden="true" />
							<span>No runbook schedules found.</span>
						</td>
					</tr>
				{:else}
					{#each filtered as sc (sc.id)}
						<tr class="hover:bg-muted/25" data-testid={`schedule-row-${sc.id}`}>
							<td class="px-4 py-2.5 font-medium text-foreground">{sc.name}</td>
							<td class="px-4 py-2.5 text-muted-foreground">{sc.runbookName}</td>
							<td class="px-4 py-2.5">
								{#if sc.scheduleType === 'recurring'}
									<div class="font-mono text-[11px] text-foreground">{sc.cronExpr}</div>
								{:else}
									<div class="text-[11px] text-foreground">One-time</div>
								{/if}
								<div class="text-[10px] text-muted-foreground">{sc.timezone}</div>
							</td>
							<td class="px-4 py-2.5 text-muted-foreground">
								<div class="flex flex-wrap items-center gap-1.5">
									<Badge variant="outline" class="h-4 px-1 text-[9px]">
										{sc.scopeMode === 'inherit' ? 'Default' : 'Override'}
									</Badge>
									<span>
										{sc.scopeMode === 'inherit'
											? 'Runbook scope'
											: sc.scopeType === 'custom'
												? `${sc.serverIds.length} servers`
												: formatRunbookScope(sc.scopeType, sc.scopeId)}
									</span>
								</div>
							</td>
							<td class="px-4 py-2.5 whitespace-nowrap">
								{#if sc.nextRunAt}
									<time
										datetime={sc.nextRunAt}
										title={formatUtcTime(sc.nextRunAt) ?? sc.nextRunAt}
										class="block text-foreground"
									>
										{formatAbsoluteTime(sc.nextRunAt) ?? sc.nextRunAt}
									</time>
									<span class="text-[10px] text-muted-foreground">{formatRelativeTime(sc.nextRunAt, now) ?? ''}</span>
								{:else}
									<span class="text-muted-foreground">—</span>
								{/if}
							</td>
							<td class="px-4 py-2.5 whitespace-nowrap">
								{#if sc.lastStatus}
									<Badge variant="outline" class={`text-[10px] ${statusBadgeClass(sc.lastStatus)}`}>
										{formatRunStatus(sc.lastStatus)}
									</Badge>
								{:else}
									<span class="text-muted-foreground">Never</span>
								{/if}
							</td>
							<td class="px-4 py-2.5">
								<button
									type="button"
									disabled={!canManage || actionBusyId === sc.id}
									onclick={() => void toggleEnabled(sc)}
									class={`rounded-full px-2 py-0.5 text-[10px] font-medium transition ${
										sc.enabled
											? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
											: 'bg-muted text-muted-foreground'
									} ${!canManage ? 'cursor-default opacity-70' : 'hover:opacity-80'}`}
								>
									{sc.enabled ? 'Enabled' : 'Paused'}
								</button>
							</td>
							<td class="px-4 py-2.5 text-right whitespace-nowrap">
								<div class="inline-flex items-center gap-1">
									{#if canExecute}
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											title="Run Now"
											aria-label={`Run ${sc.name} now`}
											disabled={actionBusyId === sc.id}
											onclick={() => void handleRunNow(sc)}
										>
											<Play class="size-3.5" />
										</Button>
									{/if}
									<Button
										type="button"
										variant="ghost"
										size="icon-sm"
										title="History"
										aria-label={`View history for ${sc.name}`}
										onclick={() => onViewHistory?.(sc.id)}
									>
										<History class="size-3.5" />
									</Button>
									{#if canManage}
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											title="Edit"
											aria-label={`Edit ${sc.name}`}
											onclick={() => {
												editingSchedule = sc;
												modalOpen = true;
											}}
										>
											<Pencil class="size-3.5" />
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											title="Delete"
											aria-label={`Delete ${sc.name}`}
											disabled={actionBusyId === sc.id}
											onclick={() => void handleDelete(sc)}
										>
											<Trash2 class="size-3.5 text-destructive" />
										</Button>
									{/if}
								</div>
							</td>
						</tr>
					{/each}
				{/if}
			</tbody>
		</table>
	</div>
</div>

<RunbookScheduleModal
	open={modalOpen}
	schedule={editingSchedule}
	{runbooks}
	onClose={() => (modalOpen = false)}
	onSaved={() => void loadSchedules(true)}
/>
