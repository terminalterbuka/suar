<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import { AlertCircle, CalendarClock, Loader2, Play, Plus, X } from '@lucide/svelte';
	import { formatAlertScope } from '$lib/alerts/client';
	import type { AlertChannel } from '$lib/alerts/types';
	import { ApiError } from '$lib/api/client';
	import TriageScheduleModal, {
		type TriageScheduleModalState
	} from '$lib/components/triage/TriageScheduleModal.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import {
		DEFAULT_TRIAGE_CHECKS,
		deleteTriageSchedule,
		formatTriageApiError,
		formatTriageCheckLabel,
		formatTriageDeliveryMode,
		formatTriageStatus,
		formatTriageWindow,
		listTriageChecks,
		listTriageSchedules,
		runTriageScheduleNow,
		triageStatusBadgeClass,
		updateTriageSchedule
	} from '$lib/triage/client';
	import type { TriageCheckDescriptor, TriageSchedule } from '$lib/triage/types';
	import { formatLocalTime, formatUtcTime } from '$lib/utils/datetime';

	let {
		channels,
		canManageAlerts,
		isEmptyRestrictedScope = false,
		refreshSignal = 0,
		onNotice,
		onUnauthorized
	}: {
		channels: AlertChannel[];
		canManageAlerts: boolean;
		isEmptyRestrictedScope?: boolean;
		refreshSignal?: number;
		onNotice?: (message: string) => void;
		onUnauthorized?: () => Promise<void> | void;
	} = $props();

	let schedules = $state<TriageSchedule[]>([]);
	let checks = $state<TriageCheckDescriptor[]>(DEFAULT_TRIAGE_CHECKS);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let manualReloadTick = $state(0);

	let toggleBusy = $state<Record<number, boolean>>({});
	let runNowBusy = $state<Record<number, boolean>>({});

	let modal = $state<TriageScheduleModalState | null>(null);
	let deleteTarget = $state<TriageSchedule | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let loadSeq = 0;
	let lastRefreshSignal = 0;
	let destroyed = false;

	$effect(() => {
		const currentRefreshSignal = refreshSignal;
		void manualReloadTick;
		const isBackground = currentRefreshSignal > 0 && currentRefreshSignal !== lastRefreshSignal;
		lastRefreshSignal = currentRefreshSignal;

		const seq = ++loadSeq;
		const controller = new AbortController();
		if (untrack(() => schedules.length) === 0) {
			loading = true;
		}
		loadError = null;

		const reqOpts = { signal: controller.signal, background: isBackground };

		Promise.all([
			listTriageSchedules(fetch, reqOpts),
			listTriageChecks(fetch, reqOpts).catch(() => DEFAULT_TRIAGE_CHECKS)
		])
			.then(([fetchedSchedules, fetchedChecks]) => {
				if (destroyed || controller.signal.aborted || seq !== loadSeq) return;
				schedules = fetchedSchedules;
				checks = fetchedChecks.length > 0 ? fetchedChecks : DEFAULT_TRIAGE_CHECKS;
				loading = false;
			})
			.catch(async (err) => {
				if (destroyed || controller.signal.aborted || seq !== loadSeq) return;
				if (err instanceof ApiError && err.code === 'aborted') return;
				if (err instanceof ApiError && err.status === 401 && onUnauthorized) {
					await onUnauthorized();
					return;
				}
				loadError = formatTriageApiError(err, 'Failed to load scheduled triage reports.');
				loading = false;
			});

		return () => {
			controller.abort();
		};
	});

	function channelNames(channelIds: number[]): string[] {
		const byId = new Map(channels.map((ch) => [ch.id, ch.name]));
		return channelIds.map((id) => byId.get(id) ?? `#${id}`);
	}

	function scheduleActionItems(schedule: TriageSchedule): ActionMenuItem[] {
		if (!canManageAlerts) return [];
		return [
			{
				id: 'edit',
				label: 'Edit',
				title: `Edit schedule ${schedule.name}`,
				onclick: () => (modal = { kind: 'edit', schedule })
			},
			{
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				title: `Delete schedule ${schedule.name}`,
				onclick: () => {
					deleteError = null;
					deleteTarget = schedule;
				}
			}
		];
	}

	async function handleToggleEnabled(schedule: TriageSchedule) {
		if (!canManageAlerts || toggleBusy[schedule.id]) return;
		toggleBusy = { ...toggleBusy, [schedule.id]: true };
		loadError = null;
		try {
			const updated = await updateTriageSchedule(schedule.id, {
				name: schedule.name,
				enabled: !schedule.enabled,
				scopeType: schedule.scopeType,
				scopeId: schedule.scopeId ?? null,
				checks: [...(schedule.checks ?? [])],
				runTimes: [...(schedule.runTimes ?? [])],
				timezone: schedule.timezone,
				windowHours: schedule.windowHours,
				deliveryMode: schedule.deliveryMode,
				channelIds: [...(schedule.channelIds ?? [])]
			});
			schedules = schedules.map((item) => (item.id === schedule.id ? updated : item));
			onNotice?.(`${updated.enabled ? 'Enabled' : 'Disabled'} schedule "${updated.name}".`);
		} catch (err) {
			if (err instanceof ApiError && err.status === 401 && onUnauthorized) {
				await onUnauthorized();
				return;
			}
			loadError = formatTriageApiError(err, 'Failed to update schedule.');
		} finally {
			const next = { ...toggleBusy };
			delete next[schedule.id];
			toggleBusy = next;
		}
	}

	async function handleRunNow(schedule: TriageSchedule) {
		if (!canManageAlerts || runNowBusy[schedule.id]) return;
		runNowBusy = { ...runNowBusy, [schedule.id]: true };
		loadError = null;
		try {
			const summary = await runTriageScheduleNow(schedule.id);
			const statusLabel = summary.overallStatus
				? ` (${formatTriageStatus(summary.overallStatus)})`
				: '';
			const targetCount = summary.totalTargets ?? summary.serverCount;
			const serverPart =
				typeof targetCount === 'number'
					? ` across ${targetCount} server${targetCount === 1 ? '' : 's'}`
					: '';
			onNotice?.(`Executed schedule "${schedule.name}"${statusLabel}${serverPart}.`);
			manualReloadTick += 1;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401 && onUnauthorized) {
				await onUnauthorized();
				return;
			}
			loadError = formatTriageApiError(err, `Failed to execute schedule "${schedule.name}".`);
		} finally {
			const next = { ...runNowBusy };
			delete next[schedule.id];
			runNowBusy = next;
		}
	}

	async function confirmDelete() {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			const target = deleteTarget;
			await deleteTriageSchedule(target.id);
			deleteTarget = null;
			onNotice?.(`Deleted schedule "${target.name}".`);
			manualReloadTick += 1;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401 && onUnauthorized) {
				await onUnauthorized();
				return;
			}
			deleteError = formatTriageApiError(err, 'Unable to delete scheduled report.');
		} finally {
			deleteBusy = false;
		}
	}

	async function handleModalSuccess(notice: string) {
		modal = null;
		onNotice?.(notice);
		manualReloadTick += 1;
	}

	onDestroy(() => {
		destroyed = true;
	});
</script>

<svelte:window
	onkeydown={(event) => {
		if (deleteTarget && event.key === 'Escape' && !deleteBusy) {
			deleteTarget = null;
			deleteError = null;
		}
	}}
/>

<div class="space-y-3" data-testid="scheduled-reports-tab">
	<div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
		<div>
			<h2 class="text-sm font-semibold text-foreground">Scheduled Reports</h2>
			<p class="text-xs text-muted-foreground">
				Schedule recurring diagnostic triage runs at specific local times and deliver summaries to notification channels.
			</p>
		</div>
		{#if canManageAlerts}
			<Button type="button" size="sm" onclick={() => (modal = { kind: 'create' })}>
				<Plus class="size-4" aria-hidden="true" />
				<span>Create schedule</span>
			</Button>
		{/if}
	</div>

	{#if loadError}
		<div
			role="alert"
			data-testid="schedules-error"
			class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-xs text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{loadError}</span>
			</div>
			<Button type="button" size="xs" variant="outline" onclick={() => (manualReloadTick += 1)}>
				Retry
			</Button>
		</div>
	{/if}

	{#if loading && schedules.length === 0}
		<div
			role="status"
			aria-live="polite"
			aria-busy="true"
			class="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground"
		>
			Loading scheduled reports…
		</div>
	{:else if schedules.length === 0}
		<div class="flex flex-col items-center gap-2 rounded-lg border border-border bg-card px-6 py-12 text-center">
			<CalendarClock class="size-7 text-muted-foreground" aria-hidden="true" />
			{#if isEmptyRestrictedScope}
				<p class="text-sm font-medium text-foreground">No servers assigned to your scope</p>
				<p class="text-xs text-muted-foreground">
					No servers are currently assigned to your scope. Scheduled triage reports for assigned server groups or tags will appear here.
				</p>
			{:else}
				<p class="text-sm font-medium text-foreground">No scheduled reports configured</p>
				<p class="text-xs text-muted-foreground">
					Create a schedule to run automated dmesg, bruteforce, and service triage checks daily.
				</p>
				{#if canManageAlerts}
					<Button type="button" size="sm" class="mt-2" onclick={() => (modal = { kind: 'create' })}>
						<Plus class="size-4" aria-hidden="true" />
						<span>Create schedule</span>
					</Button>
				{/if}
			{/if}
		</div>
	{:else}
		<div class="overflow-hidden rounded-lg border border-border bg-card">
			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<caption class="sr-only">Scheduled diagnostic triage reports</caption>
					<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
						<tr>
							<th scope="col" class="px-4 py-2.5 font-medium">Name &amp; Checks</th>
							<th scope="col" class="px-3 py-2.5 font-medium">Schedule</th>
							<th scope="col" class="px-3 py-2.5 font-medium">Scope</th>
							<th scope="col" class="hidden px-3 py-2.5 font-medium lg:table-cell">Delivery</th>
							<th scope="col" class="hidden px-3 py-2.5 font-medium md:table-cell">Last Run</th>
							<th scope="col" class="hidden px-3 py-2.5 font-medium xl:table-cell">Next Run</th>
							<th scope="col" class="px-3 py-2.5 font-medium">Status</th>
							{#if canManageAlerts}
								<th scope="col" class="px-4 py-2.5 text-right font-medium">Actions</th>
							{/if}
						</tr>
					</thead>
					<tbody class="divide-y divide-border">
						{#each schedules as schedule (schedule.id)}
							{@const busyToggle = Boolean(toggleBusy[schedule.id])}
							{@const busyRun = Boolean(runNowBusy[schedule.id])}
							{@const chNames = channelNames(schedule.channelIds ?? [])}
							<tr class="transition-colors hover:bg-muted/20" data-testid={`schedule-row-${schedule.id}`}>
								<td class="px-4 py-2.5 align-middle">
									<div class="text-xs font-medium text-foreground">{schedule.name}</div>
									<div class="mt-1 flex flex-wrap items-center gap-1">
										<Badge variant="outline" class="font-mono text-[10px]">
											{formatTriageWindow(schedule.windowHours)}
										</Badge>
										{#each schedule.checks ?? [] as checkId (checkId)}
											<Badge variant="secondary" class="text-[10px]">
												{formatTriageCheckLabel(checkId)}
											</Badge>
										{/each}
									</div>
								</td>

								<td class="px-3 py-2.5 align-middle whitespace-nowrap">
									<div class="flex flex-wrap items-center gap-1">
										{#each schedule.runTimes ?? [] as runTime (runTime)}
											<span class="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px] font-medium text-foreground">
												{runTime}
											</span>
										{/each}
									</div>
									<div class="mt-0.5 font-mono text-[11px] text-muted-foreground">
										{schedule.timezone}
									</div>
								</td>

								<td class="px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap">
									{formatAlertScope(schedule.scopeType, undefined, schedule.scopeId)}
								</td>

								<td class="hidden px-3 py-2.5 align-middle lg:table-cell">
									<div class="text-xs text-foreground">
										{formatTriageDeliveryMode(schedule.deliveryMode)}
									</div>
									{#if chNames.length === 0}
										<div class="text-[11px] text-muted-foreground">No channels</div>
									{:else}
										<div class="mt-0.5 flex flex-wrap gap-1">
											{#each chNames as chName, idx (`${chName}-${idx}`)}
												<Badge variant="secondary" class="text-[10px]">
													{chName}
												</Badge>
											{/each}
										</div>
									{/if}
								</td>

								<td class="hidden px-3 py-2.5 align-middle whitespace-nowrap md:table-cell">
									{#if schedule.lastStatus}
										<Badge
											variant="outline"
											class={`text-[10px] ${triageStatusBadgeClass(schedule.lastStatus)}`}
										>
											{formatTriageStatus(schedule.lastStatus)}
										</Badge>
									{/if}
									<div class="mt-0.5 text-[11px] text-muted-foreground">
										{#if schedule.lastRunAt}
											<time
												datetime={schedule.lastRunAt}
												title={formatUtcTime(schedule.lastRunAt) ?? schedule.lastRunAt}
											>
												{formatLocalTime(schedule.lastRunAt) ?? schedule.lastRunAt}
											</time>
										{:else}
											<span>Never</span>
										{/if}
									</div>
								</td>

								<td class="hidden px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap xl:table-cell">
									{#if schedule.nextRunAt && schedule.enabled}
										<time
											datetime={schedule.nextRunAt}
											title={formatUtcTime(schedule.nextRunAt) ?? schedule.nextRunAt}
										>
											{formatLocalTime(schedule.nextRunAt) ?? schedule.nextRunAt}
										</time>
									{:else}
										<span>—</span>
									{/if}
								</td>

								<td class="px-3 py-2.5 align-middle whitespace-nowrap">
									{#if canManageAlerts}
										<button
											type="button"
											role="switch"
											aria-checked={schedule.enabled}
											aria-label={`Toggle schedule ${schedule.name}`}
											disabled={busyToggle}
											onclick={() => handleToggleEnabled(schedule)}
											class="inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 text-[11px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 {schedule.enabled
												? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
												: 'border-border bg-muted/60 text-muted-foreground hover:bg-muted'}"
										>
											{#if busyToggle}
												<Loader2 class="size-3 animate-spin" aria-hidden="true" />
											{:else}
												<span
													class="size-1.5 rounded-full {schedule.enabled
														? 'bg-emerald-500 dark:bg-emerald-400'
														: 'bg-muted-foreground/70'}"
													aria-hidden="true"
												></span>
											{/if}
											<span>{schedule.enabled ? 'Enabled' : 'Disabled'}</span>
										</button>
									{:else}
										<Badge
											variant="outline"
											class="text-[11px] {schedule.enabled
												? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
												: 'border-border bg-muted/60 text-muted-foreground'}"
										>
											{schedule.enabled ? 'Enabled' : 'Disabled'}
										</Badge>
									{/if}
								</td>

								{#if canManageAlerts}
									<td class="px-4 py-2.5 text-right align-middle whitespace-nowrap">
										<div class="inline-flex items-center justify-end gap-1.5">
											<Button
												type="button"
												variant="outline"
												size="xs"
												class="h-7 px-2.5 text-xs"
												disabled={busyRun}
												aria-label={`Run schedule ${schedule.name} now`}
												onclick={() => handleRunNow(schedule)}
											>
												{#if busyRun}
													<Loader2 class="size-3 animate-spin" aria-hidden="true" />
												{:else}
													<Play class="size-3" aria-hidden="true" />
												{/if}
												<span>Run Now</span>
											</Button>
											<ActionMenu
												label={`Actions for schedule ${schedule.name}`}
												triggerTestId={`schedule-actions-btn-${schedule.id}`}
												items={scheduleActionItems(schedule)}
											/>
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

<TriageScheduleModal
	{modal}
	{channels}
	{checks}
	onClose={() => (modal = null)}
	onSuccess={handleModalSuccess}
/>

{#if deleteTarget}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="schedule-delete-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-md gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div>
					<Card.Title id="schedule-delete-title" class="text-base">
						Delete scheduled report
					</Card.Title>
					<Card.Description class="mt-0.5 text-xs">
						{deleteTarget.name}
					</Card.Description>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={() => {
						deleteTarget = null;
						deleteError = null;
					}}
					disabled={deleteBusy}
					aria-label="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>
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
					Deleting schedule <span class="font-medium text-foreground">{deleteTarget.name}</span>
					stops future scheduled triage runs. Past per-server triage run records are preserved.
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
		</Card.Root>
	</div>
{/if}
