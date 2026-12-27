<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		CalendarClock,
		ExternalLink,
		Loader2,
		Pencil,
		Plus,
		RefreshCw,
		Trash2,
		Wrench
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { DOCS_URLS } from '$lib/docs/links';
	import {
		deleteMaintenanceWindow,
		formatMaintenanceApiError,
		formatMaintenanceDurationMinutes,
		formatMaintenanceTarget,
		getActiveMaintenance,
		listMaintenanceWindows,
		updateMaintenanceWindow,
		type ActiveMaintenanceSummary,
		type MaintenanceStatus,
		type MaintenanceWindow
	} from '$lib/api/maintenance';
	import MaintenanceWindowModal, {
		type MaintenanceWindowModalState
	} from '$lib/components/alerts/MaintenanceWindowModal.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';

	interface Props {
		canManageAlerts: boolean;
		allowAllScope?: boolean;
		refreshSignal?: number;
		onNotice?: (msg: string) => void;
		onUnauthorized?: () => Promise<void> | void;
	}

	const {
		canManageAlerts,
		allowAllScope = true,
		refreshSignal = 0,
		onNotice,
		onUnauthorized
	}: Props = $props();

	let loading = $state(true);
	let errorMsg = $state<string | null>(null);
	let windows = $state<MaintenanceWindow[]>([]);
	let activeSummary = $state<ActiveMaintenanceSummary>({ windows: [], affected_server_ids: [] });

	let modal = $state<MaintenanceWindowModalState | null>(null);
	let togglingId = $state<number | null>(null);
	let deleteTarget = $state<MaintenanceWindow | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let abortController: AbortController | null = null;
	let loadSeq = 0;

	function statusBadgeClass(status: MaintenanceStatus): string {
		switch (status) {
			case 'active':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'scheduled':
				return 'border-sky-500/30 bg-sky-500/10 text-sky-800 dark:text-sky-300';
			case 'disabled':
				return 'border-border bg-muted/40 text-muted-foreground';
			case 'expired':
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function statusLabel(status: MaintenanceStatus): string {
		switch (status) {
			case 'active':
				return 'Active';
			case 'scheduled':
				return 'Scheduled';
			case 'disabled':
				return 'Disabled';
			case 'expired':
				return 'Expired';
		}
	}

	function formatTimestamp(iso: string | null | undefined): string {
		if (!iso) return '—';
		const d = new Date(iso);
		if (Number.isNaN(d.getTime())) return iso;
		return d.toLocaleString();
	}

	async function loadMaintenance(): Promise<void> {
		const seq = ++loadSeq;
		abortController?.abort();
		const controller = new AbortController();
		abortController = controller;
		loading = true;
		errorMsg = null;

		try {
			const [list, active] = await Promise.all([
				listMaintenanceWindows({ signal: controller.signal }),
				getActiveMaintenance({ signal: controller.signal }).catch(
					(): ActiveMaintenanceSummary => ({ windows: [], affected_server_ids: [] })
				)
			]);
			if (seq !== loadSeq || controller.signal.aborted) return;
			windows = list;
			activeSummary = active;
		} catch (err) {
			if (seq !== loadSeq || controller.signal.aborted) return;
			if (err instanceof ApiError && err.status === 401) {
				await onUnauthorized?.();
				return;
			}
			errorMsg = formatMaintenanceApiError(err, 'Failed to load maintenance windows.');
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	async function handleToggleEnabled(win: MaintenanceWindow): Promise<void> {
		if (!canManageAlerts || togglingId !== null) return;
		togglingId = win.id;
		errorMsg = null;
		try {
			await updateMaintenanceWindow(win.id, {
				name: win.name,
				description: win.description,
				enabled: !win.enabled,
				schedule_type: win.schedule_type,
				starts_at: win.starts_at ?? null,
				ends_at: win.ends_at ?? null,
				cron_expr: win.cron_expr ?? null,
				duration_minutes: win.duration_minutes ?? null,
				timezone: win.timezone,
				target_type: win.target_type,
				target_id: win.target_id ?? null,
				suppress_alerts: win.suppress_alerts,
				exclude_from_sla: win.exclude_from_sla
			});
			onNotice?.(
				!win.enabled
					? `Enabled maintenance window "${win.name}".`
					: `Disabled maintenance window "${win.name}".`
			);
			await loadMaintenance();
		} catch (err) {
			errorMsg = formatMaintenanceApiError(err, 'Unable to update maintenance window.');
		} finally {
			togglingId = null;
		}
	}

	async function confirmDelete(): Promise<void> {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			const name = deleteTarget.name;
			await deleteMaintenanceWindow(deleteTarget.id);
			deleteTarget = null;
			onNotice?.(`Deleted maintenance window "${name}".`);
			await loadMaintenance();
		} catch (err) {
			deleteError = formatMaintenanceApiError(err, 'Unable to delete maintenance window.');
		} finally {
			deleteBusy = false;
		}
	}

	async function handleModalSuccess(notice: string): Promise<void> {
		modal = null;
		onNotice?.(notice);
		await loadMaintenance();
	}

	$effect(() => {
		void refreshSignal;
		void loadMaintenance();
	});

	onDestroy(() => {
		abortController?.abort();
	});
</script>

<div class="space-y-4" data-testid="maintenance-tab">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<div class="flex items-center gap-2">
				<h2 class="text-sm font-semibold text-foreground">Scheduled Maintenance Windows</h2>
				<a
					href={DOCS_URLS.incidentOperations}
					target="_blank"
					rel="noopener noreferrer"
					data-testid="maintenance-docs-link"
					class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
				>
					<span>View docs</span>
					<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
				</a>
			</div>
			<p class="text-xs text-muted-foreground">
				Suppress firing alerts and exclude planned downtime from Uptime SLA calculations.
			</p>
		</div>
		<div class="flex items-center gap-2">
			<Button
				type="button"
				variant="outline"
				size="sm"
				class="h-8"
				disabled={loading}
				onclick={() => void loadMaintenance()}
			>
				<RefreshCw class="mr-1.5 size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				Refresh
			</Button>
			{#if canManageAlerts}
				<Button
					type="button"
					size="sm"
					class="h-8"
					data-testid="maintenance-new-button"
					onclick={() => (modal = { kind: 'create' })}
				>
					<Plus class="mr-1.5 size-3.5" aria-hidden="true" />
					New Window
				</Button>
			{/if}
		</div>
	</div>

	{#if activeSummary.windows.length > 0}
		<div
			data-testid="maintenance-active-strip"
			class="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:text-amber-200"
		>
			<Wrench class="size-3.5 shrink-0" aria-hidden="true" />
			<span class="font-medium">
				{activeSummary.windows.length} active maintenance {activeSummary.windows.length === 1 ? 'window' : 'windows'}
			</span>
			{#if activeSummary.affected_server_ids.length > 0}
				<span class="text-amber-800/90 dark:text-amber-200/90">
					· Affecting <span class="font-mono font-semibold tabular-nums">{activeSummary.affected_server_ids.length}</span>
					{activeSummary.affected_server_ids.length === 1 ? 'server' : 'servers'}
				</span>
			{/if}
		</div>
	{/if}

	{#if errorMsg}
		<div
			role="alert"
			data-testid="maintenance-tab-error"
			class="flex items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{errorMsg}</span>
			</div>
			<Button type="button" variant="outline" size="sm" class="h-7 text-xs" onclick={() => void loadMaintenance()}>
				Retry
			</Button>
		</div>
	{/if}

	{#if loading && windows.length === 0}
		<div class="flex items-center gap-2 rounded-lg border border-border bg-card px-4 py-8 text-xs text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading maintenance windows…</span>
		</div>
	{:else if windows.length === 0}
		<div
			data-testid="maintenance-empty-state"
			class="rounded-lg border border-dashed border-border bg-card px-6 py-10 text-center"
		>
			<CalendarClock class="mx-auto size-7 text-muted-foreground" aria-hidden="true" />
			<p class="mt-2 text-sm font-medium text-foreground">No maintenance windows configured</p>
			<p class="mt-1 text-xs text-muted-foreground">
				Schedule one-time or recurring windows to silence planned alert noise and keep SLA metrics clean.
			</p>
			{#if canManageAlerts}
				<div class="mt-4">
					<Button type="button" size="sm" onclick={() => (modal = { kind: 'create' })}>
						<Plus class="mr-1.5 size-3.5" aria-hidden="true" />
						New Window
					</Button>
				</div>
			{/if}
		</div>
	{:else}
		<div class="overflow-x-auto rounded-lg border border-border bg-card">
			<table class="w-full text-left text-xs">
				<thead class="border-b border-border bg-muted/40 text-muted-foreground">
					<tr>
						<th class="px-4 py-2.5 font-medium">Window</th>
						<th class="px-3 py-2.5 font-medium">Status</th>
						<th class="px-3 py-2.5 font-medium">Target</th>
						<th class="px-3 py-2.5 font-medium">Schedule</th>
						<th class="px-3 py-2.5 font-medium">Behavior</th>
						{#if canManageAlerts}
							<th class="px-4 py-2.5 text-right font-medium">Actions</th>
						{/if}
					</tr>
				</thead>
				<tbody class="divide-y divide-border">
					{#each windows as win (win.id)}
						<tr class="hover:bg-muted/20" data-testid={`maintenance-row-${win.id}`}>
							<td class="px-4 py-3 align-top">
								<div class="font-medium text-foreground">{win.name}</div>
								{#if win.description}
									<div class="mt-0.5 text-[11px] text-muted-foreground">{win.description}</div>
								{/if}
							</td>
							<td class="whitespace-nowrap px-3 py-3 align-top">
								<Badge
									variant="outline"
									data-testid={`maintenance-status-${win.status}`}
									class="text-[11px] font-medium {statusBadgeClass(win.status)}"
								>
									{statusLabel(win.status)}
								</Badge>
							</td>
							<td class="whitespace-nowrap px-3 py-3 align-top text-foreground">
								{formatMaintenanceTarget(win)}
							</td>
							<td class="px-3 py-3 align-top">
								{#if win.schedule_type === 'one_time'}
									<div class="font-mono text-[11px] tabular-nums text-foreground">
										{formatTimestamp(win.starts_at)} → {formatTimestamp(win.ends_at)}
									</div>
								{:else}
									<div class="font-mono text-[11px] tabular-nums text-foreground">
										{win.cron_expr} · {formatMaintenanceDurationMinutes(win.duration_minutes)} ({win.timezone})
									</div>
								{/if}
								{#if win.status === 'active' && win.active_until}
									<div class="mt-0.5 font-mono text-[11px] tabular-nums text-amber-800 dark:text-amber-300">
										Active until {formatTimestamp(win.active_until)}
									</div>
								{:else if win.next_start_at}
									<div class="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
										Next run {formatTimestamp(win.next_start_at)}
									</div>
								{/if}
							</td>
							<td class="px-3 py-3 align-top">
								<div class="flex flex-wrap gap-1">
									{#if win.suppress_alerts}
										<Badge variant="outline" class="text-[10px] font-medium">Alerts suppressed</Badge>
									{/if}
									{#if win.exclude_from_sla}
										<Badge variant="outline" class="text-[10px] font-medium">SLA excluded</Badge>
									{/if}
									{#if !win.suppress_alerts && !win.exclude_from_sla}
										<span class="text-muted-foreground">Informational</span>
									{/if}
								</div>
							</td>
							{#if canManageAlerts}
								<td class="whitespace-nowrap px-4 py-3 text-right align-top">
									<div class="inline-flex items-center gap-1.5">
										<Button
											type="button"
											variant="outline"
											size="sm"
											class="h-7 px-2 text-[11px]"
											disabled={togglingId === win.id}
											data-testid={`maintenance-toggle-${win.id}`}
											onclick={() => void handleToggleEnabled(win)}
										>
											{win.enabled ? 'Disable' : 'Enable'}
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											aria-label={`Edit ${win.name}`}
											data-testid={`maintenance-edit-${win.id}`}
											onclick={() => (modal = { kind: 'edit', window: win })}
										>
											<Pencil class="size-3.5" aria-hidden="true" />
										</Button>
										<Button
											type="button"
											variant="ghost"
											size="icon-sm"
											aria-label={`Delete ${win.name}`}
											data-testid={`maintenance-delete-${win.id}`}
											class="text-destructive hover:text-destructive"
											onclick={() => {
												deleteError = null;
												deleteTarget = win;
											}}
										>
											<Trash2 class="size-3.5" aria-hidden="true" />
										</Button>
									</div>
								</td>
							{/if}
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

<MaintenanceWindowModal
	{modal}
	{allowAllScope}
	onClose={() => (modal = null)}
	onSuccess={handleModalSuccess}
/>

<ModalShell
	open={deleteTarget !== null}
	title="Delete Maintenance Window"
	titleClass="text-destructive"
	size="sm"
	role="alertdialog"
	busy={deleteBusy}
	testId="maintenance-delete-modal"
	onClose={() => {
		if (!deleteBusy) deleteTarget = null;
	}}
>
	<Card.Content class="space-y-3 px-5 py-4 text-sm text-foreground">
		{#if deleteError}
			<div role="alert" class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
				{deleteError}
			</div>
		{/if}
		<p>
			Delete maintenance window <span class="font-semibold">{deleteTarget?.name}</span>? Alerts and Uptime SLA calculations will immediately resume normal behavior.
		</p>
	</Card.Content>
	<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
		<Button
			type="button"
			variant="outline"
			size="sm"
			disabled={deleteBusy}
			onclick={() => (deleteTarget = null)}
		>
			Cancel
		</Button>
		<Button
			type="button"
			variant="destructive"
			size="sm"
			disabled={deleteBusy}
			data-testid="maintenance-delete-confirm"
			onclick={() => void confirmDelete()}
		>
			{#if deleteBusy}
				<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
			{/if}
			Delete
		</Button>
	</Card.Footer>
</ModalShell>
