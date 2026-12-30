<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import {
		AlertCircle,
		Bell,
		Check,
		CheckCircle2,
		Loader2,
		Plus,
		RefreshCw,
		Send,
		ShieldAlert,
		X
	} from '@lucide/svelte';
	import {
		acknowledgeAlertIncident,
		deleteAlertChannel,
		deleteAlertRule,
		formatAlertApiError,
		formatAlertCondition,
		formatAlertScope,
		formatChannelKind,
		formatDeliveryStatus,
		formatEventType,
		formatSeverity,
		getAlertOverview,
		listAlertChannels,
		listAlertDeliveries,
		listAlertRules,
		testAlertChannel,
		updateAlertRule
	} from '$lib/alerts/client';
	import type {
		AlertChannel,
		AlertChannelTestResult,
		AlertDeliveriesPagination,
		AlertDelivery,
		AlertDeliveryStatus,
		AlertEventType,
		AlertIncident,
		AlertOverviewSummary,
		AlertRule,
		AlertSeverity
	} from '$lib/alerts/types';
	import { ApiError, listServers, type CurrentUserWithPermissions } from '$lib/api/client';
	import {
		clearAlertSnooze,
		listActiveAlertSnoozes,
		type AlertSnooze
	} from '$lib/api/snooze';
	import ActiveSnoozesPanel from '$lib/components/alerts/ActiveSnoozesPanel.svelte';
	import { hasPermission } from '$lib/auth/permissions';
	import AlertChannelModal, {
		type AlertChannelModalState
	} from '$lib/components/alerts/AlertChannelModal.svelte';
	import AlertRuleModal, {
		type AlertRuleModalState
	} from '$lib/components/alerts/AlertRuleModal.svelte';
	import AlertRoutingSection from '$lib/components/alerts/AlertRoutingSection.svelte';
	import IncidentsTab from '$lib/components/alerts/IncidentsTab.svelte';
	import MaintenanceTab from '$lib/components/alerts/MaintenanceTab.svelte';
	import TopProcessesTable from '$lib/components/alerts/TopProcessesTable.svelte';
	import ScheduledReportsTab from '$lib/components/triage/ScheduledReportsTab.svelte';
	import { ActionMenu, type ActionMenuItem } from '$lib/components/ui/action-menu';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import { formatAbsoluteTime, formatPercent, formatRelativeTime, formatUtcTime } from '$lib/fleet/format';

	type AlertTab = 'history' | 'incidents' | 'rules' | 'channels' | 'schedules' | 'maintenance';
	type DeleteTarget =
		| { kind: 'rule'; rule: AlertRule }
		| { kind: 'channel'; channel: AlertChannel };

	const DELIVERY_STATUS_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All statuses' },
		{ value: 'sent', label: 'Sent' },
		{ value: 'failed', label: 'Failed' },
		{ value: 'suppressed_cooldown', label: 'Suppressed' }
	];

	const EVENT_TYPE_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All events' },
		{ value: 'firing', label: 'Firing' },
		{ value: 'resolved', label: 'Resolved' },
		{ value: 'test', label: 'Test' }
	];

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canReadAlerts = $derived(hasPermission(currentUser, 'alerts.read'));
	const canManageAlerts = $derived(hasPermission(currentUser, 'alerts.manage'));
	let activeSnoozes = $state<AlertSnooze[]>([]);
	let snoozeBusyId = $state<number | null>(null);
	let hiddenServerIds = $state<Set<number>>(new Set());

	async function loadSnoozesAndVisibility() {
		activeSnoozes = await listActiveAlertSnoozes().catch(() => []);
		const list = await listServers().catch(() => []);
		hiddenServerIds = new Set(list.filter((s) => s.hiddenFromFleet).map((s) => s.id));
	}

	async function handleUnsnooze(id: number) {
		snoozeBusyId = id;
		try {
			await clearAlertSnooze(id);
			activeSnoozes = activeSnoozes.filter((z) => z.id !== id);
		} finally {
			snoozeBusyId = null;
		}
	}
	const isEmptyRestrictedScope = $derived(
		currentUser?.accessScope === 'restricted' &&
			(currentUser.allowedGroups?.length ?? 0) === 0 &&
			(currentUser.allowedTags?.length ?? 0) === 0
	);

	function ruleActionItems(rule: AlertRule): ActionMenuItem[] {
		if (!canManageAlerts) return [];
		return [
			{
				id: 'edit',
				label: 'Edit',
				title: `Edit rule ${rule.name}`,
				onclick: () => (ruleModal = { kind: 'edit', rule })
			},
			{
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				title: `Delete rule ${rule.name}`,
				onclick: () => {
					deleteError = null;
					deleteTarget = { kind: 'rule', rule };
				}
			}
		];
	}

	function channelActionItems(channel: AlertChannel): ActionMenuItem[] {
		if (!canManageAlerts) return [];
		return [
			{
				id: 'edit',
				label: 'Edit',
				title: `Edit channel ${channel.name}`,
				onclick: () => (channelModal = { kind: 'edit', channel })
			},
			{
				id: 'delete',
				label: 'Delete',
				variant: 'destructive',
				separatorBefore: true,
				title: `Delete channel ${channel.name}`,
				onclick: () => {
					deleteError = null;
					deleteTarget = { kind: 'channel', channel };
				}
			}
		];
	}

	let activeTab = $state<AlertTab>('history');
	let schedulesRefreshKey = $state(0);
	let maintenanceRefreshKey = $state(0);
	let incidentsRefreshKey = $state(0);

	let summary = $state<AlertOverviewSummary>({
		firingCount: 0,
		acknowledgedCount: 0,
		enabledRules: 0,
		totalRules: 0,
		enabledChannels: 0,
		totalChannels: 0,
		deliveries24h: 0,
		failed24h: 0
	});
	let firing = $state<AlertIncident[]>([]);
	let deliveries = $state<AlertDelivery[]>([]);
	let pagination = $state<AlertDeliveriesPagination>({
		page: 1,
		pageSize: 20,
		total: 0,
		totalPages: 1
	});
	let rules = $state<AlertRule[]>([]);
	let channels = $state<AlertChannel[]>([]);

	let statusFilter = $state<AlertDeliveryStatus | ''>('');
	let eventTypeFilter = $state<AlertEventType | ''>('');
	let currentPage = $state(1);
	const pageSize = 20;

	let loadingWorkspace = $state(false);
	let loadingDeliveries = $state(false);
	let error = $state<string | null>(null);
	let statusNotice = $state<string | null>(null);
	let now = $state(new Date());

	let ackBusy = $state<Record<string, boolean>>({});
	let toggleRuleBusy = $state<Record<number, boolean>>({});
	let testBusy = $state<Record<number, boolean>>({});
	let testResults = $state<
		Record<number, { ok: boolean; message: string; latencyMs?: number }>
	>({});

	let ruleModal = $state<AlertRuleModalState | null>(null);
	let channelModal = $state<AlertChannelModalState | null>(null);
	let deleteTarget = $state<DeleteTarget | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state<string | null>(null);

	let workspaceSeq = 0;
	let workspaceController: AbortController | null = null;
	let deliveriesSeq = 0;
	let deliveriesController: AbortController | null = null;
	let destroyed = false;

	const hasDeliveryFilters = $derived(statusFilter !== '' || eventTypeFilter !== '');

	const summaryMetrics = $derived([
		{
			label: 'Firing Incidents',
			value: String(summary.firingCount),
			tone: summary.firingCount > 0 ? 'text-destructive' : 'text-foreground'
		},
		{
			label: 'Enabled Rules',
			value: `${summary.enabledRules} / ${summary.totalRules}`,
			tone: 'text-foreground'
		},
		{
			label: 'Active Channels',
			value: `${summary.enabledChannels} / ${summary.totalChannels}`,
			tone: 'text-foreground'
		},
		{
			label: 'Deliveries (24h)',
			value: String(summary.deliveries24h),
			tone: 'text-foreground'
		},
		{
			label: 'Failed (24h)',
			value: String(summary.failed24h),
			tone: summary.failed24h > 0 ? 'text-destructive' : 'text-foreground'
		}
	]);

	function incidentKey(ruleId: number, serverId: number): string {
		return `${ruleId}:${serverId}`;
	}

	function severityBadgeClass(severity: AlertSeverity | string): string {
		switch (severity) {
			case 'critical':
				return 'border-destructive/30';
			case 'warning':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
			default:
				return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:border-sky-400/30 dark:bg-sky-500/15 dark:text-sky-300';
		}
	}

	function deliveryStatusBadgeClass(status: string): string {
		switch (status) {
			case 'sent':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
			case 'failed':
				return 'border-destructive/30';
			default:
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
		}
	}

	function formatIncidentMetric(incident: AlertIncident): string {
		if (incident.lastValue === null || incident.lastValue === undefined) {
			return `${incident.breachCount} sample${incident.breachCount === 1 ? '' : 's'}`;
		}
		if (
			incident.condition === 'cpu_high' ||
			incident.condition === 'memory_high' ||
			incident.condition === 'disk_high' ||
			incident.condition === 'disk_inode'
		) {
			return formatPercent(incident.lastValue) ?? `${incident.lastValue}%`;
		}
		if (incident.condition === 'temp_high') {
			return `${incident.lastValue}°C`;
		}
		return String(incident.lastValue);
	}

	async function handleAuthError(err: unknown): Promise<boolean> {
		if (err instanceof ApiError && err.status === 401) {
			await goto('/login?reason=expired');
			return true;
		}
		return false;
	}

	async function loadDeliveries(): Promise<void> {
		if (!canReadAlerts || destroyed) return;
		const seq = ++deliveriesSeq;
		deliveriesController?.abort();
		const controller = new AbortController();
		deliveriesController = controller;

		loadingDeliveries = true;

		try {
			const res = await listAlertDeliveries(
				{
					page: currentPage,
					pageSize,
					status: statusFilter || undefined,
					eventType: eventTypeFilter || undefined
				},
				undefined,
				{ signal: controller.signal }
			);
			if (seq !== deliveriesSeq || destroyed) return;
			deliveries = res.items ?? [];
			pagination = res.pagination ?? {
				page: currentPage,
				pageSize,
				total: 0,
				totalPages: 1
			};
			now = new Date();
		} catch (err) {
			if (seq !== deliveriesSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleAuthError(err)) return;
			error = formatAlertApiError(err, 'Failed to load alert deliveries.');
		} finally {
			if (seq === deliveriesSeq && !destroyed) {
				loadingDeliveries = false;
			}
		}
	}

	async function loadWorkspace(): Promise<void> {
		if (!canReadAlerts || destroyed) return;
		const seq = ++workspaceSeq;
		workspaceController?.abort();
		const controller = new AbortController();
		workspaceController = controller;

		loadingWorkspace = true;
		error = null;

		try {
			const [overviewRes, deliveriesRes, rulesRes, channelsRes] = await Promise.all([
				getAlertOverview(undefined, { signal: controller.signal }),
				listAlertDeliveries(
					{
						page: currentPage,
						pageSize,
						status: statusFilter || undefined,
						eventType: eventTypeFilter || undefined
					},
					undefined,
					{ signal: controller.signal }
				),
				listAlertRules(undefined, { signal: controller.signal }),
				listAlertChannels(undefined, { signal: controller.signal })
			]);
			if (seq !== workspaceSeq || destroyed) return;
			summary = overviewRes.summary;
			firing = overviewRes.firing ?? [];
			deliveries = deliveriesRes.items ?? [];
			pagination = deliveriesRes.pagination ?? {
				page: currentPage,
				pageSize,
				total: 0,
				totalPages: 1
			};
			rules = rulesRes;
			channels = channelsRes;
			now = new Date();
		} catch (err) {
			if (seq !== workspaceSeq || destroyed) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (await handleAuthError(err)) return;
			error = formatAlertApiError(err, 'Failed to load alerting workspace.');
		} finally {
			if (seq === workspaceSeq && !destroyed) {
				loadingWorkspace = false;
			}
		}
	}

	async function handleAcknowledge(incident: AlertIncident): Promise<void> {
		if (!canManageAlerts) return;
		const key = incidentKey(incident.ruleId, incident.serverId);
		if (ackBusy[key]) return;
		ackBusy = { ...ackBusy, [key]: true };
		error = null;
		try {
			const updated = await acknowledgeAlertIncident(incident.ruleId, incident.serverId);
			firing = firing.map((item) =>
				item.ruleId === incident.ruleId && item.serverId === incident.serverId ? updated : item
			);
			statusNotice = `Acknowledged "${incident.ruleName}" on ${incident.serverName}.`;
			const overviewRes = await getAlertOverview();
			if (!destroyed) {
				summary = overviewRes.summary;
				firing = overviewRes.firing ?? [];
			}
		} catch (err) {
			if (await handleAuthError(err)) return;
			error = formatAlertApiError(err, 'Failed to acknowledge incident.');
		} finally {
			const next = { ...ackBusy };
			delete next[key];
			ackBusy = next;
		}
	}

	async function handleToggleRule(rule: AlertRule): Promise<void> {
		if (!canManageAlerts || toggleRuleBusy[rule.id]) return;
		toggleRuleBusy = { ...toggleRuleBusy, [rule.id]: true };
		error = null;
		try {
			const updated = await updateAlertRule(rule.id, {
				name: rule.name,
				enabled: !rule.enabled,
				severity: rule.severity,
				condition: rule.condition,
				threshold: rule.threshold,
				consecutiveSamples: rule.consecutiveSamples,
				cooldownMinutes: rule.cooldownMinutes,
				notifyOnResolve: rule.notifyOnResolve,
				scopeType: rule.scopeType,
				scopeId: rule.scopeId,
				channelIds: rule.channelIds ?? []
			});
			rules = rules.map((item) => (item.id === rule.id ? updated : item));
			statusNotice = `${updated.enabled ? 'Enabled' : 'Disabled'} rule "${updated.name}".`;
			const overviewRes = await getAlertOverview();
			if (!destroyed) {
				summary = overviewRes.summary;
				firing = overviewRes.firing ?? [];
			}
		} catch (err) {
			if (await handleAuthError(err)) return;
			error = formatAlertApiError(err, 'Failed to update alert rule.');
		} finally {
			const next = { ...toggleRuleBusy };
			delete next[rule.id];
			toggleRuleBusy = next;
		}
	}

	function formatTestResultMessage(res: AlertChannelTestResult): string {
		if (res.ok || res.status === 'sent') {
			const statusPart = res.httpStatus ? `HTTP ${res.httpStatus}` : 'Delivered';
			return `Test sent (${statusPart}) · ${res.latencyMs} ms`;
		}
		const statusPart = res.httpStatus ? `HTTP ${res.httpStatus}: ` : '';
		return `Failed: ${statusPart}${res.error || 'Delivery failed'}`;
	}

	async function handleSendTest(channel: AlertChannel): Promise<void> {
		if (!canManageAlerts || testBusy[channel.id]) return;
		testBusy = { ...testBusy, [channel.id]: true };
		error = null;
		try {
			const res = await testAlertChannel(channel.id);
			const ok = res.ok && res.status === 'sent';
			testResults = {
				...testResults,
				[channel.id]: {
					ok,
					message: formatTestResultMessage(res),
					latencyMs: res.latencyMs
				}
			};
			await loadWorkspace();
		} catch (err) {
			if (await handleAuthError(err)) return;
			testResults = {
				...testResults,
				[channel.id]: {
					ok: false,
					message: `Failed: ${formatAlertApiError(err, 'Test delivery failed.')}`
				}
			};
		} finally {
			const next = { ...testBusy };
			delete next[channel.id];
			testBusy = next;
		}
	}

	async function confirmDelete(): Promise<void> {
		if (!deleteTarget || deleteBusy) return;
		deleteBusy = true;
		deleteError = null;
		try {
			if (deleteTarget.kind === 'rule') {
				const target = deleteTarget.rule;
				await deleteAlertRule(target.id);
				statusNotice = `Deleted rule "${target.name}".`;
			} else {
				const target = deleteTarget.channel;
				await deleteAlertChannel(target.id);
				statusNotice = `Deleted channel "${target.name}".`;
			}
			deleteTarget = null;
			await loadWorkspace();
		} catch (err) {
			if (await handleAuthError(err)) return;
			deleteError = formatAlertApiError(err, 'Unable to delete alert resource.');
		} finally {
			deleteBusy = false;
		}
	}

	async function handleModalSuccess(notice: string): Promise<void> {
		ruleModal = null;
		channelModal = null;
		statusNotice = notice;
		await loadWorkspace();
	}

	function clearDeliveryFilters(): void {
		statusFilter = '';
		eventTypeFilter = '';
		currentPage = 1;
		void loadDeliveries();
	}

	onMount(() => {
		void loadSnoozesAndVisibility();
		if (canReadAlerts) {
			void loadWorkspace();
		}
	});

	onDestroy(() => {
		destroyed = true;
		workspaceSeq++;
		deliveriesSeq++;
		workspaceController?.abort();
		deliveriesController?.abort();
	});
</script>

<svelte:head>
	<title>Alerts · Suar</title>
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
	{#if !canReadAlerts}
		<div
			class="flex flex-col items-center gap-3 rounded-lg border border-border bg-card py-16 text-center"
			data-testid="alerts-access-denied"
		>
			<ShieldAlert class="size-8 text-destructive" aria-hidden="true" />
			<div class="space-y-1">
				<h1 class="text-base font-semibold text-foreground">Access denied</h1>
				<p class="text-sm text-muted-foreground">
					You do not have permission to view alerts and notification channels.
				</p>
			</div>
			<Button variant="outline" size="sm" onclick={() => goto('/')}>Back to Fleet</Button>
		</div>
	{:else}
		<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-foreground">Alerts</h1>
				<p class="mt-0.5 text-sm text-muted-foreground">
					Monitor firing incidents, delivery history, alert rules, and notification channels.
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={() => {
						if (activeTab === 'schedules') {
							schedulesRefreshKey += 1;
						} else if (activeTab === 'maintenance') {
							maintenanceRefreshKey += 1;
						} else if (activeTab === 'incidents') {
							incidentsRefreshKey += 1;
						}
						void loadWorkspace();
					}}
					disabled={loadingWorkspace}
				>
					{#if loadingWorkspace}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-4" aria-hidden="true" />
					{/if}
					<span>Refresh</span>
				</Button>
			</div>
		</div>

		<section aria-label="Alert summary" class="rounded-lg border border-border bg-card px-4 py-2.5">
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
				data-testid="alerts-status-notice"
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

		{#if error}
			<div
				role="alert"
				data-testid="alerts-error"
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
			aria-label="Alert workspace views"
			class="flex flex-wrap items-center gap-1 border-b border-border"
		>
			<button
				type="button"
				role="tab"
				id="tab-history"
				aria-selected={activeTab === 'history'}
				aria-controls="panel-history"
				onclick={() => (activeTab = 'history')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'history'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Active & History</span>
				{#if summary.firingCount > 0}
					<Badge variant="destructive" class="h-4 px-1.5 text-[10px]">
						{summary.firingCount}
					</Badge>
				{/if}
			</button>

			<button
				type="button"
				role="tab"
				id="tab-rules"
				aria-selected={activeTab === 'rules'}
				aria-controls="panel-rules"
				onclick={() => (activeTab = 'rules')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'rules'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Alert Rules</span>
			</button>

			<button
				type="button"
				role="tab"
				id="tab-channels"
				aria-selected={activeTab === 'channels'}
				aria-controls="panel-channels"
				onclick={() => (activeTab = 'channels')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'channels'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Notification Channels</span>
			</button>

			<button
				type="button"
				role="tab"
				id="tab-schedules"
				aria-selected={activeTab === 'schedules'}
				aria-controls="panel-schedules"
				onclick={() => (activeTab = 'schedules')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'schedules'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Scheduled Reports</span>
			</button>

			<button
				type="button"
				role="tab"
				id="tab-maintenance"
				aria-selected={activeTab === 'maintenance'}
				aria-controls="panel-maintenance"
				onclick={() => (activeTab = 'maintenance')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'maintenance'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Maintenance</span>
			</button>

			<button
				type="button"
				role="tab"
				id="tab-incidents"
				aria-selected={activeTab === 'incidents'}
				aria-controls="panel-incidents"
				onclick={() => (activeTab = 'incidents')}
				class="inline-flex items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {activeTab === 'incidents'
					? 'border-primary text-foreground'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<span>Incidents</span>
			</button>
		</div>

		{#if activeTab === 'history'}
			<div id="panel-history" role="tabpanel" aria-labelledby="tab-history" class="space-y-6">
				<ActiveSnoozesPanel
					snoozes={activeSnoozes}
					canManage={canManageAlerts}
					busyId={snoozeBusyId}
					onUnsnooze={(id) => void handleUnsnooze(id)}
				/>
				<section class="space-y-2.5" aria-label="Firing incidents">
					<div class="flex items-center justify-between gap-2">
						<h2 class="text-sm font-semibold text-foreground">Firing Incidents</h2>
						{#if summary.acknowledgedCount > 0}
							<span class="text-xs text-muted-foreground">
								{summary.acknowledgedCount} acknowledged
							</span>
						{/if}
					</div>

					{#if loadingWorkspace && firing.length === 0 && deliveries.length === 0}
						<div
							role="status"
							aria-live="polite"
							aria-busy="true"
							class="rounded-lg border border-border bg-card px-4 py-8 text-center text-sm text-muted-foreground"
						>
							Loading alerts…
						</div>
					{:else if firing.length === 0}
						<div class="flex flex-col items-center gap-1.5 rounded-lg border border-border bg-card px-6 py-8 text-center">
							{#if isEmptyRestrictedScope}
								<p class="text-sm font-medium text-foreground">No servers assigned to your scope</p>
								<p class="text-xs text-muted-foreground">
									No servers are currently assigned to your scope. Alert incidents for assigned server groups or tags will appear here.
								</p>
							{:else}
								<CheckCircle2 class="size-6 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<p class="text-sm font-medium text-foreground">No firing incidents</p>
								<p class="text-xs text-muted-foreground">
									All enabled alert rules are currently healthy.
								</p>
							{/if}
						</div>
					{:else}
						<div class="overflow-hidden rounded-lg border border-border bg-card">
							<div class="overflow-x-auto">
								<table class="w-full text-left text-sm">
									<caption class="sr-only">Currently firing alert incidents</caption>
									<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
										<tr>
											<th scope="col" class="px-4 py-2.5 font-medium">Severity</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Rule</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Server</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Value</th>
											<th scope="col" class="hidden px-3 py-2.5 font-medium md:table-cell">Fired</th>
											<th scope="col" class="hidden px-3 py-2.5 font-medium lg:table-cell">Summary</th>
											<th scope="col" class="px-4 py-2.5 text-right font-medium">Status</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-border">
										{#each firing as incident (`${incident.ruleId}-${incident.serverId}`)}
											{@const key = incidentKey(incident.ruleId, incident.serverId)}
											{@const busyAck = Boolean(ackBusy[key])}
											<tr
												class="transition-colors hover:bg-muted/20"
												data-testid={`incident-row-${incident.ruleId}-${incident.serverId}`}
											>
												<td class="px-4 py-2.5 align-middle whitespace-nowrap">
													<Badge
														variant={incident.severity === 'critical' ? 'destructive' : 'outline'}
														class="text-[11px] {severityBadgeClass(incident.severity)}"
													>
														{formatSeverity(incident.severity)}
													</Badge>
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<div class="text-xs font-medium text-foreground">{incident.ruleName}</div>
													<div class="text-[11px] text-muted-foreground">
														{formatAlertCondition(incident.condition, incident.threshold)}
													</div>
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<div class="flex items-center gap-1.5">
														<a
															href={`/servers/${incident.serverId}`}
															class="text-xs font-medium text-primary hover:underline"
														>
															{incident.serverName}
														</a>
														{#if hiddenServerIds.has(incident.serverId)}
															<Badge
																variant="outline"
																data-testid={`incident-hidden-badge-${incident.serverId}`}
																class="px-1.5 py-0 text-[10px] font-medium text-muted-foreground"
															>
																Hidden
															</Badge>
														{/if}
													</div>
												</td>
												<td class="px-3 py-2.5 align-middle text-xs tabular-nums text-foreground whitespace-nowrap">
													{formatIncidentMetric(incident)}
												</td>
												<td class="hidden px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap md:table-cell">
													{#if incident.firedAt}
														<time
															datetime={incident.firedAt}
															title={formatUtcTime(incident.firedAt) ?? incident.firedAt}
														>
															{formatRelativeTime(incident.firedAt, now) ??
																formatAbsoluteTime(incident.firedAt) ??
																incident.firedAt}
														</time>
													{:else}
														<span>—</span>
													{/if}
												</td>
												<td class="hidden max-w-xs truncate px-3 py-2.5 align-middle text-xs text-muted-foreground lg:table-cell">
													{incident.summary || '—'}
												</td>
												<td class="px-4 py-2.5 text-right align-middle whitespace-nowrap">
													{#if incident.acknowledgedAt}
														<div class="inline-flex flex-col items-end">
															<Badge
																variant="outline"
																class="border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300"
															>
																Acknowledged
															</Badge>
															{#if incident.acknowledgedByUsername}
																<span class="mt-0.5 text-[11px] text-muted-foreground">
																	by {incident.acknowledgedByUsername}
																</span>
															{/if}
														</div>
													{:else if canManageAlerts}
														<Button
															type="button"
															variant="outline"
															size="xs"
															class="h-7 px-2.5 text-xs"
															disabled={busyAck}
															onclick={() => handleAcknowledge(incident)}
														>
															{#if busyAck}
																<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
															{/if}
															<span>Acknowledge</span>
														</Button>
													{:else}
														<Badge variant="destructive" class="text-[11px]">Firing</Badge>
													{/if}
												</td>
											</tr>
											{#if (incident.top_processes && incident.top_processes.length > 0) || incident.top_processes_restricted}
												<tr class="bg-muted/10">
													<td colspan="7" class="px-4 pb-3 pt-1">
														<TopProcessesTable
															processes={incident.top_processes}
															restricted={incident.top_processes_restricted}
															compact
															testId={`incident-top-processes-${incident.ruleId}-${incident.serverId}`}
														/>
													</td>
												</tr>
											{/if}
										{/each}
									</tbody>
								</table>
							</div>
						</div>
					{/if}
				</section>

				<section class="space-y-2.5" aria-label="Delivery history">
					<div class="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
						<h2 class="text-sm font-semibold text-foreground">Delivery History</h2>
						<div class="flex flex-wrap items-center gap-2">
							<label class="sr-only" for="alerts-delivery-status-filter">Delivery status</label>
							<Select
								id="alerts-delivery-status-filter"
								aria-label="Filter by delivery status"
								options={DELIVERY_STATUS_OPTIONS}
								value={statusFilter}
								onchange={(val) => {
									statusFilter = val as AlertDeliveryStatus | '';
									currentPage = 1;
									void loadDeliveries();
								}}
							/>

							<label class="sr-only" for="alerts-event-type-filter">Event type</label>
							<Select
								id="alerts-event-type-filter"
								aria-label="Filter by event type"
								options={EVENT_TYPE_OPTIONS}
								value={eventTypeFilter}
								onchange={(val) => {
									eventTypeFilter = val as AlertEventType | '';
									currentPage = 1;
									void loadDeliveries();
								}}
							/>

							{#if hasDeliveryFilters}
								<Button type="button" size="sm" variant="ghost" onclick={clearDeliveryFilters}>
									Clear
								</Button>
							{/if}
						</div>
					</div>

					{#if loadingDeliveries && deliveries.length === 0}
						<div
							role="status"
							aria-live="polite"
							aria-busy="true"
							class="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground"
						>
							Loading deliveries…
						</div>
					{:else if deliveries.length === 0}
						<div class="rounded-lg border border-border bg-card px-6 py-10 text-center">
							{#if hasDeliveryFilters}
								<p class="text-sm font-medium text-foreground">No deliveries match these filters</p>
								<p class="mt-1 text-xs text-muted-foreground">
									Try clearing the delivery status or event type filters.
								</p>
								<div class="mt-3">
									<Button type="button" size="sm" variant="outline" onclick={clearDeliveryFilters}>
										Clear filters
									</Button>
								</div>
							{:else if isEmptyRestrictedScope}
								<p class="text-sm font-medium text-foreground">No servers assigned to your scope</p>
								<p class="mt-1 text-xs text-muted-foreground">
									No servers are currently assigned to your scope. Alert deliveries for assigned server groups or tags will appear here.
								</p>
							{:else}
								<p class="text-sm font-medium text-foreground">No alert deliveries yet</p>
								<p class="mt-1 text-xs text-muted-foreground">
									Rule triggers, recoveries, and channel test deliveries appear here.
								</p>
							{/if}
						</div>
					{:else}
						<div class="overflow-hidden rounded-lg border border-border bg-card">
							<div class="overflow-x-auto">
								<table class="w-full text-left text-sm">
									<caption class="sr-only">Alert delivery history</caption>
									<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
										<tr>
											<th scope="col" class="px-4 py-2.5 font-medium">Time</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Event</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Status</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Rule & Server</th>
											<th scope="col" class="px-3 py-2.5 font-medium">Channel</th>
											<th scope="col" class="hidden px-4 py-2.5 font-medium md:table-cell">Details</th>
										</tr>
									</thead>
									<tbody class="divide-y divide-border">
										{#each deliveries as delivery (delivery.id)}
											<tr class="transition-colors hover:bg-muted/20" data-testid={`delivery-row-${delivery.id}`}>
												<td class="px-4 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap">
													<time
														datetime={delivery.createdAt}
														title={formatUtcTime(delivery.createdAt) ?? delivery.createdAt}
													>
														{formatRelativeTime(delivery.createdAt, now) ??
															formatAbsoluteTime(delivery.createdAt) ??
															delivery.createdAt}
													</time>
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<Badge variant="outline" class="text-[11px]">
														{formatEventType(delivery.eventType)}
													</Badge>
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<div class="flex items-center gap-1.5">
														<Badge
															variant={delivery.deliveryStatus === 'failed' ? 'destructive' : 'outline'}
															class="text-[11px] {deliveryStatusBadgeClass(delivery.deliveryStatus)}"
														>
															{formatDeliveryStatus(delivery.deliveryStatus)}
														</Badge>
														{#if delivery.httpStatus !== null}
															<span class="font-mono text-[11px] text-muted-foreground">
																{delivery.httpStatus}
															</span>
														{/if}
													</div>
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<div class="text-xs font-medium text-foreground">
														{delivery.ruleName || 'Channel test'}
													</div>
													<div class="text-[11px] text-muted-foreground">
														{delivery.serverName || '—'}
													</div>
												</td>
												<td class="px-3 py-2.5 align-middle whitespace-nowrap">
													<div class="text-xs font-medium text-foreground">{delivery.channelName}</div>
													<div class="text-[11px] text-muted-foreground">
														{formatChannelKind(delivery.channelKind)}
													</div>
												</td>
												<td class="hidden max-w-sm px-4 py-2.5 align-middle text-xs md:table-cell">
													<div class="truncate text-foreground">{delivery.summary || '—'}</div>
													{#if delivery.errorMessage}
														<div class="truncate text-[11px] text-destructive">
															{delivery.errorMessage}
														</div>
													{/if}
												</td>
											</tr>
											{#if (delivery.top_processes && delivery.top_processes.length > 0) || delivery.top_processes_restricted}
												<tr class="bg-muted/10">
													<td colspan="6" class="px-4 pb-3 pt-1">
														<TopProcessesTable
															processes={delivery.top_processes}
															restricted={delivery.top_processes_restricted}
															compact
															testId={`delivery-top-processes-${delivery.id}`}
														/>
													</td>
												</tr>
											{/if}
										{/each}
									</tbody>
								</table>
							</div>

							<div class="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-muted/20 px-4 py-2">
								<span class="text-xs tabular-nums text-muted-foreground">
									{pagination.total} deliver{pagination.total === 1 ? 'y' : 'ies'}
								</span>
								<div class="flex items-center gap-2">
									<Button
										type="button"
										variant="outline"
										size="sm"
										disabled={pagination.page <= 1 || loadingDeliveries}
										onclick={() => {
											currentPage = pagination.page - 1;
											void loadDeliveries();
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
										disabled={pagination.page >= pagination.totalPages || loadingDeliveries}
										onclick={() => {
											currentPage = pagination.page + 1;
											void loadDeliveries();
										}}
									>
										Next
									</Button>
								</div>
							</div>
						</div>
					{/if}
				</section>
			</div>
		{:else if activeTab === 'rules'}
			<div id="panel-rules" role="tabpanel" aria-labelledby="tab-rules" class="space-y-3">
				<div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
					<div>
						<h2 class="text-sm font-semibold text-foreground">Alert Rules</h2>
						<p class="text-xs text-muted-foreground">
							Evaluate server connectivity and resource thresholds across your fleet.
						</p>
					</div>
					{#if canManageAlerts}
						<Button type="button" size="sm" onclick={() => (ruleModal = { kind: 'create' })}>
							<Plus class="size-4" aria-hidden="true" />
							<span>Create rule</span>
						</Button>
					{/if}
				</div>

				{#if rules.length === 0}
					<div class="flex flex-col items-center gap-2 rounded-lg border border-border bg-card px-6 py-12 text-center">
						<Bell class="size-7 text-muted-foreground" aria-hidden="true" />
						{#if isEmptyRestrictedScope}
							<p class="text-sm font-medium text-foreground">No servers assigned to your scope</p>
							<p class="text-xs text-muted-foreground">
								No servers are currently assigned to your scope. Alert rules for assigned server groups or tags will appear here.
							</p>
						{:else}
							<p class="text-sm font-medium text-foreground">No alert rules configured</p>
							<p class="text-xs text-muted-foreground">
								Create a rule to notify channels when servers go offline or exceed resource limits.
							</p>
							{#if canManageAlerts}
								<Button type="button" size="sm" class="mt-2" onclick={() => (ruleModal = { kind: 'create' })}>
									<Plus class="size-4" aria-hidden="true" />
									<span>Create rule</span>
								</Button>
							{/if}
						{/if}
					</div>
				{:else}
					<div class="overflow-hidden rounded-lg border border-border bg-card">
						<div class="overflow-x-auto">
							<table class="w-full text-left text-sm">
								<caption class="sr-only">Configured alert rules</caption>
								<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
									<tr>
										<th scope="col" class="px-4 py-2.5 font-medium">Name</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Condition</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Scope</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Severity</th>
										<th scope="col" class="hidden px-3 py-2.5 font-medium md:table-cell">Cooldown & Samples</th>
										<th scope="col" class="hidden px-3 py-2.5 font-medium lg:table-cell">Channels</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Status</th>
										{#if canManageAlerts}
											<th scope="col" class="px-4 py-2.5 text-right font-medium">Actions</th>
										{/if}
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each rules as rule (rule.id)}
										{@const ruleBusy = Boolean(toggleRuleBusy[rule.id])}
										<tr class="transition-colors hover:bg-muted/20" data-testid={`rule-row-${rule.id}`}>
											<td class="px-4 py-2.5 align-middle whitespace-nowrap">
												<div class="text-xs font-medium text-foreground">{rule.name}</div>
												{#if rule.notifyOnResolve}
													<div class="text-[11px] text-muted-foreground">Notifies on resolve</div>
												{/if}
											</td>
											<td class="px-3 py-2.5 align-middle text-xs text-foreground whitespace-nowrap">
												{formatAlertCondition(rule.condition, rule.threshold)}
											</td>
											<td class="px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap">
												{formatAlertScope(rule.scopeType, rule.scopeName, rule.scopeId)}
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												<Badge
													variant={rule.severity === 'critical' ? 'destructive' : 'outline'}
													class="text-[11px] {severityBadgeClass(rule.severity)}"
												>
													{formatSeverity(rule.severity)}
												</Badge>
											</td>
											<td class="hidden px-3 py-2.5 align-middle text-xs tabular-nums text-muted-foreground whitespace-nowrap md:table-cell">
												{rule.consecutiveSamples} sample{rule.consecutiveSamples === 1 ? '' : 's'} · {rule.cooldownMinutes}m cooldown
											</td>
											<td class="hidden px-3 py-2.5 align-middle lg:table-cell">
												{#if (rule.channels ?? []).length === 0}
													<span class="text-xs text-muted-foreground">None</span>
												{:else}
													<div class="flex flex-wrap gap-1">
														{#each rule.channels as ch (ch.id)}
															<Badge variant="secondary" class="text-[11px]">
																{ch.name}
															</Badge>
														{/each}
													</div>
												{/if}
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												{#if canManageAlerts}
													<button
														type="button"
														role="switch"
														aria-checked={rule.enabled}
														aria-label={`Toggle rule ${rule.name}`}
														disabled={ruleBusy}
														onclick={() => handleToggleRule(rule)}
														class="inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 text-[11px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 {rule.enabled
															? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
															: 'border-border bg-muted/60 text-muted-foreground hover:bg-muted'}"
													>
														{#if ruleBusy}
															<Loader2 class="size-3 animate-spin" aria-hidden="true" />
														{:else}
															<span
																class="size-1.5 rounded-full {rule.enabled
																	? 'bg-emerald-500 dark:bg-emerald-400'
																	: 'bg-muted-foreground/70'}"
																aria-hidden="true"
															></span>
														{/if}
														<span>{rule.enabled ? 'Enabled' : 'Disabled'}</span>
													</button>
												{:else}
													<Badge
														variant="outline"
														class="text-[11px] {rule.enabled
															? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
															: 'border-border bg-muted/60 text-muted-foreground'}"
													>
														{rule.enabled ? 'Enabled' : 'Disabled'}
													</Badge>
												{/if}
											</td>
											{#if canManageAlerts}
												<td class="px-4 py-2.5 text-right align-middle whitespace-nowrap">
													<div class="inline-flex items-center justify-end gap-1.5">
														<ActionMenu
															label={`Actions for rule ${rule.name}`}
															triggerTestId={`rule-actions-btn-${rule.id}`}
															items={ruleActionItems(rule)}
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
		{:else if activeTab === 'channels'}
			<div id="panel-channels" role="tabpanel" aria-labelledby="tab-channels" class="space-y-3">
				<div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
					<div>
						<h2 class="text-sm font-semibold text-foreground">Notification Channels</h2>
						<p class="text-xs text-muted-foreground">
							Configure encrypted Telegram, Webhook, ntfy, and SMTP destinations and send test notifications.
						</p>
					</div>
					{#if canManageAlerts}
						<Button type="button" size="sm" onclick={() => (channelModal = { kind: 'create' })}>
							<Plus class="size-4" aria-hidden="true" />
							<span>Create channel</span>
						</Button>
					{/if}
				</div>

				{#if channels.length === 0}
					<div class="flex flex-col items-center gap-2 rounded-lg border border-border bg-card px-6 py-12 text-center">
						<Send class="size-7 text-muted-foreground" aria-hidden="true" />
						<p class="text-sm font-medium text-foreground">No notification channels configured</p>
						<p class="text-xs text-muted-foreground">
							Add a Telegram bot or HTTP webhook to receive alert notifications.
						</p>
						{#if canManageAlerts}
							<Button type="button" size="sm" class="mt-2" onclick={() => (channelModal = { kind: 'create' })}>
								<Plus class="size-4" aria-hidden="true" />
								<span>Create channel</span>
							</Button>
						{/if}
					</div>
				{:else}
					<div class="overflow-hidden rounded-lg border border-border bg-card">
						<div class="overflow-x-auto">
							<table class="w-full text-left text-sm">
								<caption class="sr-only">Notification channels</caption>
								<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
									<tr>
										<th scope="col" class="px-4 py-2.5 font-medium">Name</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Kind</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Target</th>
										<th scope="col" class="px-3 py-2.5 font-medium">Status</th>
										{#if canManageAlerts}
											<th scope="col" class="px-4 py-2.5 text-right font-medium">Actions</th>
										{/if}
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each channels as channel (channel.id)}
										{@const testing = Boolean(testBusy[channel.id])}
										{@const testResult = testResults[channel.id]}
										<tr class="transition-colors hover:bg-muted/20" data-testid={`channel-row-${channel.id}`}>
											<td class="px-4 py-2.5 align-middle font-medium text-foreground whitespace-nowrap">
												<span class="text-xs font-medium">{channel.name}</span>
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												<Badge variant="outline" class="text-[11px]">
													{formatChannelKind(channel.kind)}
												</Badge>
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												<div class="flex flex-wrap items-center gap-1.5">
													<span class="font-mono text-xs text-muted-foreground">
														{channel.targetHint || '—'}
													</span>
													{#if channel.hasSecret}
														<Badge variant="secondary" class="text-[10px]">
															{channel.kind === 'webhook' ? 'Signed' : 'Auth'}
														</Badge>
													{/if}
													{#if channel.smtp?.tls_mode}
														<Badge variant="outline" class="font-mono text-[10px] uppercase">
															{channel.smtp.tls_mode}
														</Badge>
													{/if}
													{#if channel.customHeaderName}
														<Badge variant="outline" class="font-mono text-[10px]">
															{channel.customHeaderName}
														</Badge>
													{/if}
												</div>
											</td>
											<td class="px-3 py-2.5 align-middle whitespace-nowrap">
												<Badge
													variant="outline"
													class="text-[11px] {channel.enabled
														? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
														: 'border-border bg-muted/60 text-muted-foreground'}"
												>
													{channel.enabled ? 'Enabled' : 'Disabled'}
												</Badge>
											</td>
											{#if canManageAlerts}
												<td class="px-4 py-2.5 text-right align-middle whitespace-nowrap">
													<div class="flex flex-col items-end gap-1">
														<div class="inline-flex items-center justify-end gap-1.5">
															<Button
																type="button"
																variant="outline"
																size="xs"
																class="h-7 px-2.5 text-xs"
																disabled={testing}
																aria-label={`Send test to ${channel.name}`}
																onclick={() => handleSendTest(channel)}
															>
																{#if testing}
																	<Loader2 class="size-3 animate-spin" aria-hidden="true" />
																{:else}
																	<Send class="size-3" aria-hidden="true" />
																{/if}
																<span>Send Test</span>
															</Button>
															<ActionMenu
																label={`Actions for channel ${channel.name}`}
																triggerTestId={`channel-actions-btn-${channel.id}`}
																items={channelActionItems(channel)}
															/>
														</div>
														{#if testResult}
															<div
																data-testid={`channel-test-result-${channel.id}`}
																class="text-[11px] {testResult.ok
																	? 'text-emerald-700 dark:text-emerald-300'
																	: 'text-destructive'}"
															>
																{testResult.message}
															</div>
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

				<AlertRoutingSection
					{channels}
					{canManageAlerts}
					allowAllScope={currentUser?.accessScope !== 'restricted'}
					onNotice={(msg) => (statusNotice = msg)}
					onUnauthorized={async () => {
						await goto('/login?reason=expired');
					}}
				/>
			</div>
		{:else if activeTab === 'schedules'}
			<div id="panel-schedules" role="tabpanel" aria-labelledby="tab-schedules">
				<ScheduledReportsTab
					{channels}
					{canManageAlerts}
					{isEmptyRestrictedScope}
					refreshSignal={schedulesRefreshKey}
					onNotice={(msg) => (statusNotice = msg)}
					onUnauthorized={async () => {
						await goto('/login?reason=expired');
					}}
				/>
			</div>
		{:else if activeTab === 'maintenance'}
			<div id="panel-maintenance" role="tabpanel" aria-labelledby="tab-maintenance">
				<MaintenanceTab
					{canManageAlerts}
					allowAllScope={currentUser?.accessScope !== 'restricted'}
					refreshSignal={maintenanceRefreshKey}
					onNotice={(msg) => (statusNotice = msg)}
					onUnauthorized={async () => {
						await goto('/login?reason=expired');
					}}
				/>
			</div>
		{:else}
			<div id="panel-incidents" role="tabpanel" aria-labelledby="tab-incidents">
				<IncidentsTab
					{canManageAlerts}
					refreshSignal={incidentsRefreshKey}
					onNotice={(msg) => (statusNotice = msg)}
					onUnauthorized={async () => {
						await goto('/login?reason=expired');
					}}
				/>
			</div>
		{/if}
	{/if}
</div>

<AlertRuleModal
	modal={ruleModal}
	{channels}
	onClose={() => (ruleModal = null)}
	onSuccess={handleModalSuccess}
/>

<AlertChannelModal
	modal={channelModal}
	onClose={() => (channelModal = null)}
	onSuccess={handleModalSuccess}
/>

{#if deleteTarget}
	<ModalShell
		open={true}
		title={deleteTarget.kind === 'rule' ? 'Delete alert rule' : 'Delete notification channel'}
		titleId="alert-delete-title"
		descriptionText={deleteTarget.kind === 'rule' ? deleteTarget.rule.name : deleteTarget.channel.name}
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
				{#if deleteTarget.kind === 'rule'}
					Deleting rule <span class="font-medium text-foreground">{deleteTarget.rule.name}</span>
					removes any active firing state for this rule. Delivery history logs are preserved.
				{:else}
					Deleting channel <span class="font-medium text-foreground">{deleteTarget.channel.name}</span>
					unlinks it from all alert rules immediately.
				{/if}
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
