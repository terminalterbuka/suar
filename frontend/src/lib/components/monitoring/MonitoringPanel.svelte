<script lang="ts">
	import { onDestroy, type Component } from 'svelte';
	import { AlertCircle, Loader2, Radio, RefreshCw } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import TelemetryHistoryPanel from '$lib/components/monitoring/TelemetryHistoryPanel.svelte';
	import {
		formatAbsoluteTime,
		formatBytes,
		formatCollectorState,
		formatDurationMs,
		formatDurationSeconds,
		formatFreshness,
		formatHealth,
		formatPercent,
		formatUtcTime
	} from '$lib/fleet/format';
	import { evaluateMetricStatus, type EvaluatedMetricStatus } from '$lib/fleet/metric-validity';
	import type { MonitoringAttempt, MonitoringData, MonitoringLoadResult, RefreshResult } from '$lib/monitoring/types';

	let {
		serverId,
		data,
		attempt,
		canRefresh,
		canManageRuntime = false,
		canReadLogs = false,
		telemetryRefreshKey = 0,
		onRefresh,
		onReloadMonitoring,
		onRetryMonitoring,
		onDeactivate
	}: {
		serverId: number;
		data: MonitoringData | null;
		attempt: MonitoringAttempt;
		canRefresh: boolean;
		canManageRuntime?: boolean;
		canReadLogs?: boolean;
		telemetryRefreshKey?: number;
		onRefresh: (options?: { background?: boolean }) => Promise<RefreshResult>;
		onReloadMonitoring: (options?: { background?: boolean }) => Promise<MonitoringLoadResult>;
		onRetryMonitoring: () => Promise<MonitoringLoadResult>;
		onDeactivate: () => void;
	} = $props();

	type Interaction = 'idle' | 'submitting' | 'accepted' | 'cooldown' | 'queue_full' | 'unavailable' | 'error';
	type MonitoringSubTab = 'trends' | 'collectors' | 'runtime' | 'triage';

	const POLL_INTERVAL_MS = 2000;
	const MAX_POLL_ATTEMPTS = 4;
	const LIVE_WATCH_INTERVAL_MS = 15000;

	let interaction = $state<Interaction>('idle');
	let feedback = $state<string | null>(null);
	let activeTab = $state<MonitoringSubTab>('trends');
	let liveWatch = $state(false);
	let runtimeRefreshKey = $state(0);
	let triageRefreshKey = $state(0);

	type RuntimePanelProps = {
		serverId: number;
		canManageRuntime?: boolean;
		canReadLogs?: boolean;
		refreshSignal?: number;
	};
	type TriagePanelProps = {
		serverId: number;
		canRun?: boolean;
		refreshSignal?: number;
	};

	let RuntimePanelComponent = $state<Component<RuntimePanelProps> | null>(null);
	let runtimeLoadError = $state<string | null>(null);
	let runtimeLoading = $state(false);
	let TriagePanelComponent = $state<Component<TriagePanelProps> | null>(null);
	let triageLoadError = $state<string | null>(null);
	let triageLoading = $state(false);

	async function ensureRuntimePanel() {
		if (RuntimePanelComponent || runtimeLoading) return;
		runtimeLoading = true;
		runtimeLoadError = null;
		try {
			const mod = await import('$lib/components/monitoring/RuntimeInspectorPanel.svelte');
			RuntimePanelComponent = mod.default as Component<RuntimePanelProps>;
		} catch (err) {
			runtimeLoadError = err instanceof Error ? err.message : 'Failed to load Runtime Inspector panel.';
		} finally {
			runtimeLoading = false;
		}
	}

	async function ensureTriagePanel() {
		if (TriagePanelComponent || triageLoading) return;
		triageLoading = true;
		triageLoadError = null;
		try {
			const mod = await import('$lib/components/triage/DiagnosticsTriagePanel.svelte');
			TriagePanelComponent = mod.default as Component<TriagePanelProps>;
		} catch (err) {
			triageLoadError = err instanceof Error ? err.message : 'Failed to load Diagnostics Triage panel.';
		} finally {
			triageLoading = false;
		}
	}

	$effect(() => {
		if (activeTab === 'runtime') {
			void ensureRuntimePanel();
		} else if (activeTab === 'triage') {
			void ensureTriagePanel();
		}
	});

	let reloadTimer: ReturnType<typeof setTimeout> | null = null;
	let cooldownTimer: ReturnType<typeof setTimeout> | null = null;
	let liveTimer: ReturnType<typeof setInterval> | null = null;
	let liveInFlight = false;
	let reloadSeq = 0;
	let deactivated = false;
	let lastServerId: number | null = null;

	// A route-param change reuses this component instance. Reset interaction
	// state and drop timers from the previous server without calling
	// onDeactivate(), which is reserved for real destruction.
	$effect(() => {
		if (lastServerId === serverId) return;
		lastServerId = serverId;
		clearTimers();
		stopLiveTimer();
		liveWatch = false;
		activeTab = 'trends';
		runtimeRefreshKey = 0;
		triageRefreshKey = 0;
		interaction = 'idle';
		feedback = null;
	});

	$effect(() => {
		const enabled = liveWatch && canRefresh;
		void serverId;
		if (!enabled) {
			stopLiveTimer();
			return;
		}

		const tickLive = async () => {
			if (
				deactivated ||
				!liveWatch ||
				!canRefresh ||
				(typeof document !== 'undefined' && document.hidden) ||
				liveInFlight ||
				interaction === 'submitting' ||
				attempt.status === 'loading'
			) {
				return;
			}
			liveInFlight = true;
			try {
				await handleRefresh(true);
			} finally {
				liveInFlight = false;
			}
		};

		const startLiveTimer = () => {
			if (deactivated || liveTimer !== null) return;
			if (typeof document !== 'undefined' && document.hidden) return;
			liveTimer = setInterval(() => {
				void tickLive();
			}, LIVE_WATCH_INTERVAL_MS);
		};

		const onVisibilityChange = () => {
			if (typeof document !== 'undefined' && document.hidden) {
				stopLiveTimer();
			} else if (liveWatch && canRefresh) {
				startLiveTimer();
			}
		};

		startLiveTimer();
		if (typeof document !== 'undefined') {
			document.addEventListener('visibilitychange', onVisibilityChange);
		}

		return () => {
			stopLiveTimer();
			if (typeof document !== 'undefined') {
				document.removeEventListener('visibilitychange', onVisibilityChange);
			}
		};
	});

	const snapshot = $derived(data?.monitoring.snapshot ?? null);
	const health = $derived(data?.overview.health ?? 'unknown');
	const freshness = $derived(data?.monitoring.freshness ?? 'unknown');
	const checkedAt = $derived(snapshot?.checkedAt ?? data?.overview.checkedAt ?? null);
	const inodeSummary = $derived.by(() => {
		const filesystems = snapshot?.disk?.filesystems ?? [];
		let maxMount: (typeof filesystems)[number] | null = null;
		let rootMount: (typeof filesystems)[number] | null = null;
		for (const fs of filesystems) {
			if (fs.mountPoint === '/') {
				rootMount = fs;
			}
			if (fs.inodesPercent == null || !Number.isFinite(fs.inodesPercent)) continue;
			if (!maxMount || fs.inodesPercent > (maxMount.inodesPercent ?? -1)) {
				maxMount = fs;
			}
		}
		if (maxMount && maxMount.inodesPercent != null) {
			return {
				available: true,
				percent: maxMount.inodesPercent,
				mountPoint: maxMount.mountPoint,
				used: maxMount.inodesUsed ?? null,
				total: maxMount.inodesTotal ?? null,
				rootMount:
					rootMount &&
					rootMount.mountPoint !== maxMount.mountPoint &&
					rootMount.inodesPercent != null &&
					Number.isFinite(rootMount.inodesPercent)
						? { mountPoint: rootMount.mountPoint, percent: rootMount.inodesPercent }
						: null
			};
		}
		if (snapshot?.disk?.maxInodePercent != null && Number.isFinite(snapshot.disk.maxInodePercent)) {
			return {
				available: true,
				percent: snapshot.disk.maxInodePercent,
				mountPoint: (snapshot.disk.primary ?? snapshot.disk.root)?.mountPoint ?? '/',
				used: null,
				total: null,
				rootMount: null
			};
		}
		return {
			available: false,
			percent: null,
			mountPoint: null,
			used: null,
			total: null,
			rootMount: null
		};
	});

	function metricStatus(name: string): EvaluatedMetricStatus {
		return evaluateMetricStatus(snapshot?.metricValidity, name).status;
	}

	function metricValue(name: string, formatted: string | null): string {
		const evaluated = evaluateMetricStatus(snapshot?.metricValidity, name);
		if (evaluated.status === 'unavailable') return '—';
		if (evaluated.status === 'invalid') {
			return evaluated.reason ? `Invalid metric: ${evaluated.reason}` : 'Invalid metric';
		}
		return formatted ?? '—';
	}

	function metricLabel(name: string, formatted: string | null): string {
		const evaluated = evaluateMetricStatus(snapshot?.metricValidity, name);
		if (evaluated.status === 'unavailable') return `${name}: data unavailable`;
		if (evaluated.status === 'invalid') return `${name}: ${metricValue(name, formatted)}`;
		return `${name}: ${formatted ?? 'data unavailable'}`;
	}

	function stopLiveTimer() {
		if (liveTimer !== null) {
			clearInterval(liveTimer);
			liveTimer = null;
		}
	}

	function clearTimers() {
		reloadSeq++;
		if (reloadTimer !== null) clearTimeout(reloadTimer);
		if (cooldownTimer !== null) clearTimeout(cooldownTimer);
		reloadTimer = null;
		cooldownTimer = null;
	}

	function scheduleReload(baselineCheckedAt: string | null, attemptNum = 1) {
		if (reloadTimer !== null) clearTimeout(reloadTimer);
		const startedFor = serverId;
		const seq = ++reloadSeq;
		reloadTimer = setTimeout(async () => {
			reloadTimer = null;
			if (deactivated || startedFor !== serverId || seq !== reloadSeq) return;
			const res = await onReloadMonitoring({ background: true });
			if (deactivated || startedFor !== serverId || seq !== reloadSeq) return;
			if (!res.ok || checkedAt !== baselineCheckedAt || attemptNum >= MAX_POLL_ATTEMPTS) {
				if (interaction === 'accepted') interaction = 'idle';
				return;
			}
			scheduleReload(baselineCheckedAt, attemptNum + 1);
		}, POLL_INTERVAL_MS);
	}

	function handleReloadClick() {
		if (activeTab === 'runtime') {
			runtimeRefreshKey += 1;
		} else if (activeTab === 'triage') {
			triageRefreshKey += 1;
		}
		return onRetryMonitoring();
	}

	async function handleRefresh(background = false) {
		if (deactivated || interaction === 'submitting' || !canRefresh) return;
		const startedFor = serverId;
		interaction = 'submitting';
		feedback = null;
		const result = await onRefresh(background ? { background: true } : undefined);
		if (deactivated || startedFor !== serverId) return;
		if (result.ok) {
			if (activeTab === 'runtime') {
				runtimeRefreshKey += 1;
			} else if (activeTab === 'triage') {
				triageRefreshKey += 1;
			}
			const baselineCheckedAt = checkedAt;
			interaction = 'accepted';
			feedback = result.joinedExisting
				? 'Refresh accepted — joined the in-progress check.'
				: 'Refresh accepted — check queued. Monitoring data may update shortly.';
			scheduleReload(baselineCheckedAt);
			return;
		}
		const error = result.error;
		const retry = error?.retryAfterSeconds;
		switch (error?.code) {
			case 'cooldown_active':
				interaction = 'cooldown';
				feedback =
					typeof retry === 'number' && Number.isFinite(retry) && retry >= 0
						? `Refresh available in ${Math.ceil(retry)}s.`
						: 'Refresh is in cooldown.';
				if (typeof retry === 'number' && Number.isFinite(retry) && retry >= 0) {
					const cooldownFor = serverId;
					cooldownTimer = setTimeout(() => {
						cooldownTimer = null;
						if (!deactivated && cooldownFor === serverId && interaction === 'cooldown') {
							interaction = 'idle';
							feedback = null;
						}
					}, retry * 1000);
				}
				break;
			case 'queue_full':
				interaction = 'queue_full';
				feedback = 'Monitoring queue is full. Try again shortly.';
				break;
			case 'shutting_down':
			case 'audit_unavailable':
				interaction = 'unavailable';
				feedback = error.code === 'shutting_down'
					? 'Suar is shutting down; refresh was not queued.'
					: 'The request could not be recorded; nothing was queued.';
				break;
			default:
				interaction = 'error';
				feedback = error?.message ?? 'Refresh could not be requested.';
		}
	}

	onDestroy(() => {
		deactivated = true;
		clearTimers();
		stopLiveTimer();
		onDeactivate();
	});
</script>

<section aria-labelledby="monitoring-heading" class="rounded-md border bg-card">
	<div class="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3">
		<div class="flex flex-wrap items-center gap-2">
			<h2 id="monitoring-heading" class="text-sm font-semibold">Monitoring</h2>
			{#if data}
				<Badge variant={health === 'offline' ? 'destructive' : 'secondary'} aria-label="Health: {formatHealth(health)}">
					{formatHealth(health)}
				</Badge>
				{#if freshness === 'stale'}
					<Badge
						variant="outline"
						class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300"
						aria-label="Freshness: {formatFreshness(freshness)}"
					>
						{formatFreshness(freshness)}
					</Badge>
				{/if}
			{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#if canRefresh}
				<Button
					type="button"
					variant={liveWatch ? 'secondary' : 'outline'}
					size="sm"
					aria-pressed={liveWatch}
					onclick={() => (liveWatch = !liveWatch)}
					class={liveWatch ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/40 dark:bg-emerald-500/15 dark:text-emerald-300' : ''}
				>
					<Radio class={`size-3.5 ${liveWatch ? 'animate-pulse' : ''}`} aria-hidden="true" />
					Live 15s
				</Button>
			{/if}
			<Button type="button" variant="outline" size="sm" onclick={handleReloadClick} disabled={attempt.status === 'loading'}>
				{#if attempt.status === 'loading'}
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
				{:else}
					<RefreshCw class="size-4" aria-hidden="true" />
				{/if}
				{attempt.status === 'error' ? 'Retry' : 'Reload'}
			</Button>
			{#if canRefresh}
				<Button type="button" size="sm" onclick={() => void handleRefresh(false)} disabled={interaction === 'submitting'}>
					{#if interaction === 'submitting'}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-4" aria-hidden="true" />
					{/if}
					Refresh
				</Button>
			{/if}
		</div>
	</div>

	<div class="space-y-4 px-4 py-3">
		{#if feedback}
			<div
				role="status"
				class="rounded-md border border-primary/30 bg-primary/5 px-3 py-2 text-xs text-foreground"
				data-interaction={interaction}
			>
				{feedback}
			</div>
		{/if}

		{#if attempt.status === 'loading' && !data}
			<p class="py-6 text-center text-sm text-muted-foreground" aria-busy="true">Loading monitoring…</p>
		{:else if attempt.status === 'error' && !data}
			<div role="alert" class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{attempt.error?.message ?? 'Monitoring data unavailable.'}</span>
			</div>
		{:else if data}
			{#if attempt.status === 'error'}
				<div role="alert" class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
					Latest refresh check failed — showing the last complete snapshot.
				</div>
			{/if}

			<p class="text-xs text-muted-foreground">
				Last checked:
				<time datetime={checkedAt ?? undefined} title={formatUtcTime(checkedAt) ?? ''}>
					{formatAbsoluteTime(checkedAt) ?? 'never'}
				</time>
				· Last success:
				<time
					datetime={data.overview.lastSuccessAt ?? undefined}
					title={formatUtcTime(data.overview.lastSuccessAt) ?? ''}
				>
					{formatAbsoluteTime(data.overview.lastSuccessAt) ?? 'never'}
				</time>
			</p>

			{#if snapshot?.metricValidity?.criticalInvalid}
				<div role="alert" class="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground">
					Some individual metrics are invalid. Do not rely on values marked as invalid.
				</div>
			{/if}

			{#if !snapshot}
				<p class="py-4 text-sm text-muted-foreground">No monitoring snapshot yet for this server.</p>
			{:else}
				<dl class="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
					<div><dt class="text-xs text-muted-foreground">CPU</dt><dd class="tabular-nums" data-metric-status={metricStatus('cpu')} aria-label={metricLabel('cpu', formatPercent(snapshot.cpuPercent))}>{metricValue('cpu', formatPercent(snapshot.cpuPercent))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Memory used</dt><dd class="tabular-nums" data-metric-status={metricStatus('memory')} aria-label={metricLabel('memory', formatPercent(snapshot.memory.usedPercent))}>{metricValue('memory', formatPercent(snapshot.memory.usedPercent))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 1m</dt><dd class="tabular-nums" data-metric-status={metricStatus('load1')} aria-label={metricLabel('load1', snapshot.load.load1 === null ? null : String(snapshot.load.load1))}>{metricValue('load1', snapshot.load.load1 === null ? null : String(snapshot.load.load1))}{#if snapshot.system.logicalCpus}<span class="text-muted-foreground"> · {snapshot.system.logicalCpus} logical CPUs</span>{/if}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 5m</dt><dd class="tabular-nums" data-metric-status={metricStatus('load5')} aria-label={metricLabel('load5', snapshot.load.load5 === null ? null : String(snapshot.load.load5))}>{metricValue('load5', snapshot.load.load5 === null ? null : String(snapshot.load.load5))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 15m</dt><dd class="tabular-nums" data-metric-status={metricStatus('load15')} aria-label={metricLabel('load15', snapshot.load.load15 === null ? null : String(snapshot.load.load15))}>{metricValue('load15', snapshot.load.load15 === null ? null : String(snapshot.load.load15))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Disk used ({(snapshot.disk?.primary ?? snapshot.disk?.root)?.mountPoint ?? '—'})</dt><dd class="tabular-nums" data-metric-status={metricStatus('disk')} aria-label={metricLabel('disk', formatPercent((snapshot.disk?.primary ?? snapshot.disk?.root)?.usedPercent))}>{metricValue('disk', formatPercent((snapshot.disk?.primary ?? snapshot.disk?.root)?.usedPercent))}</dd></div>
					<div data-testid="inode-usage-card">
						<dt class="text-xs text-muted-foreground">
							Inode usage{#if inodeSummary.mountPoint} ({inodeSummary.mountPoint}){/if}
						</dt>
						<dd class="tabular-nums">
							{#if inodeSummary.available && inodeSummary.percent !== null}
								<span
									class={inodeSummary.percent >= 90
										? 'font-semibold text-destructive'
										: inodeSummary.percent >= 80
											? 'font-semibold text-amber-700 dark:text-amber-300'
											: 'text-foreground'}
								>
									{formatPercent(inodeSummary.percent) ?? '—'}
								</span>
								{#if inodeSummary.used !== null && inodeSummary.total !== null}
									<span class="ml-1 text-xs text-muted-foreground">
										({inodeSummary.used.toLocaleString()} / {inodeSummary.total.toLocaleString()})
									</span>
								{/if}
								{#if inodeSummary.rootMount}
									<span class="block text-[11px] text-muted-foreground">
										/ {formatPercent(inodeSummary.rootMount.percent) ?? '—'}
									</span>
								{/if}
							{:else}
								<span class="text-muted-foreground">N/A</span>
								<span class="ml-1 text-[11px] text-muted-foreground">No inode stats</span>
							{/if}
						</dd>
					</div>
					<div><dt class="text-xs text-muted-foreground">Collection time</dt><dd class="tabular-nums">{formatDurationMs(snapshot.latencyMs) ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Uptime</dt><dd class="tabular-nums" data-metric-status={metricStatus('uptime')} aria-label={metricLabel('uptime', formatDurationSeconds(snapshot.uptimeSeconds))}>{metricValue('uptime', formatDurationSeconds(snapshot.uptimeSeconds))}</dd></div>
					<div class="col-span-2"><dt class="text-xs text-muted-foreground">Memory</dt><dd class="tabular-nums" data-metric-status={metricStatus('memory')} aria-label={metricLabel('memory', `${formatBytes(snapshot.memory.availableBytes) ?? '—'} available of ${formatBytes(snapshot.memory.totalBytes) ?? '—'}`)}>{metricValue('memory', `${formatBytes(snapshot.memory.availableBytes) ?? '—'} available of ${formatBytes(snapshot.memory.totalBytes) ?? '—'}`)}</dd></div>
				</dl>

				{#if snapshot.errorCode}
					<p class="text-xs text-muted-foreground">Error code: <span class="font-mono">{snapshot.errorCode}</span></p>
				{/if}
			{/if}

			<div class="border-t border-border pt-4">
				<div
					role="tablist"
					aria-label="Monitoring sections"
					class="inline-flex flex-wrap items-center rounded-md border border-border bg-muted/40 p-0.5"
				>
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'trends'}
						onclick={() => (activeTab = 'trends')}
						class={`rounded-xs px-3 py-1.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							activeTab === 'trends'
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						Trends &amp; Storage
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'collectors'}
						onclick={() => (activeTab = 'collectors')}
						class={`rounded-xs px-3 py-1.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							activeTab === 'collectors'
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						Collectors &amp; Capabilities
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'runtime'}
						onclick={() => (activeTab = 'runtime')}
						class={`rounded-xs px-3 py-1.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							activeTab === 'runtime'
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						Services &amp; Containers
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={activeTab === 'triage'}
						onclick={() => (activeTab = 'triage')}
						class={`rounded-xs px-3 py-1.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							activeTab === 'triage'
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						Diagnostics &amp; Triage
					</button>
				</div>

				<div class="mt-4 space-y-5">
					{#if activeTab === 'trends'}
						{#if snapshot}
							<TelemetryHistoryPanel
								{serverId}
								refreshSignal={telemetryRefreshKey}
								cpuCores={snapshot?.system.logicalCpus ?? null}
								temperature={snapshot?.temperature ?? null}
								embedded
							/>

							{#if snapshot.disk?.filesystems && snapshot.disk.filesystems.length > 0}
								{@const primaryDisk = snapshot.disk.primary}
								<div>
									<h3 class="text-xs font-semibold">Mounted filesystems</h3>
									<div class="mt-1.5 overflow-hidden rounded-md border">
										<table class="w-full table-fixed border-collapse text-xs">
											<thead class="border-b bg-muted/40 text-[11px] text-muted-foreground">
												<tr>
													<th scope="col" class="w-[42%] px-2.5 py-1.5 text-left font-medium sm:w-[36%] md:w-[28%]">Mount</th>
													<th scope="col" class="hidden px-2.5 py-1.5 text-left font-medium md:table-cell md:w-[24%]">Source</th>
													<th scope="col" class="w-[36%] px-2.5 py-1.5 text-right font-medium sm:w-[26%] md:w-[20%]">Used / Total</th>
													<th scope="col" class="hidden px-2.5 py-1.5 text-right font-medium sm:table-cell sm:w-[16%] md:w-[12%]">Available</th>
													<th scope="col" class="hidden px-2.5 py-1.5 text-right font-medium md:table-cell md:w-[10%]">Inodes</th>
													<th scope="col" class="w-[22%] px-2.5 py-1.5 text-right font-medium sm:w-[14%] md:w-[10%]">Use</th>
												</tr>
											</thead>
											<tbody class="divide-y">
												{#each snapshot.disk.filesystems as disk (disk.filesystem + ':' + disk.mountPoint)}
													{@const isPrimary =
														primaryDisk != null &&
														primaryDisk.filesystem === disk.filesystem &&
														primaryDisk.mountPoint === disk.mountPoint}
													{@const sourceLabel = disk.type ? `${disk.filesystem} · ${disk.type}` : disk.filesystem}
													<tr class={isPrimary ? 'bg-muted/20' : ''}>
														<td class="px-2.5 py-1.5 align-middle">
															<div class="flex min-w-0 items-center gap-1.5">
																<span class="truncate font-mono" title={disk.mountPoint}>{disk.mountPoint}{disk.mountPoint === '/' ? ' (root)' : ''}</span>
																{#if isPrimary}
																	<span class="shrink-0 rounded border border-border bg-muted px-1.5 py-0.5 text-[10px] font-medium leading-none text-foreground">Primary</span>
																{/if}
															</div>
														</td>
														<td class="hidden px-2.5 py-1.5 align-middle md:table-cell">
															<span class="block truncate font-mono text-muted-foreground" title={sourceLabel}>{sourceLabel}</span>
														</td>
														<td class="px-2.5 py-1.5 text-right align-middle font-mono tabular-nums whitespace-nowrap">
															{formatBytes(disk.usedBytes) ?? '—'} / {formatBytes(disk.totalBytes) ?? '—'}
														</td>
														<td class="hidden px-2.5 py-1.5 text-right align-middle font-mono tabular-nums whitespace-nowrap text-muted-foreground sm:table-cell">
															{formatBytes(disk.availableBytes) ?? '—'}
														</td>
														<td class="hidden px-2.5 py-1.5 text-right align-middle font-mono tabular-nums whitespace-nowrap md:table-cell">
															{#if disk.inodesPercent != null && Number.isFinite(disk.inodesPercent)}
																<span
																	class={disk.inodesPercent >= 95
																		? 'font-medium text-red-700 dark:text-red-400'
																		: disk.inodesPercent >= 85
																			? 'font-medium text-amber-700 dark:text-amber-400'
																			: 'text-muted-foreground'}
																	title={disk.inodesUsed != null && disk.inodesTotal != null
																		? `${disk.inodesUsed.toLocaleString()} / ${disk.inodesTotal.toLocaleString()} inodes`
																		: undefined}
																>
																	{formatPercent(disk.inodesPercent) ?? '—'}
																</span>
															{:else}
																<span class="text-muted-foreground">—</span>
															{/if}
														</td>
														<td class="px-2.5 py-1.5 text-right align-middle font-mono font-medium tabular-nums whitespace-nowrap">
															{formatPercent(disk.usedPercent) ?? '—'}
														</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								</div>
							{/if}
						{/if}
					{:else if activeTab === 'collectors'}
						{#if snapshot}
							{#if snapshot.collectors && Object.keys(snapshot.collectors).length > 0}
								<div>
									<h3 class="text-xs font-semibold text-foreground">Collectors</h3>
									<ul class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
										{#each Object.entries(snapshot.collectors) as [name, result] (name)}
											<li class="flex items-center justify-between gap-2 rounded-md border border-border/80 bg-muted/20 px-2.5 py-1.5 text-xs">
												<span class="truncate font-mono font-medium text-foreground">{name}</span>
												<div class="flex shrink-0 items-center gap-1.5 tabular-nums">
													<span
														class={result.state === 'ok'
															? 'font-medium text-emerald-700 dark:text-emerald-300'
															: result.state === 'failed' || result.state === 'timeout'
																? 'font-medium text-destructive'
																: 'text-muted-foreground'}
													>
														{formatCollectorState(result.state)}
													</span>
													{#if result.code}
														<span class="font-mono text-[11px] text-muted-foreground">{result.code}</span>
													{/if}
													{#if result.durationMs !== undefined}
														<span class="font-mono text-[11px] text-muted-foreground">{formatDurationMs(result.durationMs)}</span>
													{/if}
												</div>
											</li>
										{/each}
									</ul>
								</div>
							{/if}

							{#if snapshot.capabilityData}
								<div>
									<h3 class="text-xs font-semibold text-foreground">Monitoring capabilities</h3>
									<ul class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
										{#each snapshot.capabilityData.capabilities as cap (cap.capability)}
											{@const capError = snapshot.capabilityData.errors.find((e) => e.capability === cap.capability)}
											<li class="flex items-center justify-between gap-2 rounded-md border border-border/80 bg-muted/20 px-2.5 py-1.5 text-xs">
												<span class="truncate font-mono font-medium text-foreground">{cap.capability}</span>
												<div class="flex shrink-0 items-center gap-1.5">
													{#if cap.available}
														{#if cap.version}
															<span class="font-mono text-[11px] tabular-nums text-muted-foreground">{cap.version}</span>
														{/if}
														<Badge variant="secondary">Available</Badge>
													{:else if capError}
														<Badge variant="outline" class="border-destructive/50 text-destructive">Check failed</Badge>
													{:else}
														<Badge variant="outline" class="text-muted-foreground">Not installed</Badge>
													{/if}
												</div>
											</li>
										{/each}
									</ul>
									{#each snapshot.capabilityData.errors as err (err.capability)}
										<p class="mt-1 text-xs text-destructive">{err.capability}: <span class="font-mono">{err.code}</span></p>
									{/each}
								</div>
							{/if}

							{#if (!snapshot.collectors || Object.keys(snapshot.collectors).length === 0) && !snapshot.capabilityData}
								<p class="py-4 text-sm text-muted-foreground">No collector or capability details recorded in this snapshot yet.</p>
							{/if}
						{:else}
							<p class="py-4 text-sm text-muted-foreground">No collector or capability details recorded in this snapshot yet.</p>
						{/if}
					{:else if activeTab === 'runtime'}
						{#if RuntimePanelComponent}
							<RuntimePanelComponent
								{serverId}
								{canManageRuntime}
								{canReadLogs}
								refreshSignal={runtimeRefreshKey}
							/>
						{:else if runtimeLoadError}
							<div role="alert" class="flex items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
								<span>{runtimeLoadError}</span>
								<Button variant="outline" size="sm" onclick={() => void ensureRuntimePanel()}>Retry</Button>
							</div>
						{:else}
							<div class="flex items-center gap-2 py-8 text-xs text-muted-foreground" data-testid="runtime-panel-loading">
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading Runtime Inspector…</span>
							</div>
						{/if}
					{:else}
						{#if TriagePanelComponent}
							<TriagePanelComponent
								{serverId}
								canRun={canRefresh}
								refreshSignal={triageRefreshKey}
							/>
						{:else if triageLoadError}
							<div role="alert" class="flex items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
								<span>{triageLoadError}</span>
								<Button variant="outline" size="sm" onclick={() => void ensureTriagePanel()}>Retry</Button>
							</div>
						{:else}
							<div class="flex items-center gap-2 py-8 text-xs text-muted-foreground" data-testid="triage-panel-loading">
								<Loader2 class="size-4 animate-spin" aria-hidden="true" />
								<span>Loading Diagnostics & Triage…</span>
							</div>
						{/if}
					{/if}
				</div>
			</div>
		{:else}
			<p class="py-4 text-sm text-muted-foreground">Monitoring data is unavailable.</p>
		{/if}
	</div>
</section>
