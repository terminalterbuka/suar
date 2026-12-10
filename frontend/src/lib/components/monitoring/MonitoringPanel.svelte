<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertCircle, Loader2, RefreshCw } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		formatAbsoluteTime,
		formatBytes,
		formatCollectorState,
		formatDurationMs,
		formatDurationSeconds,
		formatFreshness,
		formatHealth,
		formatPercent
	} from '$lib/fleet/format';
	import { evaluateMetricStatus, type EvaluatedMetricStatus } from '$lib/fleet/metric-validity';
	import type { MonitoringSystem } from '$lib/fleet/types';
	import type { MonitoringAttempt, MonitoringData, MonitoringLoadResult, RefreshResult } from '$lib/monitoring/types';

	let {
		serverId,
		data,
		attempt,
		canRefresh,
		onRefresh,
		onReloadMonitoring,
		onRetryMonitoring,
		onDeactivate
	}: {
		serverId: number;
		data: MonitoringData | null;
		attempt: MonitoringAttempt;
		canRefresh: boolean;
		onRefresh: () => Promise<RefreshResult>;
		onReloadMonitoring: () => Promise<MonitoringLoadResult>;
		onRetryMonitoring: () => Promise<MonitoringLoadResult>;
		onDeactivate: () => void;
	} = $props();

	type Interaction = 'idle' | 'submitting' | 'accepted' | 'cooldown' | 'queue_full' | 'unavailable' | 'error';

	const POLL_INTERVAL_MS = 2000;
	const MAX_POLL_ATTEMPTS = 4;

	let interaction = $state<Interaction>('idle');
	let feedback = $state<string | null>(null);

	let reloadTimer: ReturnType<typeof setTimeout> | null = null;
	let cooldownTimer: ReturnType<typeof setTimeout> | null = null;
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
		interaction = 'idle';
		feedback = null;
	});

	const snapshot = $derived(data?.monitoring.snapshot ?? null);
	const health = $derived(data?.overview.health ?? 'unknown');
	const freshness = $derived(data?.monitoring.freshness ?? 'unknown');
	const checkedAt = $derived(snapshot?.checkedAt ?? data?.overview.checkedAt ?? null);

	function formatSystemOs(system: MonitoringSystem | null | undefined): string | null {
		if (!system) return null;
		const name = system.osName?.trim();
		const version = system.osVersion?.trim();
		if (name && version) {
			return name.includes(version) ? name : `${name} ${version}`;
		}
		return name || system.osId?.trim() || null;
	}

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
			const res = await onReloadMonitoring();
			if (deactivated || startedFor !== serverId || seq !== reloadSeq) return;
			if (!res.ok || checkedAt !== baselineCheckedAt || attemptNum >= MAX_POLL_ATTEMPTS) {
				if (interaction === 'accepted') interaction = 'idle';
				return;
			}
			scheduleReload(baselineCheckedAt, attemptNum + 1);
		}, POLL_INTERVAL_MS);
	}

	async function handleRefresh() {
		if (deactivated || interaction === 'submitting' || !canRefresh) return;
		const startedFor = serverId;
		interaction = 'submitting';
		feedback = null;
		const result = await onRefresh();
		if (deactivated || startedFor !== serverId) return;
		if (result.ok) {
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
				<Badge variant={freshness === 'stale' ? 'secondary' : 'outline'} aria-label="Freshness: {formatFreshness(freshness)}">
					{formatFreshness(freshness)}
				</Badge>
			{/if}
		</div>
		<div class="flex items-center gap-2">
			<Button type="button" variant="outline" size="sm" onclick={onRetryMonitoring} disabled={attempt.status === 'loading'}>
				{#if attempt.status === 'loading'}
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
				{:else}
					<RefreshCw class="size-4" aria-hidden="true" />
				{/if}
				{attempt.status === 'error' ? 'Retry' : 'Reload'}
			</Button>
			{#if canRefresh}
				<Button type="button" size="sm" onclick={handleRefresh} disabled={interaction === 'submitting'}>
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
				<time datetime={checkedAt ?? undefined} title={formatAbsoluteTime(checkedAt) ?? ''}>
					{formatAbsoluteTime(checkedAt) ?? 'never'}
				</time>
				· Last success: {formatAbsoluteTime(data.overview.lastSuccessAt) ?? 'never'}
			</p>

			{#if snapshot?.metricValidity?.criticalInvalid}
				<div role="alert" class="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-foreground">
					Some individual metrics are invalid. Do not rely on values marked as invalid.
				</div>
			{/if}

			{#if !snapshot}
				<p class="py-4 text-sm text-muted-foreground">No monitoring snapshot yet for this server.</p>
			{:else}
				{@const systemOs = formatSystemOs(snapshot.system)}
				{@const hasSystemIdentity = Boolean(
					snapshot.system?.detectedHostname ||
					systemOs ||
					snapshot.system?.kernelVersion ||
					snapshot.system?.architecture
				)}
				{#if hasSystemIdentity}
					<dl
						data-testid="monitoring-system-identity"
						class="flex flex-wrap items-center gap-x-5 gap-y-1 rounded-md border bg-muted/20 px-3 py-2 text-xs"
					>
						<div class="flex items-center gap-1.5">
							<dt class="text-muted-foreground">Hostname</dt>
							<dd class="font-mono text-foreground">{snapshot.system.detectedHostname ?? '—'}</dd>
						</div>
						<div class="flex items-center gap-1.5">
							<dt class="text-muted-foreground">OS</dt>
							<dd class="text-foreground">{systemOs ?? '—'}</dd>
						</div>
						<div class="flex items-center gap-1.5">
							<dt class="text-muted-foreground">Kernel</dt>
							<dd class="font-mono text-foreground">{snapshot.system.kernelVersion ?? '—'}</dd>
						</div>
						<div class="flex items-center gap-1.5">
							<dt class="text-muted-foreground">Arch</dt>
							<dd class="font-mono text-foreground">{snapshot.system.architecture ?? '—'}</dd>
						</div>
					</dl>
				{/if}

				<dl class="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
					<div><dt class="text-xs text-muted-foreground">CPU</dt><dd class="tabular-nums" data-metric-status={metricStatus('cpu')} aria-label={metricLabel('cpu', formatPercent(snapshot.cpuPercent))}>{metricValue('cpu', formatPercent(snapshot.cpuPercent))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Memory used</dt><dd class="tabular-nums" data-metric-status={metricStatus('memory')} aria-label={metricLabel('memory', formatPercent(snapshot.memory.usedPercent))}>{metricValue('memory', formatPercent(snapshot.memory.usedPercent))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 1m</dt><dd class="tabular-nums" data-metric-status={metricStatus('load1')} aria-label={metricLabel('load1', snapshot.load.load1 === null ? null : String(snapshot.load.load1))}>{metricValue('load1', snapshot.load.load1 === null ? null : String(snapshot.load.load1))}{#if snapshot.system.logicalCpus}<span class="text-muted-foreground"> · {snapshot.system.logicalCpus} logical CPUs</span>{/if}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 5m</dt><dd class="tabular-nums" data-metric-status={metricStatus('load5')} aria-label={metricLabel('load5', snapshot.load.load5 === null ? null : String(snapshot.load.load5))}>{metricValue('load5', snapshot.load.load5 === null ? null : String(snapshot.load.load5))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 15m</dt><dd class="tabular-nums" data-metric-status={metricStatus('load15')} aria-label={metricLabel('load15', snapshot.load.load15 === null ? null : String(snapshot.load.load15))}>{metricValue('load15', snapshot.load.load15 === null ? null : String(snapshot.load.load15))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Disk used ({(snapshot.disk?.primary ?? snapshot.disk?.root)?.mountPoint ?? '—'})</dt><dd class="tabular-nums" data-metric-status={metricStatus('disk')} aria-label={metricLabel('disk', formatPercent((snapshot.disk?.primary ?? snapshot.disk?.root)?.usedPercent))}>{metricValue('disk', formatPercent((snapshot.disk?.primary ?? snapshot.disk?.root)?.usedPercent))}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Collection time</dt><dd class="tabular-nums">{formatDurationMs(snapshot.latencyMs) ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Uptime</dt><dd class="tabular-nums" data-metric-status={metricStatus('uptime')} aria-label={metricLabel('uptime', formatDurationSeconds(snapshot.uptimeSeconds))}>{metricValue('uptime', formatDurationSeconds(snapshot.uptimeSeconds))}</dd></div>
					<div class="col-span-2"><dt class="text-xs text-muted-foreground">Memory</dt><dd class="tabular-nums" data-metric-status={metricStatus('memory')} aria-label={metricLabel('memory', `${formatBytes(snapshot.memory.availableBytes) ?? '—'} available of ${formatBytes(snapshot.memory.totalBytes) ?? '—'}`)}>{metricValue('memory', `${formatBytes(snapshot.memory.availableBytes) ?? '—'} available of ${formatBytes(snapshot.memory.totalBytes) ?? '—'}`)}</dd></div>
				</dl>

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
										<th scope="col" class="w-[36%] px-2.5 py-1.5 text-right font-medium sm:w-[30%] md:w-[24%]">Used / Total</th>
										<th scope="col" class="hidden px-2.5 py-1.5 text-right font-medium sm:table-cell sm:w-[20%] md:w-[14%]">Available</th>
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

				{#if snapshot.errorCode}
					<p class="text-xs text-muted-foreground">Error code: <span class="font-mono">{snapshot.errorCode}</span></p>
				{/if}

				{#if snapshot.collectors && Object.keys(snapshot.collectors).length > 0}
					<div>
						<h3 class="text-xs font-semibold">Collectors</h3>
						<ul class="mt-1 flex flex-wrap gap-2">
							{#each Object.entries(snapshot.collectors) as [name, result] (name)}
								<li class="rounded-md border px-2 py-1 text-xs">
									<span class="font-mono">{name}</span>
									<span class="text-muted-foreground">{formatCollectorState(result.state)}</span>
									{#if result.code}<span class="font-mono text-muted-foreground">{result.code}</span>{/if}
									{#if result.durationMs !== undefined}<span class="text-muted-foreground">{formatDurationMs(result.durationMs)}</span>{/if}
								</li>
							{/each}
						</ul>
					</div>
				{/if}

				{#if snapshot.capabilityData}
					<div>
						<h3 class="text-xs font-semibold">Monitoring capabilities</h3>
						<ul class="mt-1.5 flex flex-wrap gap-2">
							{#each snapshot.capabilityData.capabilities as cap (cap.capability)}
								{@const capError = snapshot.capabilityData.errors.find((e) => e.capability === cap.capability)}
								<li class="flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs">
									<span class="font-mono">{cap.capability}</span>
									{#if cap.available}
										<Badge variant="secondary">Available</Badge>
										{#if cap.version}
											<span class="font-mono text-[11px] tabular-nums text-muted-foreground">{cap.version}</span>
										{/if}
									{:else if capError}
										<Badge variant="outline" class="border-destructive/50 text-destructive">Check failed</Badge>
									{:else}
										<Badge variant="outline" class="text-muted-foreground">Not installed</Badge>
									{/if}
								</li>
							{/each}
						</ul>
						{#each snapshot.capabilityData.errors as err (err.capability)}
							<p class="mt-1 text-xs text-destructive">{err.capability}: <span class="font-mono">{err.code}</span></p>
						{/each}
					</div>
				{/if}
			{/if}
		{:else}
			<p class="py-4 text-sm text-muted-foreground">Monitoring data is unavailable.</p>
		{/if}
	</div>
</section>
