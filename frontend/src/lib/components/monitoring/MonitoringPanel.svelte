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

	let interaction = $state<Interaction>('idle');
	let feedback = $state<string | null>(null);

	let reloadTimer: ReturnType<typeof setTimeout> | null = null;
	let cooldownTimer: ReturnType<typeof setTimeout> | null = null;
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

	function clearTimers() {
		if (reloadTimer !== null) clearTimeout(reloadTimer);
		if (cooldownTimer !== null) clearTimeout(cooldownTimer);
		reloadTimer = null;
		cooldownTimer = null;
	}

	function scheduleReload() {
		if (reloadTimer !== null) clearTimeout(reloadTimer);
		const startedFor = serverId;
		reloadTimer = setTimeout(async () => {
			reloadTimer = null;
			if (deactivated || startedFor !== serverId) return;
			await onReloadMonitoring();
			if (!deactivated && startedFor === serverId && interaction === 'accepted') interaction = 'idle';
		}, 2000);
	}

	async function handleRefresh() {
		if (deactivated || interaction === 'submitting' || !canRefresh) return;
		const startedFor = serverId;
		interaction = 'submitting';
		feedback = null;
		const result = await onRefresh();
		if (deactivated || startedFor !== serverId) return;
		if (result.ok) {
			interaction = 'accepted';
			feedback = result.joinedExisting
				? 'Refresh accepted — joined the in-progress check.'
				: 'Refresh accepted — check queued. Monitoring data may update shortly.';
			scheduleReload();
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
				Retry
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

			{#if !snapshot}
				<p class="py-4 text-sm text-muted-foreground">No monitoring snapshot yet for this server.</p>
			{:else}
				<dl class="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
					<div><dt class="text-xs text-muted-foreground">CPU</dt><dd>{formatPercent(snapshot.cpuPercent) ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Memory used</dt><dd>{formatPercent(snapshot.memory.usedPercent) ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Load 1</dt><dd>{snapshot.load.load1 ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Disk used</dt><dd>{formatPercent(snapshot.disk?.root?.usedPercent) ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Latency</dt><dd>{formatDurationMs(snapshot.latencyMs) ?? '—'}</dd></div>
					<div><dt class="text-xs text-muted-foreground">Uptime</dt><dd>{formatDurationSeconds(snapshot.uptimeSeconds) ?? '—'}</dd></div>
					<div class="col-span-2"><dt class="text-xs text-muted-foreground">Memory</dt><dd>{formatBytes(snapshot.memory.availableBytes) ?? '—'} available of {formatBytes(snapshot.memory.totalBytes) ?? '—'}</dd></div>
				</dl>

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
						<ul class="mt-1 flex flex-wrap gap-2">
							{#each snapshot.capabilityData.capabilities as cap (cap.capability)}
								<li class="rounded-md border px-2 py-1 text-xs">
									<span class="font-mono">{cap.capability}</span>
									<Badge variant={cap.available ? 'secondary' : 'outline'}>{cap.available ? 'Available' : 'Unavailable'}</Badge>
								</li>
							{/each}
						</ul>
						{#each snapshot.capabilityData.errors as err (err.capability)}
							<p class="mt-1 text-xs text-muted-foreground">{err.capability}: <span class="font-mono">{err.code}</span></p>
						{/each}
					</div>
				{/if}
			{/if}
		{:else}
			<p class="py-4 text-sm text-muted-foreground">Monitoring data is unavailable.</p>
		{/if}
	</div>
</section>
