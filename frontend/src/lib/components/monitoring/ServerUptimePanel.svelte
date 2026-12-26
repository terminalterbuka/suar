<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertTriangle, CheckCircle2, RefreshCw } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import {
		fetchServerUptime,
		formatDurationSeconds,
		type ServerUptimeSummary
	} from '$lib/api/uptime';
	import { formatMaintenanceDurationSeconds } from '$lib/api/maintenance';

	let { serverId }: { serverId: number } = $props();

	let loading = $state(true);
	let error = $state<string | null>(null);
	let data = $state<ServerUptimeSummary | null>(null);
	let abortController: AbortController | null = null;

	function slaClass(pct: number): string {
		if (pct >= 99.9) return 'text-emerald-700 dark:text-emerald-400';
		if (pct >= 99.0) return 'text-amber-700 dark:text-amber-400';
		return 'text-red-700 dark:text-red-400';
	}

	function formatTime(iso: string): string {
		try {
			return new Date(iso).toLocaleString();
		} catch {
			return iso;
		}
	}

	async function loadUptime(id: number) {
		if (abortController) {
			abortController.abort();
		}
		const controller = new AbortController();
		abortController = controller;
		loading = true;
		error = null;
		try {
			const res = await fetchServerUptime(id, { days: 30, limit: 50, signal: controller.signal });
			if (abortController !== controller) return;
			data = res;
		} catch (err) {
			if (err instanceof DOMException && err.name === 'AbortError') return;
			if (abortController !== controller) return;
			error = err instanceof Error ? err.message : 'Failed to load uptime history';
		} finally {
			if (abortController === controller) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const id = serverId;
		if (id > 0) {
			void loadUptime(id);
		}
	});

	onDestroy(() => {
		abortController?.abort();
	});
</script>

<Card.Root>
	<Card.Header class="flex flex-row items-center justify-between gap-3 pb-3">
		<div>
			<Card.Title class="text-base">Uptime &amp; SLA</Card.Title>
			<Card.Description class="text-xs">
				Rolling availability and downtime incident history (last 30 days)
			</Card.Description>
		</div>
		{#if error}
			<Button variant="outline" size="sm" aria-label="Retry uptime" onclick={() => loadUptime(serverId)}>
				<RefreshCw class="mr-1.5 h-3.5 w-3.5" />
				Retry
			</Button>
		{/if}
	</Card.Header>
	<Card.Content class="space-y-4">
		{#if loading && !data}
			<div class="text-sm text-muted-foreground">Loading uptime metrics…</div>
		{:else if error && !data}
			<div role="alert" class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
				{error}
			</div>
		{:else if data}
			{#if data.active_incident}
				<div
					class="flex items-start gap-2.5 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive"
					role="status"
				>
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
					<div>
						<span class="font-medium">Currently offline</span>
						since {formatTime(data.active_incident.started_at)}
						{#if data.active_incident.reason}
							<span class="opacity-80"> — {data.active_incident.reason}</span>
						{/if}
					</div>
				</div>
			{/if}

			<div class="grid grid-cols-2 gap-3 sm:grid-cols-5">
				<div class="rounded-md border bg-muted/30 p-3">
					<div class="text-xs text-muted-foreground">24h SLA</div>
					<div class="mt-1 font-mono text-lg font-semibold tabular-nums {slaClass(data.sla_24h)}">
						{data.sla_24h.toFixed(2)}%
					</div>
				</div>
				<div class="rounded-md border bg-muted/30 p-3">
					<div class="text-xs text-muted-foreground">7d SLA</div>
					<div class="mt-1 font-mono text-lg font-semibold tabular-nums {slaClass(data.sla_7d)}">
						{data.sla_7d.toFixed(2)}%
					</div>
				</div>
				<div class="rounded-md border bg-muted/30 p-3">
					<div class="text-xs text-muted-foreground">30d SLA</div>
					<div class="mt-1 font-mono text-lg font-semibold tabular-nums {slaClass(data.sla_30d)}">
						{data.sla_30d.toFixed(2)}%
					</div>
				</div>
				<div class="rounded-md border bg-muted/30 p-3">
					<div class="text-xs text-muted-foreground">Incidents (30d)</div>
					<div class="mt-1 font-mono text-lg font-semibold tabular-nums">{data.incident_count}</div>
				</div>
				<div class="rounded-md border bg-muted/30 p-3">
					<div class="text-xs text-muted-foreground">MTTR</div>
					<div class="mt-1 font-mono text-lg font-semibold tabular-nums">
						{formatDurationSeconds(data.mttr_seconds)}
					</div>
				</div>
			</div>

			{#if (data.maintenance_excluded_seconds ?? 0) > 0}
				<p
					data-testid="uptime-maintenance-excluded"
					class="text-xs text-muted-foreground"
				>
					Excludes <span class="font-mono font-medium tabular-nums text-foreground">{formatMaintenanceDurationSeconds(data.maintenance_excluded_seconds)}</span> planned maintenance (30d)
				</p>
			{/if}

			{#if data.incidents.length === 0}
				<div class="flex items-center gap-2 rounded-md border border-dashed px-3 py-4 text-sm text-muted-foreground">
					<CheckCircle2 class="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
					<span>No downtime incidents recorded in the last 30 days.</span>
				</div>
			{:else}
				<div class="overflow-x-auto rounded-md border">
					<table class="w-full text-left text-xs">
						<thead class="border-b bg-muted/40 text-muted-foreground">
							<tr>
								<th class="px-3 py-2 font-medium">Started</th>
								<th class="px-3 py-2 font-medium">Ended</th>
								<th class="px-3 py-2 font-medium">Duration</th>
								<th class="px-3 py-2 font-medium">Reason</th>
							</tr>
						</thead>
						<tbody class="divide-y">
							{#each data.incidents as inc (inc.id)}
								<tr>
									<td class="whitespace-nowrap px-3 py-2 font-mono">{formatTime(inc.started_at)}</td>
									<td class="whitespace-nowrap px-3 py-2 font-mono">
										{#if inc.ended_at}
											{formatTime(inc.ended_at)}
										{:else}
											<span class="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-sans text-[11px] font-medium text-red-700 dark:text-red-300">
												Ongoing
											</span>
										{/if}
									</td>
									<td class="whitespace-nowrap px-3 py-2 font-mono">
										{formatDurationSeconds(inc.duration_seconds)}
									</td>
									<td class="px-3 py-2 text-muted-foreground">{inc.reason || '—'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/if}
	</Card.Content>
</Card.Root>
