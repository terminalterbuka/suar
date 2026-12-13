<script lang="ts">
	import { page } from '$app/state';
	import { FolderOpen, ScrollText, Terminal } from '@lucide/svelte';
	import { hasPermission } from '$lib/auth/permissions';
	import {
		formatAbsoluteTime,
		formatConnectivity,
		formatDurationMs,
		formatPercent,
		formatRelativeTime
	} from '$lib/fleet/format';
	import { evaluateMetricStatus, type EvaluatedMetricStatus } from '$lib/fleet/metric-validity';
	import type { FleetRow } from '$lib/fleet/types';
	import StatusIndicators from './StatusIndicators.svelte';

	let {
		rows,
		now,
		canConnect = false,
		canReadLogs,
		canReadFiles
	}: {
		rows: FleetRow[];
		now: Date;
		canConnect?: boolean;
		canReadLogs?: boolean;
		canReadFiles?: boolean;
	} = $props();

	const showLogs = $derived(canReadLogs ?? hasPermission(page.data?.user, 'logs.read'));
	const showFiles = $derived(canReadFiles ?? hasPermission(page.data?.user, 'files.read'));
	const hasRowActions = $derived(canConnect || showLogs || showFiles);

	function formatLoad(value: number | null): string | null {
		if (typeof value !== 'number' || !Number.isFinite(value)) return null;
		const rounded = Math.round(value * 100) / 100;
		return Number.isFinite(rounded) ? String(rounded) : null;
	}

	function fleetMetric(
		row: FleetRow,
		name: string,
		label: string,
		value: number | null,
		formatValue: (v: number | null) => string | null
	) {
		const evaluated = evaluateMetricStatus(row.metricValidity, name);
		if (evaluated.status === 'unavailable') {
			const check = row.metricValidity?.metrics?.[name];
			const detail = check && check.available === false ? 'data unavailable' : 'status unavailable';
			return { text: `— ${label}`, aria: `${label}: ${detail}`, status: evaluated.status as EvaluatedMetricStatus };
		}
		if (evaluated.status === 'invalid') {
			const reason = evaluated.reason ? `: ${evaluated.reason}` : '';
			return { text: `Invalid ${label}`, aria: `${label}: invalid${reason}`, status: evaluated.status as EvaluatedMetricStatus };
		}
		const formatted = formatValue(value) ?? '—';
		return { text: `${formatted} ${label}`, aria: `${label}: ${formatted}`, status: evaluated.status as EvaluatedMetricStatus };
	}
</script>

<div class="overflow-x-auto">
	<table class="w-full text-left text-sm">
		<caption class="sr-only">Managed servers</caption>
		<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
			<tr>
				<th scope="col" class="px-3.5 py-2.5 align-middle font-medium">Server</th>
				<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium lg:table-cell">Connectivity</th>
				<th scope="col" class="px-3 py-2.5 align-middle font-medium">Health</th>
				<th scope="col" class="px-3 py-2.5 align-middle font-medium">Freshness</th>
				<th scope="col" class="px-3 py-2.5 align-middle font-medium">Metrics</th>
				<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium lg:table-cell">Context</th>
				<th scope="col" class="hidden px-3 py-2.5 align-middle font-medium lg:table-cell">Last check</th>
				{#if hasRowActions}
					<th scope="col" class="px-3.5 py-2.5 text-right align-middle font-medium">Actions</th>
				{/if}
			</tr>
		</thead>
		<tbody class="divide-y divide-border">
			{#each rows as row (row.id)}
				{@const metrics = [
					fleetMetric(row, 'cpu', 'CPU', row.cpuPercent, formatPercent),
					fleetMetric(row, 'memory', 'Memory', row.memoryUsedPercent, formatPercent),
					fleetMetric(row, 'disk', 'Disk', row.diskUsedPercent, formatPercent),
					fleetMetric(row, 'load1', 'Load', row.load1, formatLoad)
				]}
				{@const latency = formatDurationMs(row.latencyMs)}
				<tr class="transition-colors hover:bg-muted/20">
					<td class="min-w-[14rem] max-w-[24rem] px-3.5 py-2.5 align-middle">
						<div class="space-y-0.5 leading-tight">
							<a
								href={`/servers/${row.id}`}
								title={row.name}
								class="block truncate font-medium text-foreground transition-colors hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							>
								{row.name}
							</a>
							<div
								title={`${row.username}@${row.hostname}:${row.port}`}
								class="truncate font-mono text-[11px] text-muted-foreground"
							>
								{row.username}@{row.hostname}:{row.port}
							</div>
							<div
								class="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground md:hidden"
								data-testid="row-mobile-meta"
							>
								<span class="sm:hidden">
									<span class="font-medium text-foreground">Connectivity:</span>
									{formatConnectivity(row.status)}
								</span>
								<span class="inline sm:hidden" aria-hidden="true">·</span>
								<span>
									<span class="font-medium text-foreground">Last check:</span>
									<time datetime={row.checkedAt ?? undefined} title={formatAbsoluteTime(row.checkedAt) ?? ''}>
										{formatRelativeTime(row.checkedAt, now) ?? '—'}
									</time>
								</span>
							</div>
							{#if row.os}
								<div title={row.os} class="truncate text-[11px] text-muted-foreground/90">{row.os}</div>
							{/if}
						</div>
					</td>
					<td class="hidden px-3 py-2.5 align-middle lg:table-cell">
						<span class="text-xs text-muted-foreground" aria-label="Connectivity: {formatConnectivity(row.status)}">
							{formatConnectivity(row.status)}
						</span>
					</td>
					<td class="px-3 py-2.5 align-middle">
						<StatusIndicators kind="health" value={row.health} />
					</td>
					<td class="px-3 py-2.5 align-middle">
						<StatusIndicators kind="freshness" value={row.freshness} checkedAt={row.checkedAt} />
					</td>
					<td class="px-3 py-2.5 align-middle">
						<div class="grid max-w-[20rem] grid-cols-2 gap-x-3.5 gap-y-0.5 text-[11px] tabular-nums text-muted-foreground xl:grid-cols-3">
							{#each metrics as m}
								<span class="truncate whitespace-nowrap" data-metric-status={m.status} aria-label={m.aria}>
									{m.text}
								</span>
							{/each}
							<span class="truncate whitespace-nowrap" aria-label={latency ? `Latency: ${latency}` : 'Latency: unavailable'} title="Collection latency">
								{latency ?? '— Latency'}
							</span>
						</div>
					</td>
					<td class="hidden max-w-[15rem] px-3 py-2.5 align-middle text-xs text-muted-foreground lg:table-cell">
						{#if row.groups.length === 0 && row.tags.length === 0}
							<span class="text-muted-foreground/60">—</span>
						{:else}
							<div class="flex flex-wrap items-center gap-1">
								{#each row.groups.slice(0, 2) as group (group.id)}
									<span
										class="inline-flex max-w-[8.5rem] items-center truncate whitespace-nowrap rounded bg-muted px-1.5 py-0.5 text-[11px] font-medium text-foreground/85"
										title={`Group: ${group.name}`}
									>
										{group.name}
									</span>
								{/each}
								{#if row.groups.length > 2}
									<span class="whitespace-nowrap text-[11px] text-muted-foreground" title={row.groups.map((g) => g.name).join(', ')}>
										+{row.groups.length - 2}
									</span>
								{/if}
								{#each row.tags.slice(0, 2) as tag (tag.id)}
									<span
										class="inline-flex max-w-[8.5rem] items-center truncate whitespace-nowrap rounded border border-border bg-background/60 px-1.5 py-0.5 text-[11px] text-muted-foreground"
										title={`Tag: ${tag.name}`}
									>
										#{tag.name}
									</span>
								{/each}
								{#if row.tags.length > 2}
									<span class="whitespace-nowrap text-[11px] text-muted-foreground" title={row.tags.map((t) => t.name).join(', ')}>
										+{row.tags.length - 2}
									</span>
								{/if}
							</div>
						{/if}
					</td>
					<td class="hidden px-3 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap lg:table-cell">
						<time datetime={row.checkedAt ?? undefined} title={formatAbsoluteTime(row.checkedAt) ?? ''}>
							{formatRelativeTime(row.checkedAt, now) ?? '—'}
						</time>
					</td>
					{#if hasRowActions}
						<td class="px-3.5 py-2.5 text-right align-middle whitespace-nowrap">
							<div class="inline-flex items-center justify-end gap-1.5">
								{#if canConnect}
									<a
										href={`/servers/${row.id}/terminal`}
										title="Terminal"
										aria-label="Terminal"
										class="inline-flex size-8 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<Terminal class="size-3.5" aria-hidden="true" />
										<span class="sr-only">Terminal</span>
									</a>
								{/if}
								{#if showLogs}
									<a
										href={`/servers/${row.id}/logs`}
										title="Logs"
										aria-label="Logs"
										class="inline-flex size-8 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<ScrollText class="size-3.5" aria-hidden="true" />
										<span class="sr-only">Logs</span>
									</a>
								{/if}
								{#if showFiles}
									<a
										href={`/servers/${row.id}/files`}
										title="Files"
										aria-label="Files"
										class="inline-flex size-8 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<FolderOpen class="size-3.5" aria-hidden="true" />
										<span class="sr-only">Files</span>
									</a>
								{/if}
							</div>
						</td>
					{/if}
				</tr>
			{/each}
		</tbody>
	</table>
</div>
