<script lang="ts">
	import { formatAbsoluteTime, formatConnectivity, formatPercent, formatRelativeTime } from '$lib/fleet/format';
	import { evaluateMetricStatus, type EvaluatedMetricStatus } from '$lib/fleet/metric-validity';
	import type { FleetRow } from '$lib/fleet/types';
	import StatusIndicators from './StatusIndicators.svelte';

	let { rows, now }: { rows: FleetRow[]; now: Date } = $props();

	function firstContext(refs: { id: number; name: string }[]): string {
		if (refs.length === 0) return '—';
		return refs.length > 1 ? `${refs[0].name} +${refs.length - 1}` : refs[0].name;
	}

	function fleetMetric(row: FleetRow, name: string, label: string, value: number | null) {
		const formatted = formatPercent(value) ?? '—';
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
		return { text: `${formatted} ${label}`, aria: `${label}: ${formatted}`, status: evaluated.status as EvaluatedMetricStatus };
	}
</script>

<div class="overflow-x-auto rounded-md border bg-card">
	<table class="w-full text-left text-sm">
		<caption class="sr-only">Managed servers</caption>
		<thead class="border-b bg-muted/40 text-xs uppercase text-muted-foreground">
			<tr>
				<th scope="col" class="px-3 py-2 font-medium">Server</th>
				<th scope="col" class="hidden px-3 py-2 font-medium sm:table-cell">Connectivity</th>
				<th scope="col" class="px-3 py-2 font-medium">Health</th>
				<th scope="col" class="px-3 py-2 font-medium">Freshness</th>
				<th scope="col" class="hidden px-3 py-2 font-medium lg:table-cell">Context</th>
				<th scope="col" class="hidden px-3 py-2 font-medium md:table-cell">Last check</th>
				<th scope="col" class="px-3 py-2 text-right font-medium">Actions</th>
			</tr>
		</thead>
		<tbody class="divide-y">
			{#each rows as row (row.id)}
				<tr class="hover:bg-muted/20">
					<td class="px-3 py-2">
						<a
							href={`/servers/${row.id}`}
							class="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							{row.name}
						</a>
						<div class="font-mono text-[11px] text-muted-foreground">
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
							<div class="text-[11px] text-muted-foreground">{row.os}</div>
						{/if}
					</td>
					<td class="hidden px-3 py-2 sm:table-cell">
						<span class="text-xs" aria-label="Connectivity: {formatConnectivity(row.status)}">
							{formatConnectivity(row.status)}
						</span>
					</td>
					<td class="px-3 py-2">
						<StatusIndicators kind="health" value={row.health} />
					</td>
					<td class="px-3 py-2">
						<div class="flex flex-wrap items-center gap-1.5">
							<StatusIndicators kind="freshness" value={row.freshness} checkedAt={row.checkedAt} />
							<span class="text-[11px] tabular-nums text-muted-foreground" data-metric-status={fleetMetric(row, 'cpu', 'CPU', row.cpuPercent).status} aria-label={fleetMetric(row, 'cpu', 'CPU', row.cpuPercent).aria}>
								{fleetMetric(row, 'cpu', 'CPU', row.cpuPercent).text}
							</span>
							<span class="text-[11px] tabular-nums text-muted-foreground" data-metric-status={fleetMetric(row, 'memory', 'Memory', row.memoryUsedPercent).status} aria-label={fleetMetric(row, 'memory', 'Memory', row.memoryUsedPercent).aria}>
								{fleetMetric(row, 'memory', 'Memory', row.memoryUsedPercent).text}
							</span>
							<span class="text-[11px] tabular-nums text-muted-foreground" data-metric-status={fleetMetric(row, 'disk', 'Disk', row.diskUsedPercent).status} aria-label={fleetMetric(row, 'disk', 'Disk', row.diskUsedPercent).aria}>
								{fleetMetric(row, 'disk', 'Disk', row.diskUsedPercent).text}
							</span>
						</div>
					</td>
					<td class="hidden px-3 py-2 text-xs text-muted-foreground lg:table-cell">
						{firstContext(row.groups)}
						{#if row.tags.length > 0}
							<span class="text-muted-foreground/70"> · {firstContext(row.tags)}</span>
						{/if}
					</td>
					<td class="hidden px-3 py-2 md:table-cell">
						<time datetime={row.checkedAt ?? undefined} title={formatAbsoluteTime(row.checkedAt) ?? ''}>
							{formatRelativeTime(row.checkedAt, now) ?? '—'}
						</time>
					</td>
					<td class="px-3 py-2 text-right">
						<a
							href={`/servers/${row.id}`}
							class="text-xs font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							Details
						</a>
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
