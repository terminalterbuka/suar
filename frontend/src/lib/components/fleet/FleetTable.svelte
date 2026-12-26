<script lang="ts">
	import { page } from '$app/state';
	import { Bell, BellOff, Eye, EyeOff, FolderOpen, ScrollText, Terminal } from '@lucide/svelte';
	import { hasPermission } from '$lib/auth/permissions';
	import { Badge } from '$lib/components/ui/badge';
	import {
		formatAbsoluteTime,
		formatConnectivity,
		formatDurationMs,
		formatPercent,
		formatRelativeTime,
		formatUtcTime,
		formatWatts,
		powerSourceBadge
	} from '$lib/fleet/format';
	import { evaluateMetricStatus, type EvaluatedMetricStatus } from '$lib/fleet/metric-validity';
	import type { StorageSummaryItem } from '$lib/api/storage';
	import type { FleetRow } from '$lib/fleet/types';
	import HeartbeatStrip from './HeartbeatStrip.svelte';
	import StatusIndicators from './StatusIndicators.svelte';

	let {
		rows,
		now,
		canConnect = false,
		canReadLogs,
		canReadFiles,
		canUpdate = false,
		canManageAlerts = false,
		snoozedByServerId,
		storageByServerId,
		onToggleVisibility,
		onSnoozeClick
	}: {
		rows: FleetRow[];
		now: Date;
		canConnect?: boolean;
		canReadLogs?: boolean;
		canReadFiles?: boolean;
		canUpdate?: boolean;
		canManageAlerts?: boolean;
		snoozedByServerId?: Map<number, { label: string; isDirect: boolean }>;
		storageByServerId?: Map<number, StorageSummaryItem>;
		onToggleVisibility?: (row: FleetRow) => void;
		onSnoozeClick?: (row: FleetRow, isDirect: boolean) => void;
	} = $props();

	const showLogs = $derived(canReadLogs ?? hasPermission(page.data?.user, 'logs.read'));
	const showFiles = $derived(canReadFiles ?? hasPermission(page.data?.user, 'files.read'));
	const hasRowActions = $derived(
		canConnect ||
			showLogs ||
			showFiles ||
			(canUpdate && Boolean(onToggleVisibility)) ||
			(canManageAlerts && Boolean(onSnoozeClick))
	);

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
				<th scope="col" class="px-4 py-2.5 align-middle font-medium">Server</th>
				<th scope="col" class="hidden px-4 py-2.5 align-middle font-medium 2xl:table-cell">Connectivity</th>
				<th scope="col" class="px-4 py-2.5 align-middle font-medium whitespace-nowrap">Health</th>
				<th scope="col" class="px-4 py-2.5 pr-6 align-middle font-medium whitespace-nowrap">Uptime</th>
				<th scope="col" class="px-4 py-2.5 align-middle font-medium">Metrics</th>
				<th scope="col" class="hidden px-4 py-2.5 align-middle font-medium xl:table-cell">Groups &amp; Tags</th>
				<th scope="col" class="hidden w-px px-4 py-2.5 align-middle font-medium whitespace-nowrap lg:table-cell">Last check</th>
				{#if hasRowActions}
					<th scope="col" class="w-px px-4 py-2.5 text-right align-middle font-medium whitespace-nowrap">Actions</th>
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
				{@const powerText = formatWatts(row.powerWatts)}
				{@const powerBadge = powerSourceBadge(row.powerSource, true)}
				{@const snoozeInfo = snoozedByServerId?.get(row.id)}
				{@const storageInfo = storageByServerId?.get(row.id)}
				{@const isDirectSnooze = Boolean(snoozeInfo?.isDirect)}
				<tr class="transition-colors hover:bg-muted/20 {row.hiddenFromFleet ? 'opacity-60' : ''}" data-testid={row.hiddenFromFleet ? `fleet-row-hidden-${row.id}` : undefined}>
					<td class="min-w-[10rem] max-w-[14rem] px-4 py-2.5 align-middle xl:max-w-[18rem]">
						<div class="max-w-[11rem] space-y-0.5 leading-tight xl:max-w-[12.5rem] 2xl:max-w-[16rem]">
							<div class="flex items-center gap-1.5">
								<a
									href={`/servers/${row.id}`}
									title={row.name}
									class="block truncate font-medium text-foreground transition-colors hover:text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
								>
									{row.name}
								</a>
								{#if row.hiddenFromFleet}
									<Badge
										variant="outline"
										data-testid="fleet-hidden-badge"
										class="shrink-0 px-1.5 py-0 text-[10px] font-medium text-muted-foreground"
									>
										Hidden
									</Badge>
								{/if}
								{#if row.in_maintenance}
									<Badge
										variant="outline"
										data-testid="fleet-maintenance-badge"
										title="Active maintenance window"
										class="shrink-0 border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-800 dark:text-amber-300"
									>
										Maintenance
									</Badge>
								{/if}
								{#if snoozeInfo}
									<Badge
										variant="outline"
										data-testid="fleet-snoozed-badge"
										title={snoozeInfo.label}
										class="shrink-0 border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-800 dark:text-amber-300"
									>
										Snoozed
									</Badge>
								{/if}
								{#if storageInfo && (storageInfo.overallStatus === 'failing' || storageInfo.overallStatus === 'degraded')}
									<Badge
										variant="outline"
										data-testid="fleet-storage-badge"
										title={`ZFS degraded: ${storageInfo.zfsDegradedCount}, RAID degraded: ${storageInfo.mdadmDegradedCount}, SMART failing: ${storageInfo.smartFailingCount}`}
										class="shrink-0 px-1.5 py-0 text-[10px] font-medium {storageInfo.overallStatus === 'failing'
											? 'border-destructive/30 bg-destructive/10 text-destructive'
											: 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300'}"
									>
										{storageInfo.overallStatus === 'failing' ? 'Storage failing' : 'Storage degraded'}
									</Badge>
								{/if}
								{#if row.watchlistSummary && row.watchlistSummary.down > 0}
									<Badge
										variant="outline"
										data-testid="fleet-watchlist-badge"
										title={`${row.watchlistSummary.active}/${row.watchlistSummary.total} watched services active, ${row.watchlistSummary.down} down`}
										class="shrink-0 border-destructive/30 bg-destructive/10 px-1.5 py-0 text-[10px] font-medium text-destructive"
									>
										{row.watchlistSummary.down} svc down
									</Badge>
								{/if}
							</div>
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
									<time datetime={row.checkedAt ?? undefined} title={formatUtcTime(row.checkedAt) ?? ''}>
										{formatRelativeTime(row.checkedAt, now) ?? '—'}
									</time>
									{#if row.freshness === 'stale'}
										<Badge
											variant="outline"
											class="ml-1 border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300"
											title={formatUtcTime(row.checkedAt)
												? `Snapshot stale (last checked ${formatUtcTime(row.checkedAt)})`
												: 'Snapshot is stale'}
										>
											Stale
										</Badge>
									{/if}
								</span>
							</div>
							{#if row.os}
								<div title={row.os} class="truncate text-[11px] text-muted-foreground/90">{row.os}</div>
							{/if}
							{#if row.jumpHostName || row.rebootRequired === true || (typeof row.pendingUpdates === 'number' && row.pendingUpdates > 0)}
								{@const pending = typeof row.pendingUpdates === 'number' ? row.pendingUpdates : 0}
								{@const security = typeof row.securityUpdates === 'number' ? row.securityUpdates : 0}
								<div class="flex flex-wrap items-center gap-1 pt-0.5">
									{#if row.jumpHostName}
										<span
											data-testid="fleet-jump-host-badge"
											title={`Via jump host: ${row.jumpHostName}`}
											class="inline-flex max-w-[10rem] items-center truncate rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium leading-none text-muted-foreground"
										>
											via {row.jumpHostName}
										</span>
									{/if}
									{#if row.rebootRequired === true}
										<span
											data-testid="fleet-reboot-badge"
											title="Reboot required"
											class="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-amber-800 dark:border-amber-400/40 dark:bg-amber-500/20 dark:text-amber-200"
										>
											Reboot
										</span>
									{/if}
									{#if pending > 0}
										{@const label = pending === 1 ? '1 update' : `${pending} updates`}
										{@const updateTitle = security > 0 ? `${label} (${security} security)` : `${pending} pending updates`}
										<span
											data-testid="fleet-updates-badge"
											title={updateTitle}
											class={security > 0
												? 'inline-flex items-center rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium leading-none tabular-nums text-amber-800 dark:border-amber-400/35 dark:bg-amber-500/15 dark:text-amber-200'
												: 'inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium leading-none tabular-nums text-muted-foreground'}
										>
											{label}
										</span>
									{/if}
								</div>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-2.5 align-middle 2xl:table-cell">
						<span class="text-xs text-muted-foreground" aria-label="Connectivity: {formatConnectivity(row.status)}">
							{formatConnectivity(row.status)}
						</span>
					</td>
					<td class="px-4 py-2.5 align-middle whitespace-nowrap">
						<StatusIndicators kind="health" value={row.health} />
					</td>
					<td class="px-4 py-2.5 pr-6 align-middle whitespace-nowrap">
						<HeartbeatStrip heartbeats={row.heartbeats} uptimePercent={row.uptimePercent} />
					</td>
					<td class="px-4 py-2.5 align-middle">
						<div class="grid max-w-[13.5rem] grid-cols-2 gap-x-2.5 gap-y-0.5 text-[11px] tabular-nums text-muted-foreground">
							{#each metrics as m}
								<span class="truncate whitespace-nowrap" data-metric-status={m.status} aria-label={m.aria}>
									{m.text}
								</span>
							{/each}
							<span class="truncate whitespace-nowrap" aria-label={latency ? `Latency: ${latency}` : 'Latency: unavailable'} title="Collection latency">
								{latency ?? '— Latency'}
							</span>
							<span class="inline-flex items-center gap-1 truncate whitespace-nowrap" data-testid="fleet-power-reading" aria-label={powerText ? `Power: ${powerText}` : 'Power: unavailable'}>
								{#if powerText}
									<span>{powerText}</span>
									{#if powerBadge}
										<span
											data-testid="fleet-power-source-badge"
											title={powerBadge.title}
											class={powerBadge.estimated
												? 'inline-flex items-center rounded border border-amber-500/35 bg-amber-500/10 px-1 py-px text-[9px] font-medium leading-none text-amber-800 dark:border-amber-400/35 dark:bg-amber-500/15 dark:text-amber-200'
												: 'inline-flex items-center rounded bg-muted px-1 py-px text-[9px] font-medium leading-none text-foreground/80'}
										>
											{powerBadge.label}
										</span>
									{/if}
								{:else}
									<span>—</span>
								{/if}
							</span>
							{#if row.tempMaxC != null || row.tempCpuC != null}
								{@const tempValue = row.tempMaxC ?? row.tempCpuC ?? 0}
								{@const formattedTemp = `${Math.round(tempValue * 10) / 10}°C`}
								<span
									class={`truncate whitespace-nowrap ${
										tempValue >= 85
											? 'font-medium text-destructive'
											: tempValue >= 70
												? 'font-medium text-amber-600 dark:text-amber-400'
												: 'text-muted-foreground'
									}`}
									data-testid="fleet-temp-reading"
									aria-label={`Temperature: ${formattedTemp}`}
									title="Temperature (CPU / max sensor)"
								>
									{formattedTemp} Temp
								</span>
							{/if}
						</div>
					</td>
					<td class="hidden min-w-[11rem] max-w-[16rem] px-4 py-2.5 align-middle text-xs text-muted-foreground xl:table-cell 2xl:max-w-[20rem]">
						{#if row.groups.length === 0 && row.tags.length === 0}
							<span class="text-muted-foreground">—</span>
						{:else}
							<div class="flex flex-col gap-1" data-testid="fleet-row-groups-tags">
								{#if row.groups.length > 0}
									<div class="flex min-w-0 items-center gap-1" data-testid="fleet-row-groups">
										{#each row.groups.slice(0, 2) as group (group.id)}
											<span
												class="inline-flex min-w-0 max-w-[11rem] items-center truncate whitespace-nowrap rounded bg-muted px-1.5 py-0.5 text-[11px] font-medium text-foreground/85 2xl:max-w-[14rem]"
												title={group.name}
											>
												{group.name}
											</span>
										{/each}
										{#if row.groups.length > 2}
											<span
												class="shrink-0 whitespace-nowrap rounded bg-muted/70 px-1.5 py-0.5 text-[11px] text-muted-foreground"
												title={row.groups.slice(2).map((g) => g.name).join(', ')}
											>
												+{row.groups.length - 2}
											</span>
										{/if}
									</div>
								{/if}
								{#if row.tags.length > 0}
									<div class="flex flex-wrap items-center gap-1" data-testid="fleet-row-tags">
										{#each row.tags.slice(0, 4) as tag (tag.id)}
											<span
												class="inline-flex max-w-[8rem] items-center truncate whitespace-nowrap rounded border border-border bg-background/60 px-1.5 py-0.5 text-[11px] text-muted-foreground"
												title={`#${tag.name}`}
											>
												#{tag.name}
											</span>
										{/each}
										{#if row.tags.length > 4}
											<span
												class="shrink-0 whitespace-nowrap rounded border border-border/70 bg-background/40 px-1.5 py-0.5 text-[11px] text-muted-foreground"
												title={row.tags.slice(4).map((t) => `#${t.name}`).join(', ')}
											>
												+{row.tags.length - 4}
											</span>
										{/if}
									</div>
								{/if}
							</div>
						{/if}
					</td>
					<td class="hidden w-px px-4 py-2.5 align-middle text-xs text-muted-foreground whitespace-nowrap lg:table-cell">
						<div class="inline-flex items-center gap-1.5">
							<time datetime={row.checkedAt ?? undefined} title={formatUtcTime(row.checkedAt) ?? ''}>
								{formatRelativeTime(row.checkedAt, now) ?? '—'}
							</time>
							{#if row.freshness === 'stale'}
								<Badge
									variant="outline"
									data-testid="fleet-stale-badge"
									class="border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300"
									title={formatUtcTime(row.checkedAt)
										? `Snapshot stale (last checked ${formatUtcTime(row.checkedAt)})`
										: 'Snapshot is stale'}
								>
									Stale
								</Badge>
							{/if}
						</div>
					</td>
					{#if hasRowActions}
						<td class="w-px px-4 py-2.5 text-right align-middle whitespace-nowrap">
							<div class="inline-flex items-center justify-end gap-1">
								{#if canConnect}
									<a
										href={`/servers/${row.id}/terminal`}
										title="Terminal"
										aria-label="Terminal"
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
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
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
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
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										<FolderOpen class="size-3.5" aria-hidden="true" />
										<span class="sr-only">Files</span>
									</a>
								{/if}
								{#if canUpdate && onToggleVisibility}
									<button
										type="button"
										onclick={() => onToggleVisibility(row)}
										title={row.hiddenFromFleet ? 'Unhide' : 'Hide from fleet'}
										aria-label={row.hiddenFromFleet ? 'Unhide' : 'Hide from fleet'}
										data-testid={`fleet-toggle-visibility-${row.id}`}
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										{#if row.hiddenFromFleet}
											<Eye class="size-3.5" aria-hidden="true" />
											<span class="sr-only">Unhide</span>
										{:else}
											<EyeOff class="size-3.5" aria-hidden="true" />
											<span class="sr-only">Hide from fleet</span>
										{/if}
									</button>
								{/if}
								{#if canManageAlerts && onSnoozeClick}
									<button
										type="button"
										onclick={() => onSnoozeClick(row, isDirectSnooze)}
										title={isDirectSnooze ? 'Unsnooze' : 'Snooze alerts'}
										aria-label={isDirectSnooze ? 'Unsnooze' : 'Snooze alerts'}
										data-testid={`fleet-snooze-action-${row.id}`}
										class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-background/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
									>
										{#if isDirectSnooze}
											<Bell class="size-3.5" aria-hidden="true" />
											<span class="sr-only">Unsnooze</span>
										{:else}
											<BellOff class="size-3.5" aria-hidden="true" />
											<span class="sr-only">Snooze alerts</span>
										{/if}
									</button>
								{/if}
							</div>
						</td>
					{/if}
				</tr>
			{/each}
		</tbody>
	</table>
</div>
