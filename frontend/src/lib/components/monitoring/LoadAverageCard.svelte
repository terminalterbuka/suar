<script lang="ts">
	import { Maximize2, Pin } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		buildLineSegments,
		clampValue,
		computeSarQAverage,
		computeSarQRows,
		computeTimeBounds,
		computeTooltipAlignment,
		computeXTicks,
		computeYAxis,
		findClosestPointIndex,
		findNearbyAlerts,
		formatAxisTick,
		formatMetricValue,
		formatTelemetryTimestamp,
		mapAlertMarkers,
		nextActiveIndexForKey,
		pointXPosition,
		segmentsToLinePath,
		sortTelemetryPoints,
		TELEMETRY_STATUS_LABELS,
		type MetricSummaryStats,
		type TelemetryAlertMarker,
		type TelemetryPoint
	} from '$lib/monitoring/telemetry';

	type LoadSeriesKey = 'load1' | 'load5' | 'load15';

	interface LoadSeriesMeta {
		key: LoadSeriesKey;
		label: string;
		badgeClass: string;
		strokeClass: string;
		dotClass: string;
		getValue: (p: TelemetryPoint) => number | null | undefined;
	}

	const LOAD_SERIES: LoadSeriesMeta[] = [
		{
			key: 'load1',
			label: '1m',
			badgeClass: 'bg-violet-500',
			strokeClass: 'stroke-violet-600 dark:stroke-violet-400',
			dotClass: 'fill-violet-600 dark:fill-violet-400',
			getValue: (p) => p.load1Avg
		},
		{
			key: 'load5',
			label: '5m',
			badgeClass: 'bg-sky-500',
			strokeClass: 'stroke-sky-600 dark:stroke-sky-400',
			dotClass: 'fill-sky-600 dark:fill-sky-400',
			getValue: (p) => p.load5Avg
		},
		{
			key: 'load15',
			label: '15m',
			badgeClass: 'bg-orange-500 dark:bg-amber-500',
			strokeClass: 'stroke-orange-600 dark:stroke-amber-400',
			dotClass: 'fill-orange-600 dark:fill-amber-400',
			getValue: (p) => p.load15Avg
		}
	];

	let {
		points,
		stats,
		alerts,
		from,
		to,
		cpuCores = null,
		onExpand = undefined,
		expanded = false,
		pinned = false,
		onTogglePin = undefined,
		hiddenSeries = undefined,
		initialMode = 'chart'
	}: {
		points: TelemetryPoint[];
		stats: MetricSummaryStats;
		alerts: TelemetryAlertMarker[];
		from: string;
		to: string;
		cpuCores?: number | null;
		onExpand?: () => void;
		expanded?: boolean;
		pinned?: boolean;
		onTogglePin?: () => void;
		hiddenSeries?: ReadonlySet<string>;
		initialMode?: 'chart' | 'table';
	} = $props();

	const SVG_WIDTH = $derived(pinned && !expanded ? 1200 : 600);
	const PAD_LEFT = 48;
	const PAD_RIGHT = 14;
	const PAD_TOP = 14;
	const PAD_BOTTOM = 26;
	const PLOT_WIDTH = $derived(SVG_WIDTH - PAD_LEFT - PAD_RIGHT);
	const SVG_HEIGHT = $derived(expanded ? 300 : pinned ? 210 : 180);
	const PLOT_HEIGHT = $derived(SVG_HEIGHT - PAD_TOP - PAD_BOTTOM);
	const PLOT_BOTTOM = $derived(PAD_TOP + PLOT_HEIGHT);

	let modeOverride = $state<'chart' | 'table' | null>(null);
	const mode = $derived(modeOverride ?? initialMode);

	let svgEl = $state<SVGSVGElement | null>(null);
	let activeIndex = $state<number | null>(null);

	const validCpuCores = $derived(
		typeof cpuCores === 'number' && Number.isFinite(cpuCores) && cpuCores > 0 ? cpuCores : null
	);

	const sortedPoints = $derived(sortTelemetryPoints(points));
	const timeBounds = $derived(computeTimeBounds(sortedPoints, from, to));
	const visibleSeries = $derived(LOAD_SERIES.filter((s) => !hiddenSeries?.has(s.key)));

	function finiteOrNull(value: number | null | undefined): number | null {
		return typeof value === 'number' && Number.isFinite(value) ? value : null;
	}

	const yAxis = $derived.by(() => {
		const vals: number[] = [];
		if (validCpuCores !== null) {
			vals.push(validCpuCores);
		}
		const activeSeries = visibleSeries.length > 0 ? visibleSeries : LOAD_SERIES;
		for (const p of sortedPoints) {
			if (p.status === 'offline' || p.status === 'unknown') continue;
			for (const s of activeSeries) {
				const v = finiteOrNull(s.getValue(p));
				if (v !== null) vals.push(v);
			}
		}
		return computeYAxis(vals, 0);
	});

	function yForValue(val: number): number {
		const ratio = clampValue((val - yAxis.min) / (yAxis.max - yAxis.min), 0, 1);
		return PLOT_BOTTOM - ratio * PLOT_HEIGHT;
	}

	interface MappedLoadPoint {
		raw: TelemetryPoint;
		tMs: number | null;
		x: number;
		values: Record<LoadSeriesKey, number | null>;
		ys: Record<LoadSeriesKey, number | null>;
		runqSz: number | null;
		blocked: number | null;
	}

	const mappedPoints = $derived.by((): MappedLoadPoint[] => {
		const { fromMs, toMs } = timeBounds;
		return sortedPoints.map((raw, idx) => {
			const { tMs, x } = pointXPosition(
				raw.timestamp,
				idx,
				sortedPoints.length,
				fromMs,
				toMs,
				PAD_LEFT,
				PLOT_WIDTH
			);

			const isGap = raw.status === 'offline' || raw.status === 'unknown';
			const l1 = isGap ? null : finiteOrNull(raw.load1Avg);
			const l5 = isGap ? null : finiteOrNull(raw.load5Avg);
			const l15 = isGap ? null : finiteOrNull(raw.load15Avg);

			return {
				raw,
				tMs,
				x,
				values: { load1: l1, load5: l5, load15: l15 },
				ys: {
					load1: l1 !== null ? yForValue(l1) : null,
					load5: l5 !== null ? yForValue(l5) : null,
					load15: l15 !== null ? yForValue(l15) : null
				},
				runqSz: isGap ? null : finiteOrNull(raw.runqSizeAvg),
				blocked: isGap ? null : finiteOrNull(raw.procsBlockedAvg)
			};
		});
	});

	const seriesPaths = $derived(
		visibleSeries.map((s) => {
			const segments = buildLineSegments(mappedPoints, (pt) => pt.ys[s.key], (pt) => pt.x);
			return {
				...s,
				linePath: segmentsToLinePath(segments),
				singlePoints: segments.filter((seg) => seg.length === 1).map((seg) => seg[0])
			};
		})
	);

	const cpuRefY = $derived(validCpuCores !== null ? yForValue(validCpuCores) : null);

	const mappedAlerts = $derived(
		mapAlertMarkers(alerts, timeBounds.fromMs, timeBounds.toMs, PAD_LEFT, PLOT_WIDTH)
	);
	const xTicks = $derived(computeXTicks(timeBounds.fromMs, timeBounds.toMs, PAD_LEFT, PLOT_WIDTH));
	const activePoint = $derived(
		activeIndex !== null ? (mappedPoints[activeIndex] ?? null) : null
	);
	const nearbyAlerts = $derived.by(() => {
		if (!activePoint) return [];
		return findNearbyAlerts(
			mappedAlerts,
			activePoint.x,
			activePoint.tMs,
			timeBounds.fromMs,
			timeBounds.toMs,
			mappedPoints.length
		);
	});
	const tooltipAlignment = $derived(
		activePoint
			? computeTooltipAlignment(activePoint.x, SVG_WIDTH)
			: { side: 'left' as const, offsetPercent: 0 }
	);

	const sarQRows = $derived(computeSarQRows(sortedPoints));
	const sarQAverages = $derived(computeSarQAverage(sarQRows));

	function formatCountCell(value: number | null): string {
		if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
		return Number.isInteger(value) ? String(value) : value.toFixed(1);
	}

	function handlePointerMove(event: PointerEvent | MouseEvent) {
		activeIndex = findClosestPointIndex(
			mappedPoints,
			event.clientX,
			svgEl,
			SVG_WIDTH,
			PAD_LEFT,
			PAD_RIGHT
		);
	}

	function handlePointerLeave() {
		activeIndex = null;
	}

	function handleKeyDown(event: KeyboardEvent) {
		const next = nextActiveIndexForKey(event.key, activeIndex, mappedPoints.length);
		if (next !== undefined) {
			event.preventDefault();
			activeIndex = next;
		}
	}
</script>

<article class="rounded-lg border border-border bg-card p-4" data-testid="load-average-card">
	<div class="mb-1.5 flex items-center justify-between gap-2">
		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<span class="size-2 shrink-0 rounded-full bg-violet-500" aria-hidden="true"></span>
			<h3 class="text-sm font-medium text-foreground">Load Average</h3>
			{#if validCpuCores !== null}
				<Badge variant="outline" class="font-mono text-[11px] tabular-nums" data-testid="load-vcpu-badge">
					{validCpuCores} vCPU
				</Badge>
			{/if}
		</div>

		<div class="flex shrink-0 items-center gap-1.5">
			<div
				role="group"
				aria-label="Load average view mode"
				class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5"
			>
				<button
					type="button"
					aria-pressed={mode === 'chart'}
					onclick={() => (modeOverride = 'chart')}
					class={`rounded-xs px-2 py-0.5 text-[11px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
						mode === 'chart'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'
					}`}
				>
					Chart
				</button>
				<button
					type="button"
					aria-pressed={mode === 'table'}
					onclick={() => (modeOverride = 'table')}
					class={`rounded-xs px-2 py-0.5 text-[11px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
						mode === 'table'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'
					}`}
				>
					Table (sar -q)
				</button>
			</div>

			{#if onTogglePin && !expanded}
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					class={`size-7 shrink-0 ${
						pinned
							? 'bg-primary/15 text-primary ring-1 ring-primary/30 hover:bg-primary/20 hover:text-primary dark:bg-primary/20 dark:ring-primary/40'
							: 'text-muted-foreground hover:text-foreground'
					}`}
					onclick={onTogglePin}
					aria-pressed={pinned}
					aria-label={pinned ? 'Unpin Load Average chart' : 'Pin Load Average chart'}
					title={pinned ? 'Unpin Load Average chart' : 'Pin Load Average chart'}
				>
					<Pin class="size-3.5" aria-hidden="true" />
				</Button>
			{/if}

			{#if onExpand && !expanded}
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					class="size-7 shrink-0 text-muted-foreground hover:text-foreground"
					onclick={onExpand}
					aria-label="Expand Load Average chart"
					title="Expand Load Average chart"
				>
					<Maximize2 class="size-3.5" aria-hidden="true" />
				</Button>
			{/if}
		</div>
	</div>

	<dl class="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums">
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Now</dt>
			<dd class="font-medium text-foreground">
				{formatMetricValue(stats.latest, '', 2)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Avg</dt>
			<dd class="font-medium text-foreground">
				{formatMetricValue(stats.avg, '', 2)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Max</dt>
			<dd class="font-medium text-foreground">
				{formatMetricValue(stats.max, '', 2)}
			</dd>
		</div>
	</dl>

	{#if mode === 'chart'}
		<div class="mb-2 flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
			{#each LOAD_SERIES as s (s.key)}
				{@const hidden = hiddenSeries?.has(s.key)}
				<span class={`inline-flex items-center gap-1 ${hidden ? 'line-through opacity-50' : ''}`}>
					<span class={`size-2 rounded-full ${s.badgeClass}`} aria-hidden="true"></span>
					<span>{s.label}</span>
				</span>
			{/each}
			{#if validCpuCores !== null}
				<span class="inline-flex items-center gap-1">
					<span class="inline-block h-0 w-3 border-t border-dashed border-muted-foreground" aria-hidden="true"></span>
					<span>{validCpuCores} {validCpuCores === 1 ? 'vCPU' : 'vCPUs'}</span>
				</span>
			{/if}
		</div>

		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
		<div
			class="relative rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
			tabindex="0"
			role="region"
			aria-label="Load Average trend chart. Use left and right arrow keys to inspect samples."
			onpointermove={handlePointerMove}
			onmousemove={handlePointerMove}
			onpointerleave={handlePointerLeave}
			onmouseleave={handlePointerLeave}
			onkeydown={handleKeyDown}
			onblur={handlePointerLeave}
		>
			<svg
				bind:this={svgEl}
				viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}"
				class="block h-auto w-full select-none text-violet-600 dark:text-violet-400"
				role="img"
				aria-label="Load Average telemetry trend"
			>
				{#each yAxis.ticks as tick (tick)}
					{@const y = yForValue(tick)}
					<line
						x1={PAD_LEFT}
						y1={y}
						x2={SVG_WIDTH - PAD_RIGHT}
						y2={y}
						class="stroke-border"
						stroke-width="1"
						stroke-dasharray={tick === yAxis.min ? undefined : '2 3'}
					/>
					<text
						x={PAD_LEFT - 6}
						y={y + 3}
						text-anchor="end"
						class="fill-muted-foreground text-[10px] tabular-nums"
					>
						{formatAxisTick(tick, '', 2)}
					</text>
				{/each}

				{#each xTicks as tick, i (i)}
					<text
						x={tick.x}
						y={SVG_HEIGHT - 6}
						text-anchor={tick.anchor}
						class="fill-muted-foreground text-[10px] tabular-nums"
					>
						{tick.label}
					</text>
				{/each}

				{#if cpuRefY !== null && validCpuCores !== null}
					<line
						x1={PAD_LEFT}
						y1={cpuRefY}
						x2={SVG_WIDTH - PAD_RIGHT}
						y2={cpuRefY}
						class="stroke-muted-foreground/70"
						stroke-width="1.25"
						stroke-dasharray="5 4"
						data-testid="load-vcpu-refline"
					/>
					<text
						x={SVG_WIDTH - PAD_RIGHT - 4}
						y={Math.max(PAD_TOP + 10, cpuRefY - 4)}
						text-anchor="end"
						class="fill-muted-foreground text-[10px] font-medium tabular-nums"
					>
						{validCpuCores} {validCpuCores === 1 ? 'vCPU' : 'vCPUs'}
					</text>
				{/if}

				{#each mappedAlerts as marker (marker.alert.id + '-' + marker.alert.timestamp)}
					{@const isFiring = marker.alert.eventType === 'firing'}
					<g
						data-alert-marker={marker.alert.eventType}
						data-alert-id={marker.alert.id}
					>
						<title>{marker.alert.ruleName} ({marker.alert.eventType})</title>
						<line
							x1={marker.x}
							y1={PAD_TOP}
							x2={marker.x}
							y2={PLOT_BOTTOM}
							class={isFiring
								? 'stroke-destructive'
								: 'stroke-emerald-600 dark:stroke-emerald-400'}
							stroke-width="1.25"
							stroke-dasharray="3 3"
							opacity="0.85"
						/>
						<circle
							cx={marker.x}
							cy={PAD_TOP + 3}
							r="3"
							class={isFiring
								? 'fill-destructive'
								: 'fill-emerald-600 dark:fill-emerald-400'}
						/>
					</g>
				{/each}

				{#each seriesPaths as s (s.key)}
					{#if s.linePath}
						<path
							d={s.linePath}
							fill="none"
							class={s.strokeClass}
							stroke-width={s.key === 'load1' ? '2' : '1.5'}
							stroke-linejoin="round"
							stroke-linecap="round"
							data-series={s.key}
						/>
					{/if}
					{#each s.singlePoints as pt, i (i)}
						<circle
							cx={pt.x}
							cy={pt.y}
							r="3"
							class={`${s.dotClass} stroke-card`}
							stroke-width="1.5"
							data-single-point="true"
						/>
					{/each}
				{/each}

				{#if activePoint}
					<line
						x1={activePoint.x}
						y1={PAD_TOP}
						x2={activePoint.x}
						y2={PLOT_BOTTOM}
						class="stroke-foreground/50"
						stroke-width="1"
						data-testid="chart-crosshair"
					/>
					{#each visibleSeries as s (s.key)}
						{@const y = activePoint.ys[s.key]}
						{#if y !== null}
							<circle
								cx={activePoint.x}
								cy={y}
								r={s.key === 'load1' ? '4' : '3'}
								class={`${s.dotClass} stroke-card`}
								stroke-width="1.5"
							/>
						{/if}
					{/each}
				{/if}
			</svg>

			{#if activePoint}
				<div
					role="status"
					data-testid="chart-tooltip"
					class="pointer-events-none absolute top-2 z-20 min-w-44 max-w-64 rounded-md border border-border bg-popover px-2.5 py-2 text-xs text-popover-foreground shadow-md"
					style={tooltipAlignment.side === 'left'
						? `left: ${tooltipAlignment.offsetPercent.toFixed(1)}%;`
						: `right: ${tooltipAlignment.offsetPercent.toFixed(1)}%;`}
				>
					<div class="mb-1 flex items-center justify-between gap-2 border-b border-border pb-1">
						<span class="font-mono text-[11px] text-muted-foreground">
							{formatTelemetryTimestamp(activePoint.raw.timestamp)}
						</span>
						<span
							class={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
								activePoint.raw.status === 'offline'
									? 'bg-destructive/15 text-destructive'
									: activePoint.raw.status === 'degraded'
										? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
										: activePoint.raw.status === 'online'
											? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
											: 'bg-muted text-muted-foreground'
							}`}
						>
							{TELEMETRY_STATUS_LABELS[activePoint.raw.status]}
						</span>
					</div>
					<dl class="space-y-0.5 tabular-nums">
						{#each visibleSeries as s (s.key)}
							<div class="flex items-center justify-between gap-3">
								<dt class="flex items-center gap-1.5 text-muted-foreground">
									<span class={`size-1.5 rounded-full ${s.badgeClass}`} aria-hidden="true"></span>
									<span>{s.label}</span>
								</dt>
								<dd class="font-medium">{formatMetricValue(activePoint.values[s.key], '', 2)}</dd>
							</div>
						{/each}
						<div class="flex items-center justify-between gap-3 border-t border-border/60 pt-0.5">
							<dt class="text-muted-foreground">runq-sz</dt>
							<dd class="font-medium">{formatCountCell(activePoint.runqSz)}</dd>
						</div>
						<div class="flex items-center justify-between gap-3">
							<dt class="text-muted-foreground">blocked</dt>
							<dd class="font-medium">{formatCountCell(activePoint.blocked)}</dd>
						</div>
					</dl>
					{#if nearbyAlerts.length > 0}
						<ul class="mt-1.5 space-y-1 border-t border-border pt-1.5">
							{#each nearbyAlerts as alert (alert.id + '-' + alert.timestamp)}
								<li class="flex items-start gap-1.5 text-[11px]">
									<span
										class={`mt-1 size-1.5 shrink-0 rounded-full ${
											alert.eventType === 'firing'
												? 'bg-destructive'
												: 'bg-emerald-600 dark:bg-emerald-400'
										}`}
									></span>
									<span class="min-w-0">
										<span class="font-medium text-foreground">{alert.ruleName}</span>
										<span class="text-muted-foreground"> · {alert.eventType}</span>
									</span>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}
		</div>
	{:else}
		<div
			class={`overflow-auto rounded-md border border-border ${expanded ? 'max-h-96' : 'max-h-64'}`}
			data-testid="sarq-table-container"
		>
			<table class="w-full border-collapse font-mono text-xs tabular-nums">
				<thead class="sticky top-0 border-b border-border bg-muted/60 text-[11px] text-muted-foreground backdrop-blur-xs">
					<tr>
						<th scope="col" class="px-2.5 py-1.5 text-left font-medium">Time</th>
						<th scope="col" class="px-2 py-1.5 text-right font-medium">runq-sz</th>
						<th scope="col" class="px-2 py-1.5 text-right font-medium">plist-sz</th>
						<th scope="col" class="px-2 py-1.5 text-right font-medium">ldavg-1</th>
						<th scope="col" class="px-2 py-1.5 text-right font-medium">ldavg-5</th>
						<th scope="col" class="px-2 py-1.5 text-right font-medium">ldavg-15</th>
						<th scope="col" class="px-2 py-1.5 text-right font-medium">blocked</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border/60">
					{#each sarQRows as row, idx (row.timestamp + '-' + idx)}
						<tr class="hover:bg-muted/20">
							<td class="whitespace-nowrap px-2.5 py-1 text-muted-foreground">
								{formatTelemetryTimestamp(row.timestamp)}
							</td>
							<td class="px-2 py-1 text-right">{formatCountCell(row.runqSz)}</td>
							<td class="px-2 py-1 text-right">{formatCountCell(row.plistSz)}</td>
							<td class="px-2 py-1 text-right">{formatMetricValue(row.ldavg1, '', 2)}</td>
							<td class="px-2 py-1 text-right">{formatMetricValue(row.ldavg5, '', 2)}</td>
							<td class="px-2 py-1 text-right">{formatMetricValue(row.ldavg15, '', 2)}</td>
							<td class="px-2 py-1 text-right">{formatCountCell(row.blocked)}</td>
						</tr>
					{/each}
				</tbody>
				<tfoot class="border-t border-border bg-muted/40 font-semibold">
					<tr data-testid="sarq-average-row">
						<th scope="row" class="px-2.5 py-1.5 text-left">Average:</th>
						<td class="px-2 py-1.5 text-right">{formatCountCell(sarQAverages.runqSz)}</td>
						<td class="px-2 py-1.5 text-right">{formatCountCell(sarQAverages.plistSz)}</td>
						<td class="px-2 py-1.5 text-right">{formatMetricValue(sarQAverages.ldavg1, '', 2)}</td>
						<td class="px-2 py-1.5 text-right">{formatMetricValue(sarQAverages.ldavg5, '', 2)}</td>
						<td class="px-2 py-1.5 text-right">{formatMetricValue(sarQAverages.ldavg15, '', 2)}</td>
						<td class="px-2 py-1.5 text-right">{formatCountCell(sarQAverages.blocked)}</td>
					</tr>
				</tfoot>
			</table>
		</div>
	{/if}
</article>
