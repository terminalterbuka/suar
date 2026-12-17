<script lang="ts">
	import { Maximize2, Pin } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import {
		buildLineSegments,
		clampValue,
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
		segmentsToAreaPaths,
		segmentsToLinePath,
		sortTelemetryPoints,
		TELEMETRY_STATUS_LABELS,
		type MetricSummaryStats,
		type TelemetryAlertMarker,
		type TelemetryPoint
	} from '$lib/monitoring/telemetry';

	type BreakdownKey = 'user' | 'system' | 'iowait' | 'irq' | 'other';

	interface BreakdownSeriesMeta {
		key: BreakdownKey;
		label: string;
		badgeClass: string;
		areaClass: string;
		strokeClass: string;
		dotClass: string;
		getValue: (p: TelemetryPoint) => number | null | undefined;
	}

	const BREAKDOWN_SERIES: BreakdownSeriesMeta[] = [
		{
			key: 'user',
			label: 'User',
			badgeClass: 'bg-sky-500',
			areaClass: 'fill-sky-500/65',
			strokeClass: 'stroke-sky-600 dark:stroke-sky-400',
			dotClass: 'fill-sky-600 dark:fill-sky-400',
			getValue: (p) => p.cpuUserPctAvg
		},
		{
			key: 'system',
			label: 'System',
			badgeClass: 'bg-violet-500',
			areaClass: 'fill-violet-500/65',
			strokeClass: 'stroke-violet-600 dark:stroke-violet-400',
			dotClass: 'fill-violet-600 dark:fill-violet-400',
			getValue: (p) => p.cpuSystemPctAvg
		},
		{
			key: 'iowait',
			label: 'Iowait',
			badgeClass: 'bg-orange-500 dark:bg-amber-500',
			areaClass: 'fill-orange-500/60 dark:fill-amber-500/65',
			strokeClass: 'stroke-orange-600 dark:stroke-amber-400',
			dotClass: 'fill-orange-600 dark:fill-amber-400',
			getValue: (p) => p.cpuIowaitPctAvg
		},
		{
			key: 'irq',
			label: 'IRQ',
			badgeClass: 'bg-emerald-500',
			areaClass: 'fill-emerald-500/65',
			strokeClass: 'stroke-emerald-600 dark:stroke-emerald-400',
			dotClass: 'fill-emerald-600 dark:fill-emerald-400',
			getValue: (p) => p.cpuIrqPctAvg
		},
		{
			key: 'other',
			label: 'Other',
			badgeClass: 'bg-slate-500',
			areaClass: 'fill-slate-500/65',
			strokeClass: 'stroke-slate-600 dark:stroke-slate-400',
			dotClass: 'fill-slate-600 dark:fill-slate-400',
			getValue: (p) => p.cpuOtherPctAvg
		}
	];

	let {
		points,
		stats,
		alerts,
		from,
		to,
		onExpand = undefined,
		expanded = false,
		pinned = false,
		onTogglePin = undefined,
		hiddenSeries = undefined
	}: {
		points: TelemetryPoint[];
		stats: MetricSummaryStats;
		alerts: TelemetryAlertMarker[];
		from: string;
		to: string;
		onExpand?: () => void;
		expanded?: boolean;
		pinned?: boolean;
		onTogglePin?: () => void;
		hiddenSeries?: ReadonlySet<string>;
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

	const uid = $props.id();

	let svgEl = $state<SVGSVGElement | null>(null);
	let activeIndex = $state<number | null>(null);

	const sortedPoints = $derived(sortTelemetryPoints(points));
	const timeBounds = $derived(computeTimeBounds(sortedPoints, from, to));
	const yAxis = $derived(computeYAxis([0, 100], 0, 100));

	const hasBreakdown = $derived(
		sortedPoints.some(
			(p) =>
				p.status !== 'offline' &&
				p.status !== 'unknown' &&
				BREAKDOWN_SERIES.some((s) => {
					const val = s.getValue(p);
					return typeof val === 'number' && Number.isFinite(val);
				})
		)
	);

	const visibleBreakdownSeries = $derived(
		BREAKDOWN_SERIES.filter((s) => !hiddenSeries?.has(s.key))
	);
	const showFallbackAvg = $derived(!hiddenSeries?.has('avg'));
	const showFallbackMax = $derived(!hiddenSeries?.has('max'));

	function yForValue(val: number): number {
		const ratio = clampValue((val - yAxis.min) / (yAxis.max - yAxis.min), 0, 1);
		return PLOT_BOTTOM - ratio * PLOT_HEIGHT;
	}

	function finiteOrNull(value: number | null | undefined): number | null {
		return typeof value === 'number' && Number.isFinite(value) ? value : null;
	}

	interface MappedCpuPoint {
		raw: TelemetryPoint;
		tMs: number | null;
		x: number;
		isGap: boolean;
		avg: number | null;
		max: number | null;
		avgY: number | null;
		maxY: number | null;
		components: Record<BreakdownKey, number | null>;
		stackedY: Record<BreakdownKey, { y0: number; y1: number } | null>;
		totalCpu: number | null;
	}

	const mappedPoints = $derived.by((): MappedCpuPoint[] => {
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

			const isOffline = raw.status === 'offline' || raw.status === 'unknown';
			const rawAvg = finiteOrNull(raw.cpuPercentAvg);
			const rawMax = finiteOrNull(raw.cpuPercentMax);

			const components: Record<BreakdownKey, number | null> = {
				user: isOffline ? null : finiteOrNull(raw.cpuUserPctAvg),
				system: isOffline ? null : finiteOrNull(raw.cpuSystemPctAvg),
				iowait: isOffline ? null : finiteOrNull(raw.cpuIowaitPctAvg),
				irq: isOffline ? null : finiteOrNull(raw.cpuIrqPctAvg),
				other: isOffline ? null : finiteOrNull(raw.cpuOtherPctAvg)
			};

			const hasAnyComponent = Object.values(components).some((v) => v !== null);
			const isGap = hasBreakdown
				? isOffline || (!hasAnyComponent && rawAvg === null)
				: isOffline || rawAvg === null;

			const stackedY: Record<BreakdownKey, { y0: number; y1: number } | null> = {
				user: null,
				system: null,
				iowait: null,
				irq: null,
				other: null
			};

			let cum = 0;
			if (!isGap && hasBreakdown) {
				for (const s of visibleBreakdownSeries) {
					const val = Math.max(0, components[s.key] ?? 0);
					const nextCum = clampValue(cum + val, 0, 100);
					stackedY[s.key] = {
						y0: yForValue(clampValue(cum, 0, 100)),
						y1: yForValue(nextCum)
					};
					cum = nextCum;
				}
			}

			const avg = isGap ? null : rawAvg;
			const max = isGap || rawMax === null ? null : rawMax;
			const totalCpu = isGap
				? null
				: rawAvg !== null
					? rawAvg
					: hasAnyComponent
						? Object.values(components).reduce<number>((sum, v) => sum + (v ?? 0), 0)
						: null;

			return {
				raw,
				tMs,
				x,
				isGap,
				avg,
				max,
				avgY: avg !== null ? yForValue(avg) : null,
				maxY: max !== null ? yForValue(max) : null,
				components,
				stackedY,
				totalCpu
			};
		});
	});

	interface StackedPolygon {
		key: BreakdownKey;
		areaClass: string;
		strokeClass: string;
		areaPaths: string[];
		topPaths: string[];
	}

	const stackedPolygons = $derived.by((): StackedPolygon[] => {
		if (!hasBreakdown) return [];
		const segments: MappedCpuPoint[][] = [];
		let current: MappedCpuPoint[] = [];
		for (const pt of mappedPoints) {
			if (pt.isGap) {
				if (current.length > 0) {
					segments.push(current);
					current = [];
				}
			} else {
				current.push(pt);
			}
		}
		if (current.length > 0) segments.push(current);

		return visibleBreakdownSeries.map((series) => {
			const areaPaths: string[] = [];
			const topPaths: string[] = [];
			for (const seg of segments) {
				if (seg.length < 2) continue;
				const topPts = seg.map((pt) => ({
					x: pt.x,
					y: pt.stackedY[series.key]?.y1 ?? PLOT_BOTTOM
				}));
				const botPts = [...seg]
					.reverse()
					.map((pt) => ({
						x: pt.x,
						y: pt.stackedY[series.key]?.y0 ?? PLOT_BOTTOM
					}));

				const topCmds = topPts
					.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(2)} ${p.y.toFixed(2)}`)
					.join(' ');
				const botCmds = botPts
					.map((p) => `L ${p.x.toFixed(2)} ${p.y.toFixed(2)}`)
					.join(' ');
				areaPaths.push(`${topCmds} ${botCmds} Z`);
				topPaths.push(topCmds);
			}
			return {
				key: series.key,
				areaClass: series.areaClass,
				strokeClass: series.strokeClass,
				areaPaths,
				topPaths
			};
		});
	});

	const breakdownSinglePoints = $derived.by(() => {
		if (!hasBreakdown) return [];
		const singles: MappedCpuPoint[] = [];
		for (let i = 0; i < mappedPoints.length; i++) {
			const pt = mappedPoints[i];
			if (pt.isGap) continue;
			const prevGap = i === 0 || mappedPoints[i - 1].isGap;
			const nextGap = i === mappedPoints.length - 1 || mappedPoints[i + 1].isGap;
			if (prevGap && nextGap && pt.totalCpu !== null) {
				singles.push(pt);
			}
		}
		return singles;
	});

	// Fallback classic avg/max line paths when no breakdown data exists
	const fallbackAvgSegments = $derived(
		!hasBreakdown && showFallbackAvg
			? buildLineSegments(mappedPoints, (pt) => pt.avgY, (pt) => pt.x)
			: []
	);
	const fallbackAvgLinePath = $derived(segmentsToLinePath(fallbackAvgSegments));
	const fallbackAvgAreaPaths = $derived(segmentsToAreaPaths(fallbackAvgSegments, PLOT_BOTTOM));
	const fallbackSinglePoints = $derived(
		fallbackAvgSegments.filter((seg) => seg.length === 1).map((seg) => seg[0])
	);
	const hasDistinctPeak = $derived(
		mappedPoints.some(
			(pt) => pt.avg !== null && pt.max !== null && Math.abs(pt.max - pt.avg) > 1e-6
		)
	);
	const fallbackPeakSegments = $derived(
		!hasBreakdown && showFallbackMax && hasDistinctPeak
			? buildLineSegments(mappedPoints, (pt) => pt.maxY, (pt) => pt.x)
			: []
	);
	const fallbackPeakLinePath = $derived(segmentsToLinePath(fallbackPeakSegments));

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

<article class="rounded-lg border border-border bg-card p-4" data-testid="cpu-breakdown-chart">
	<div class="mb-1.5 flex items-center justify-between gap-2">
		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<span class="size-2 shrink-0 rounded-full bg-sky-500" aria-hidden="true"></span>
			<h3 class="text-sm font-medium text-foreground">CPU Usage</h3>
		</div>

		{#if !expanded && (onTogglePin || onExpand)}
			<div class="flex shrink-0 items-center gap-1.5">
				{#if onTogglePin}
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
						aria-label={pinned ? 'Unpin CPU Usage chart' : 'Pin CPU Usage chart'}
						title={pinned ? 'Unpin CPU Usage chart' : 'Pin CPU Usage chart'}
					>
						<Pin class="size-3.5" aria-hidden="true" />
					</Button>
				{/if}
				{#if onExpand}
					<Button
						type="button"
						variant="ghost"
						size="icon-sm"
						class="size-7 shrink-0 text-muted-foreground hover:text-foreground"
						onclick={onExpand}
						aria-label="Expand CPU Usage chart"
						title="Expand CPU Usage chart"
					>
						<Maximize2 class="size-3.5" aria-hidden="true" />
					</Button>
				{/if}
			</div>
		{/if}
	</div>

	<dl class="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums">
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Now</dt>
			<dd class="font-medium text-foreground">
				{formatMetricValue(stats.latest, '%', 1)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Avg</dt>
			<dd class="font-medium text-foreground">
				{formatMetricValue(stats.avg, '%', 1)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Max</dt>
			<dd class="font-medium text-foreground">
				{formatMetricValue(stats.max, '%', 1)}
			</dd>
		</div>
	</dl>

	{#if hasBreakdown}
		<div class="mb-2 flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground" data-testid="cpu-breakdown-legend">
			{#each BREAKDOWN_SERIES as series (series.key)}
				{@const hidden = hiddenSeries?.has(series.key)}
				<span class={`inline-flex items-center gap-1 ${hidden ? 'line-through opacity-50' : ''}`}>
					<span class={`size-2 rounded-full ${series.badgeClass}`} aria-hidden="true"></span>
					<span>{series.label}</span>
				</span>
			{/each}
		</div>
	{/if}

	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
	<div
		class="relative rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
		tabindex="0"
		role="region"
		aria-label="CPU Usage trend chart. Use left and right arrow keys to inspect samples."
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
			class="block h-auto w-full select-none text-sky-600 dark:text-sky-400"
			role="img"
			aria-label="CPU Usage telemetry trend"
			data-mode={hasBreakdown ? 'breakdown' : 'fallback'}
		>
			<defs>
				<linearGradient id={`cpu-area-grad-${uid}`} x1="0" y1="0" x2="0" y2="1">
					<stop offset="0%" stop-color="currentColor" stop-opacity="0.22" />
					<stop offset="100%" stop-color="currentColor" stop-opacity="0.02" />
				</linearGradient>
			</defs>

			<!-- Horizontal gridlines + Y-axis labels -->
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
					{formatAxisTick(tick, '%', 1)}
				</text>
			{/each}

			<!-- X-axis time ticks -->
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

			<!-- Alert markers -->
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

			{#if hasBreakdown}
				{#each stackedPolygons as poly (poly.key)}
					{#each poly.areaPaths as d, i (i)}
						<path
							{d}
							class={poly.areaClass}
							data-series={poly.key}
							data-stack-area={poly.key}
						/>
					{/each}
					{#each poly.topPaths as d, i (i)}
						<path
							{d}
							fill="none"
							class={poly.strokeClass}
							stroke-width="1.25"
							stroke-linejoin="round"
						/>
					{/each}
				{/each}

				{#each breakdownSinglePoints as pt, i (i)}
					{#if pt.totalCpu !== null}
						<circle
							cx={pt.x}
							cy={yForValue(clampValue(pt.totalCpu, 0, 100))}
							r="3.5"
							class="fill-sky-600 stroke-card dark:fill-sky-400"
							stroke-width="1.5"
							data-single-point="true"
						/>
					{/if}
				{/each}
			{:else}
				{#each fallbackAvgAreaPaths as areaD, i (i)}
					<path d={areaD} fill={`url(#cpu-area-grad-${uid})`} data-series="avg-area" />
				{/each}

				{#if fallbackPeakLinePath}
					<path
						d={fallbackPeakLinePath}
						fill="none"
						class="stroke-sky-500/60 dark:stroke-sky-300/60"
						stroke-width="1.5"
						stroke-dasharray="4 3"
						stroke-linejoin="round"
						stroke-linecap="round"
						data-series="peak"
					/>
				{/if}

				{#if fallbackAvgLinePath}
					<path
						d={fallbackAvgLinePath}
						fill="none"
						class="stroke-sky-600 dark:stroke-sky-400"
						stroke-width="2"
						stroke-linejoin="round"
						stroke-linecap="round"
						data-series="avg"
					/>
				{/if}

				{#each fallbackSinglePoints as pt, i (i)}
					<circle
						cx={pt.x}
						cy={pt.y}
						r="3.5"
						class="fill-sky-600 stroke-card dark:fill-sky-400"
						stroke-width="1.5"
						data-single-point="true"
					/>
				{/each}
			{/if}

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
				{#if hasBreakdown}
					{#each visibleBreakdownSeries as s (s.key)}
						{@const stackPos = activePoint.stackedY[s.key]}
						{#if stackPos && activePoint.components[s.key] !== null}
							<circle
								cx={activePoint.x}
								cy={stackPos.y1}
								r="3"
								class={`${s.dotClass} stroke-card`}
								stroke-width="1.5"
							/>
						{/if}
					{/each}
				{:else}
					{#if showFallbackMax && activePoint.maxY !== null && hasDistinctPeak}
						<circle
							cx={activePoint.x}
							cy={activePoint.maxY}
							r="3"
							class="fill-card stroke-muted-foreground"
							stroke-width="1.5"
						/>
					{/if}
					{#if showFallbackAvg && activePoint.avgY !== null}
						<circle
							cx={activePoint.x}
							cy={activePoint.avgY}
							r="4.5"
							class="fill-sky-600 stroke-card dark:fill-sky-400"
							stroke-width="2"
						/>
					{/if}
				{/if}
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

				{#if hasBreakdown}
					<dl class="space-y-0.5 tabular-nums">
						<div class="flex items-center justify-between gap-3 font-medium">
							<dt class="text-foreground">CPU %</dt>
							<dd>{formatMetricValue(activePoint.totalCpu, '%', 1)}</dd>
						</div>
						{#each visibleBreakdownSeries as s (s.key)}
							<div class="flex items-center justify-between gap-3">
								<dt class="flex items-center gap-1.5 text-muted-foreground">
									<span class={`size-1.5 rounded-full ${s.badgeClass}`} aria-hidden="true"></span>
									<span>{s.label}</span>
								</dt>
								<dd class="font-medium">
									{formatMetricValue(activePoint.components[s.key], '%', 1)}
								</dd>
							</div>
						{/each}
					</dl>
				{:else}
					<dl class="space-y-0.5 tabular-nums">
						<div class="flex items-center justify-between gap-3">
							<dt class="text-muted-foreground">Avg</dt>
							<dd class="font-medium">{formatMetricValue(activePoint.avg, '%', 1)}</dd>
						</div>
						<div class="flex items-center justify-between gap-3">
							<dt class="text-muted-foreground">Peak</dt>
							<dd class="font-medium">{formatMetricValue(activePoint.max, '%', 1)}</dd>
						</div>
						{#if activePoint.raw.sampleCount > 0}
							<div class="flex items-center justify-between gap-3">
								<dt class="text-muted-foreground">Samples</dt>
								<dd class="text-muted-foreground">{activePoint.raw.sampleCount}</dd>
							</div>
						{/if}
					</dl>
				{/if}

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
</article>
