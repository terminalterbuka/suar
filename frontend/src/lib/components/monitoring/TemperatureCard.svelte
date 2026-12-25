<script lang="ts">
	import { Info, Maximize2, Pin, Thermometer } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import type { MonitoringTemperature, TempSensor } from '$lib/fleet/types';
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
	import { formatLocalTime } from '$lib/utils/datetime';

	let {
		temperature = null,
		cpuStats = null,
		maxStats = null,
		points,
		alerts = [],
		from,
		to,
		onExpand = undefined,
		expanded = false,
		pinned = false,
		onTogglePin = undefined,
		hiddenSeries = undefined,
		initialMode = 'chart'
	}: {
		temperature?: MonitoringTemperature | null;
		cpuStats?: MetricSummaryStats | null;
		maxStats?: MetricSummaryStats | null;
		points: TelemetryPoint[];
		alerts?: TelemetryAlertMarker[];
		from: number | string;
		to: number | string;
		onExpand?: () => void;
		expanded?: boolean;
		pinned?: boolean;
		onTogglePin?: () => void;
		hiddenSeries?: ReadonlySet<string>;
		initialMode?: 'chart' | 'sensors';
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

	let modeOverride = $state<'chart' | 'sensors' | null>(null);
	const mode = $derived(modeOverride ?? initialMode);

	let svgEl = $state<SVGSVGElement | null>(null);
	let activeIndex = $state<number | null>(null);

	function finiteOrNull(value: number | null | undefined): number | null {
		return typeof value === 'number' && Number.isFinite(value) ? value : null;
	}

	function formatTemp(value: number | null | undefined, decimals = 1): string {
		const valid = finiteOrNull(value);
		if (valid === null) return '—';
		return `${valid.toFixed(decimals)}°C`;
	}

	const showCpu = $derived(!hiddenSeries?.has('cpu'));
	const showMax = $derived(!hiddenSeries?.has('max'));

	const sensors = $derived(temperature?.sensors ?? []);

	const critRefC = $derived.by(() => {
		const crits = sensors
			.map((s) => finiteOrNull(s.critC))
			.filter((v): v is number => v !== null && v > 0);
		if (crits.length === 0) return null;
		return Math.min(...crits);
	});

	const sortedPoints = $derived(sortTelemetryPoints(points));
	const fromIso = $derived(
		typeof from === 'number' && Number.isFinite(from) ? new Date(from).toISOString() : String(from)
	);
	const toIso = $derived(
		typeof to === 'number' && Number.isFinite(to) ? new Date(to).toISOString() : String(to)
	);
	const timeBounds = $derived(computeTimeBounds(sortedPoints, fromIso, toIso));

	const hasTempSamples = $derived(
		sortedPoints.some(
			(p) =>
				p.status !== 'offline' &&
				p.status !== 'unknown' &&
				(finiteOrNull(p.tempCpuCAvg) !== null ||
					finiteOrNull(p.tempCpuCMax) !== null ||
					finiteOrNull(p.tempMaxCAvg) !== null ||
					finiteOrNull(p.tempMaxCMax) !== null)
		)
	);

	const cpuNow = $derived(finiteOrNull(temperature?.cpuC) ?? finiteOrNull(cpuStats?.latest));
	const cpuAvg = $derived(finiteOrNull(cpuStats?.avg));
	const maxPeak = $derived(finiteOrNull(maxStats?.max) ?? finiteOrNull(temperature?.maxC));

	const yAxis = $derived.by(() => {
		const vals: number[] = [];
		if (critRefC !== null) {
			vals.push(critRefC);
		}
		for (const p of sortedPoints) {
			if (p.status === 'offline' || p.status === 'unknown') continue;
			const cpu = finiteOrNull(p.tempCpuCAvg) ?? finiteOrNull(p.tempCpuCMax);
			const max = finiteOrNull(p.tempMaxCAvg) ?? finiteOrNull(p.tempMaxCMax);
			if ((showCpu || !showMax) && cpu !== null) vals.push(cpu);
			if ((showMax || !showCpu) && max !== null) vals.push(max);
		}
		const peak = vals.length > 0 ? Math.max(...vals) : 40;
		const targetTop = Math.max(peak + 12, 40);
		const step = Math.max(5, Math.ceil(targetTop / 4 / 5) * 5);
		return computeYAxis(vals, 0, step * 4);
	});

	function yForValue(val: number): number {
		const ratio = clampValue((val - yAxis.min) / (yAxis.max - yAxis.min), 0, 1);
		return PLOT_BOTTOM - ratio * PLOT_HEIGHT;
	}

	interface MappedTempPoint {
		raw: TelemetryPoint;
		tMs: number | null;
		x: number;
		cpu: number | null;
		max: number | null;
		cpuY: number | null;
		maxY: number | null;
	}

	const mappedPoints = $derived.by((): MappedTempPoint[] => {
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
			const cpu = isGap ? null : (finiteOrNull(raw.tempCpuCAvg) ?? finiteOrNull(raw.tempCpuCMax));
			const max = isGap ? null : (finiteOrNull(raw.tempMaxCAvg) ?? finiteOrNull(raw.tempMaxCMax));

			return {
				raw,
				tMs,
				x,
				cpu,
				max,
				cpuY: cpu !== null ? yForValue(cpu) : null,
				maxY: max !== null ? yForValue(max) : null
			};
		});
	});

	const cpuSegments = $derived(
		showCpu ? buildLineSegments(mappedPoints, (pt) => pt.cpuY, (pt) => pt.x) : []
	);
	const cpuLinePath = $derived(segmentsToLinePath(cpuSegments));
	const cpuSinglePoints = $derived(
		cpuSegments.filter((seg) => seg.length === 1).map((seg) => seg[0])
	);

	const maxSegments = $derived(
		showMax ? buildLineSegments(mappedPoints, (pt) => pt.maxY, (pt) => pt.x) : []
	);
	const maxLinePath = $derived(segmentsToLinePath(maxSegments));
	const maxSinglePoints = $derived(
		maxSegments.filter((seg) => seg.length === 1).map((seg) => seg[0])
	);

	const critRefY = $derived(critRefC !== null ? yForValue(critRefC) : null);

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

	type SensorState = 'critical' | 'warning' | 'normal';

	function getSensorState(sensor: TempSensor): SensorState {
		const crit = finiteOrNull(sensor.critC);
		if (crit !== null && sensor.tempC >= crit) {
			return 'critical';
		}
		const max = finiteOrNull(sensor.maxC);
		if (max !== null && sensor.tempC >= max - 5) {
			return 'warning';
		}
		if (crit !== null && sensor.tempC >= crit - 5) {
			return 'warning';
		}
		return 'normal';
	}

	function sensorBadgeClass(state: SensorState): string {
		if (state === 'critical') {
			return 'border-destructive/30 bg-destructive/10 text-destructive';
		}
		if (state === 'warning') {
			return 'border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
		}
		return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
	}

	function sensorStateLabel(state: SensorState): string {
		if (state === 'critical') return 'Critical';
		if (state === 'warning') return 'Warning';
		return 'Normal';
	}

	function sensorTempClass(state: SensorState): string {
		if (state === 'critical') return 'text-destructive dark:text-rose-400';
		if (state === 'warning') return 'text-orange-600 dark:text-amber-400';
		return 'text-foreground';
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

<article class="rounded-lg border border-border bg-card p-4" data-testid="temperature-card">
	<div class="mb-1.5 flex items-center justify-between gap-2">
		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<span class="size-2 shrink-0 rounded-full bg-orange-600 dark:bg-amber-400" aria-hidden="true"></span>
			<h3 class="text-sm font-medium text-foreground">Temperature</h3>
			{#if sensors.length > 0}
				<Badge variant="outline" class="font-mono text-[11px] tabular-nums" data-testid="temp-sensor-count">
					{sensors.length} {sensors.length === 1 ? 'sensor' : 'sensors'}
				</Badge>
			{/if}
		</div>

		<div class="flex shrink-0 items-center gap-1.5">
			<div
				role="group"
				aria-label="Temperature view mode"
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
					aria-pressed={mode === 'sensors'}
					onclick={() => (modeOverride = 'sensors')}
					class={`rounded-xs px-2 py-0.5 text-[11px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
						mode === 'sensors'
							? 'bg-background text-foreground shadow-xs'
							: 'text-muted-foreground hover:text-foreground'
					}`}
				>
					Sensors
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
					aria-label={pinned ? 'Unpin Temperature chart' : 'Pin Temperature chart'}
					title={pinned ? 'Unpin Temperature chart' : 'Pin Temperature chart'}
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
					aria-label="Expand Temperature chart"
					title="Expand Temperature chart"
				>
					<Maximize2 class="size-3.5" aria-hidden="true" />
				</Button>
			{/if}
		</div>
	</div>

	<dl class="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums">
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">CPU Now</dt>
			<dd
				class={`font-medium ${
					cpuNow != null && cpuNow >= 85
						? 'text-destructive'
						: cpuNow != null && cpuNow >= 70
							? 'text-amber-600 dark:text-amber-400'
							: 'text-muted-foreground'
				}`}
				data-testid="temp-stat-cpu-now"
			>
				{formatTemp(cpuNow)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">CPU Avg</dt>
			<dd class="font-medium text-foreground" data-testid="temp-stat-cpu-avg">
				{formatTemp(cpuAvg)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">Max Peak</dt>
			<dd
				class={`font-medium ${
					maxPeak != null && maxPeak >= 85
						? 'text-destructive'
						: maxPeak != null && maxPeak >= 70
							? 'text-amber-600 dark:text-amber-400'
							: 'text-muted-foreground'
				}`}
				data-testid="temp-stat-max-peak"
			>
				{formatTemp(maxPeak)}
			</dd>
		</div>
	</dl>

	{#if mode === 'sensors'}
		<div
			class={`overflow-y-auto rounded-md border border-border bg-muted/15 ${
				expanded ? 'h-[300px]' : pinned ? 'h-[210px]' : 'h-[180px]'
			}`}
			data-testid="temp-sensor-list"
		>
			{#if sensors.length === 0}
				<div class="flex h-full items-center justify-center gap-2 px-3 text-xs text-muted-foreground">
					<Thermometer class="size-3.5 shrink-0" aria-hidden="true" />
					<span>No physical thermal sensors detected.</span>
				</div>
			{:else}
				<ul class="divide-y divide-border/60 text-xs">
					{#each sensors as sensor (sensor.id)}
						{@const state = getSensorState(sensor)}
						{@const maxThresh = finiteOrNull(sensor.maxC)}
						{@const critThresh = finiteOrNull(sensor.critC)}
						<li
							class="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5"
							data-testid={`temp-sensor-${sensor.id}`}
						>
							<div class="flex min-w-0 flex-wrap items-center gap-1.5">
								<span class="truncate font-medium text-foreground">
									{sensor.label || sensor.name}
								</span>
								{#if sensor.name && sensor.name !== sensor.label}
									<span class="truncate font-mono text-[11px] text-muted-foreground">
										{sensor.name}
									</span>
								{/if}
								<Badge
									variant="outline"
									class="px-1.5 py-0 font-mono text-[10px]"
									data-testid={`temp-sensor-source-${sensor.id}`}
								>
									{sensor.source}
								</Badge>
							</div>
							<div class="flex shrink-0 items-center gap-2 tabular-nums">
								{#if maxThresh !== null || critThresh !== null}
									<span class="text-[11px] text-muted-foreground">
										{#if maxThresh !== null}max {maxThresh.toFixed(0)}°C{/if}
										{#if maxThresh !== null && critThresh !== null} · {/if}
										{#if critThresh !== null}crit {critThresh.toFixed(0)}°C{/if}
									</span>
								{/if}
								<span class={`font-mono font-semibold ${sensorTempClass(state)}`}>
									{formatTemp(sensor.tempC)}
								</span>
								<Badge
									variant="outline"
									class={`px-1.5 py-0 text-[10px] ${sensorBadgeClass(state)}`}
									data-testid={`temp-sensor-badge-${sensor.id}`}
								>
									{sensorStateLabel(state)}
								</Badge>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{:else if !hasTempSamples}
		<div
			class="flex items-center gap-2 rounded-md border border-border bg-muted/20 px-3 py-4 text-xs text-muted-foreground"
			data-testid="temperature-empty-state"
		>
			<Info class="size-3.5 shrink-0" aria-hidden="true" />
			<span>Temperature metrics have not been sampled in this time range yet.</span>
		</div>
	{:else}
		<div class="mb-2 flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
			<span class={`inline-flex items-center gap-1 ${!showCpu ? 'line-through opacity-50' : ''}`}>
				<span class="size-2 rounded-full bg-orange-600 dark:bg-amber-400" aria-hidden="true"></span>
				<span>CPU</span>
			</span>
			<span class={`inline-flex items-center gap-1 ${!showMax ? 'line-through opacity-50' : ''}`}>
				<span class="size-2 rounded-full bg-destructive dark:bg-rose-400" aria-hidden="true"></span>
				<span>Max</span>
			</span>
			{#if critRefC !== null}
				<span class="inline-flex items-center gap-1 text-destructive dark:text-rose-400">
					<span
						class="inline-block h-0 w-3 border-t border-dashed border-destructive dark:border-rose-400"
						aria-hidden="true"
					></span>
					<span>Crit {critRefC.toFixed(0)}°C</span>
				</span>
			{/if}
		</div>

		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
		<div
			class="relative rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
			tabindex="0"
			role="region"
			aria-label="Temperature trend chart. Use left and right arrow keys to inspect samples."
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
				class="block h-auto w-full select-none text-orange-600 dark:text-amber-400"
				role="img"
				aria-label="Temperature telemetry trend"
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
						{formatAxisTick(tick, '', 1)}°C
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

				{#if critRefY !== null && critRefC !== null}
					<line
						x1={PAD_LEFT}
						y1={critRefY}
						x2={SVG_WIDTH - PAD_RIGHT}
						y2={critRefY}
						class="stroke-destructive dark:stroke-rose-400"
						stroke-width="1.25"
						stroke-dasharray="5 4"
						opacity="0.85"
						data-testid="temp-crit-refline"
					/>
					<text
						x={SVG_WIDTH - PAD_RIGHT - 4}
						y={Math.max(PAD_TOP + 10, critRefY - 4)}
						text-anchor="end"
						class="fill-destructive dark:fill-rose-400 text-[10px] font-medium tabular-nums"
					>
						Crit {critRefC.toFixed(0)}°C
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

				{#if maxLinePath}
					<path
						d={maxLinePath}
						fill="none"
						class="stroke-destructive dark:stroke-rose-400"
						stroke-width="1.75"
						stroke-linejoin="round"
						stroke-linecap="round"
						data-series="max"
					/>
				{/if}
				{#each maxSinglePoints as pt, i (i)}
					<circle
						cx={pt.x}
						cy={pt.y}
						r="3"
						class="fill-destructive stroke-card dark:fill-rose-400"
						stroke-width="1.5"
						data-single-point="true"
					/>
				{/each}

				{#if cpuLinePath}
					<path
						d={cpuLinePath}
						fill="none"
						class="stroke-orange-600 dark:stroke-amber-400"
						stroke-width="2"
						stroke-linejoin="round"
						stroke-linecap="round"
						data-series="cpu"
					/>
				{/if}
				{#each cpuSinglePoints as pt, i (i)}
					<circle
						cx={pt.x}
						cy={pt.y}
						r="3"
						class="fill-orange-600 stroke-card dark:fill-amber-400"
						stroke-width="1.5"
						data-single-point="true"
					/>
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
					{#if showCpu && activePoint.cpuY !== null}
						<circle
							cx={activePoint.x}
							cy={activePoint.cpuY}
							r="4"
							class="fill-orange-600 stroke-card dark:fill-amber-400"
							stroke-width="1.5"
						/>
					{/if}
					{#if showMax && activePoint.maxY !== null}
						<circle
							cx={activePoint.x}
							cy={activePoint.maxY}
							r="4"
							class="fill-destructive stroke-card dark:fill-rose-400"
							stroke-width="1.5"
						/>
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
							{formatLocalTime(activePoint.raw.timestamp) ??
								formatTelemetryTimestamp(activePoint.raw.timestamp)}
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
						{#if showCpu}
							<div class="flex items-center justify-between gap-3">
								<dt class="flex items-center gap-1.5 text-muted-foreground">
									<span
										class="size-1.5 rounded-full bg-orange-600 dark:bg-amber-400"
										aria-hidden="true"
									></span>
									<span>CPU</span>
								</dt>
								<dd class="font-medium">{formatTemp(activePoint.cpu)}</dd>
							</div>
						{/if}
						{#if showMax}
							<div class="flex items-center justify-between gap-3">
								<dt class="flex items-center gap-1.5 text-muted-foreground">
									<span
										class="size-1.5 rounded-full bg-destructive dark:bg-rose-400"
										aria-hidden="true"
									></span>
									<span>Max</span>
								</dt>
								<dd class="font-medium">{formatTemp(activePoint.max)}</dd>
							</div>
						{/if}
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
	{/if}
</article>
