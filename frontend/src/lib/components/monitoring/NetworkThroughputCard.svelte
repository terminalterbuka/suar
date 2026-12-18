<script lang="ts">
	import { Info, Maximize2, Pin } from '@lucide/svelte';
	import { Badge } from '$lib/components/ui/badge';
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
		formatBytesPerSec,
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

	let {
		points,
		rxStats = undefined,
		txStats = undefined,
		netInterface = null,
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
		rxStats?: MetricSummaryStats;
		txStats?: MetricSummaryStats;
		netInterface?: string | null;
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
	const PAD_LEFT = 62;
	const PAD_RIGHT = 14;
	const PAD_TOP = 14;
	const PAD_BOTTOM = 26;
	const PLOT_WIDTH = $derived(SVG_WIDTH - PAD_LEFT - PAD_RIGHT);
	const SVG_HEIGHT = $derived(expanded ? 300 : pinned ? 210 : 180);
	const PLOT_HEIGHT = $derived(SVG_HEIGHT - PAD_TOP - PAD_BOTTOM);
	const PLOT_BOTTOM = $derived(PAD_TOP + PLOT_HEIGHT);

	let svgEl = $state<SVGSVGElement | null>(null);
	let activeIndex = $state<number | null>(null);

	const showRx = $derived(!hiddenSeries?.has('rx'));
	const showTx = $derived(!hiddenSeries?.has('tx'));

	const sortedPoints = $derived(sortTelemetryPoints(points));
	const timeBounds = $derived(computeTimeBounds(sortedPoints, from, to));

	function finiteOrNull(value: number | null | undefined): number | null {
		return typeof value === 'number' && Number.isFinite(value) ? value : null;
	}

	const hasNetworkSamples = $derived(
		sortedPoints.some(
			(p) =>
				p.status !== 'offline' &&
				p.status !== 'unknown' &&
				(finiteOrNull(p.netRxBpsAvg) !== null || finiteOrNull(p.netTxBpsAvg) !== null)
		)
	);

	function formatCompactErrors(count: number): string {
		if (count >= 1_000_000) {
			return `${(count / 1_000_000).toFixed(count >= 10_000_000 ? 1 : 2).replace(/\.0+$/, '')}M`;
		}
		if (count >= 1_000) {
			return `${(count / 1_000).toFixed(count >= 10_000 ? 1 : 2).replace(/\.0+$/, '')}K`;
		}
		return count.toLocaleString('en-US');
	}

	const totalErrors = $derived.by(() => {
		let sum = 0;
		for (const p of sortedPoints) {
			if (p.status === 'offline' || p.status === 'unknown') continue;
			const rxErr = finiteOrNull(p.netRxErrorsSum) ?? 0;
			const txErr = finiteOrNull(p.netTxErrorsSum) ?? 0;
			sum += Math.max(0, rxErr) + Math.max(0, txErr);
		}
		return sum;
	});

	const yAxis = $derived.by(() => {
		const vals: number[] = [];
		for (const p of sortedPoints) {
			if (p.status === 'offline' || p.status === 'unknown') continue;
			const rx = finiteOrNull(p.netRxBpsAvg);
			const tx = finiteOrNull(p.netTxBpsAvg);
			if ((showRx || !showTx) && rx !== null) vals.push(rx);
			if ((showTx || !showRx) && tx !== null) vals.push(tx);
		}
		return computeYAxis(vals, 0);
	});

	function yForValue(val: number): number {
		const ratio = clampValue((val - yAxis.min) / (yAxis.max - yAxis.min), 0, 1);
		return PLOT_BOTTOM - ratio * PLOT_HEIGHT;
	}

	interface MappedNetPoint {
		raw: TelemetryPoint;
		tMs: number | null;
		x: number;
		rx: number | null;
		tx: number | null;
		rxY: number | null;
		txY: number | null;
		rxErrors: number;
		txErrors: number;
	}

	const mappedPoints = $derived.by((): MappedNetPoint[] => {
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
			const rx = isGap ? null : finiteOrNull(raw.netRxBpsAvg);
			const tx = isGap ? null : finiteOrNull(raw.netTxBpsAvg);

			return {
				raw,
				tMs,
				x,
				rx,
				tx,
				rxY: rx !== null ? yForValue(rx) : null,
				txY: tx !== null ? yForValue(tx) : null,
				rxErrors: isGap ? 0 : Math.max(0, finiteOrNull(raw.netRxErrorsSum) ?? 0),
				txErrors: isGap ? 0 : Math.max(0, finiteOrNull(raw.netTxErrorsSum) ?? 0)
			};
		});
	});

	const rxSegments = $derived(
		showRx ? buildLineSegments(mappedPoints, (pt) => pt.rxY, (pt) => pt.x) : []
	);
	const rxLinePath = $derived(segmentsToLinePath(rxSegments));
	const rxSinglePoints = $derived(
		rxSegments.filter((seg) => seg.length === 1).map((seg) => seg[0])
	);

	const txSegments = $derived(
		showTx ? buildLineSegments(mappedPoints, (pt) => pt.txY, (pt) => pt.x) : []
	);
	const txLinePath = $derived(segmentsToLinePath(txSegments));
	const txSinglePoints = $derived(
		txSegments.filter((seg) => seg.length === 1).map((seg) => seg[0])
	);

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

<article class="rounded-lg border border-border bg-card p-4" data-testid="network-throughput-card">
	<div class="mb-1.5 flex items-center justify-between gap-2">
		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<span class="size-2 shrink-0 rounded-full bg-sky-500" aria-hidden="true"></span>
			<h3 class="text-sm font-medium text-foreground">Network Throughput</h3>
			{#if netInterface}
				<Badge
					variant="outline"
					class="font-mono text-[11px]"
					data-testid="network-iface-badge"
				>
					{netInterface}
				</Badge>
			{/if}
			{#if totalErrors > 0}
				<Badge
					variant="outline"
					class="border-amber-300 bg-amber-100 text-amber-900 tabular-nums dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300"
					data-testid="network-errors-badge"
					title={`${totalErrors.toLocaleString('en-US')} physical interface ${totalErrors === 1 ? 'error' : 'errors'} in selected range`}
				>
					{formatCompactErrors(totalErrors)} {totalErrors === 1 ? 'error' : 'errors'}
				</Badge>
			{/if}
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
						aria-label={pinned ? 'Unpin Network Throughput chart' : 'Pin Network Throughput chart'}
						title={pinned ? 'Unpin Network Throughput chart' : 'Pin Network Throughput chart'}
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
						aria-label="Expand Network Throughput chart"
						title="Expand Network Throughput chart"
					>
						<Maximize2 class="size-3.5" aria-hidden="true" />
					</Button>
				{/if}
			</div>
		{/if}
	</div>

	<dl class="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums">
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">RX Now</dt>
			<dd class="font-medium text-foreground">
				{formatBytesPerSec(rxStats?.latest)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">RX Avg</dt>
			<dd class="font-medium text-foreground">
				{formatBytesPerSec(rxStats?.avg)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">TX Now</dt>
			<dd class="font-medium text-foreground">
				{formatBytesPerSec(txStats?.latest)}
			</dd>
		</div>
		<div class="flex items-center gap-1">
			<dt class="text-muted-foreground">TX Avg</dt>
			<dd class="font-medium text-foreground">
				{formatBytesPerSec(txStats?.avg)}
			</dd>
		</div>
	</dl>

	{#if !hasNetworkSamples}
		<div
			class="flex items-center gap-2 rounded-md border border-border bg-muted/20 px-3 py-4 text-xs text-muted-foreground"
			data-testid="network-empty-state"
		>
			<Info class="size-3.5 shrink-0" aria-hidden="true" />
			<span>Network throughput metrics have not been sampled in this time range yet.</span>
		</div>
	{:else}
		<div class="mb-2 flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
			<span class={`inline-flex items-center gap-1 ${!showRx ? 'line-through opacity-50' : ''}`}>
				<span class="size-2 rounded-full bg-sky-500" aria-hidden="true"></span>
				<span>RX</span>
			</span>
			<span class={`inline-flex items-center gap-1 ${!showTx ? 'line-through opacity-50' : ''}`}>
				<span class="size-2 rounded-full bg-emerald-500" aria-hidden="true"></span>
				<span>TX</span>
			</span>
		</div>

		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
		<div
			class="relative rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
			tabindex="0"
			role="region"
			aria-label="Network Throughput trend chart. Use left and right arrow keys to inspect samples."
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
				aria-label="Network Throughput telemetry trend"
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
						{formatBytesPerSec(tick)}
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

				{#if rxLinePath}
					<path
						d={rxLinePath}
						fill="none"
						class="stroke-sky-600 dark:stroke-sky-400"
						stroke-width="2"
						stroke-linejoin="round"
						stroke-linecap="round"
						data-series="rx"
					/>
				{/if}
				{#each rxSinglePoints as pt, i (i)}
					<circle
						cx={pt.x}
						cy={pt.y}
						r="3"
						class="fill-sky-600 stroke-card dark:fill-sky-400"
						stroke-width="1.5"
						data-single-point="true"
					/>
				{/each}

				{#if txLinePath}
					<path
						d={txLinePath}
						fill="none"
						class="stroke-emerald-600 dark:stroke-emerald-400"
						stroke-width="2"
						stroke-linejoin="round"
						stroke-linecap="round"
						data-series="tx"
					/>
				{/if}
				{#each txSinglePoints as pt, i (i)}
					<circle
						cx={pt.x}
						cy={pt.y}
						r="3"
						class="fill-emerald-600 stroke-card dark:fill-emerald-400"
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
					{#if showRx && activePoint.rxY !== null}
						<circle
							cx={activePoint.x}
							cy={activePoint.rxY}
							r="4"
							class="fill-sky-600 stroke-card dark:fill-sky-400"
							stroke-width="1.5"
						/>
					{/if}
					{#if showTx && activePoint.txY !== null}
						<circle
							cx={activePoint.x}
							cy={activePoint.txY}
							r="4"
							class="fill-emerald-600 stroke-card dark:fill-emerald-400"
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
						{#if showRx}
							<div class="flex items-center justify-between gap-3">
								<dt class="flex items-center gap-1.5 text-muted-foreground">
									<span class="size-1.5 rounded-full bg-sky-500" aria-hidden="true"></span>
									<span>RX</span>
								</dt>
								<dd class="font-medium">{formatBytesPerSec(activePoint.rx)}</dd>
							</div>
						{/if}
						{#if showTx}
							<div class="flex items-center justify-between gap-3">
								<dt class="flex items-center gap-1.5 text-muted-foreground">
									<span class="size-1.5 rounded-full bg-emerald-500" aria-hidden="true"></span>
									<span>TX</span>
								</dt>
								<dd class="font-medium">{formatBytesPerSec(activePoint.tx)}</dd>
							</div>
						{/if}
						{#if activePoint.rxErrors + activePoint.txErrors > 0}
							<div class="flex items-center justify-between gap-3 text-amber-700 dark:text-amber-300">
								<dt>Errors</dt>
								<dd class="font-medium">
									{activePoint.rxErrors} rx / {activePoint.txErrors} tx
								</dd>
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
