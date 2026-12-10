<script lang="ts">
	import {
		computeYAxis,
		formatAxisTick,
		formatMetricValue,
		formatTelemetryAxisTime,
		formatTelemetryTimestamp,
		parseTelemetryTimeMs,
		type MetricSummaryStats,
		type TelemetryAlertMarker,
		type TelemetryPoint
	} from '$lib/monitoring/telemetry';

	type AccentColor = 'sky' | 'emerald' | 'amber' | 'violet' | 'cyan';

	let {
		title,
		unit,
		stats,
		points,
		alerts,
		from,
		to,
		getAvg,
		getMax,
		fixedMin = undefined,
		fixedMax = undefined,
		decimals = 1,
		accent = 'sky'
	}: {
		title: string;
		unit: string;
		stats: MetricSummaryStats;
		points: TelemetryPoint[];
		alerts: TelemetryAlertMarker[];
		from: string;
		to: string;
		getAvg: (p: TelemetryPoint) => number | null;
		getMax: (p: TelemetryPoint) => number | null;
		fixedMin?: number;
		fixedMax?: number;
		decimals?: number;
		accent?: AccentColor;
	} = $props();

	const SVG_WIDTH = 600;
	const SVG_HEIGHT = 180;
	const PAD_LEFT = 48;
	const PAD_RIGHT = 14;
	const PAD_TOP = 14;
	const PAD_BOTTOM = 26;
	const PLOT_WIDTH = SVG_WIDTH - PAD_LEFT - PAD_RIGHT;
	const PLOT_HEIGHT = SVG_HEIGHT - PAD_TOP - PAD_BOTTOM;
	const PLOT_BOTTOM = PAD_TOP + PLOT_HEIGHT;

	const ACCENT_MAP: Record<
		AccentColor,
		{ text: string; stroke: string; dot: string; peak: string; badge: string }
	> = {
		sky: {
			text: 'text-sky-600 dark:text-sky-400',
			stroke: 'stroke-sky-600 dark:stroke-sky-400',
			dot: 'fill-sky-600 dark:fill-sky-400',
			peak: 'stroke-sky-500/60 dark:stroke-sky-300/60',
			badge: 'bg-sky-500'
		},
		emerald: {
			text: 'text-emerald-600 dark:text-emerald-400',
			stroke: 'stroke-emerald-600 dark:stroke-emerald-400',
			dot: 'fill-emerald-600 dark:fill-emerald-400',
			peak: 'stroke-emerald-500/60 dark:stroke-emerald-300/60',
			badge: 'bg-emerald-500'
		},
		amber: {
			text: 'text-amber-600 dark:text-amber-400',
			stroke: 'stroke-amber-600 dark:stroke-amber-400',
			dot: 'fill-amber-600 dark:fill-amber-400',
			peak: 'stroke-amber-500/60 dark:stroke-amber-300/60',
			badge: 'bg-amber-500'
		},
		violet: {
			text: 'text-violet-600 dark:text-violet-400',
			stroke: 'stroke-violet-600 dark:stroke-violet-400',
			dot: 'fill-violet-600 dark:fill-violet-400',
			peak: 'stroke-violet-500/60 dark:stroke-violet-300/60',
			badge: 'bg-violet-500'
		},
		cyan: {
			text: 'text-cyan-600 dark:text-cyan-400',
			stroke: 'stroke-cyan-600 dark:stroke-cyan-400',
			dot: 'fill-cyan-600 dark:fill-cyan-400',
			peak: 'stroke-cyan-500/60 dark:stroke-cyan-300/60',
			badge: 'bg-cyan-500'
		}
	};

	const STATUS_LABELS: Record<TelemetryPoint['status'], string> = {
		online: 'Online',
		degraded: 'Degraded',
		offline: 'Offline',
		unknown: 'Unknown'
	};

	const uid = $props.id();
	const accentStyle = $derived(ACCENT_MAP[accent]);

	let svgEl = $state<SVGSVGElement | null>(null);
	let activeIndex = $state<number | null>(null);

	function clamp(val: number, min: number, max: number): number {
		return Math.min(max, Math.max(min, val));
	}

	const sortedPoints = $derived.by(() => {
		return [...points].sort((a, b) => {
			const ta = parseTelemetryTimeMs(a.timestamp);
			const tb = parseTelemetryTimeMs(b.timestamp);
			if (ta === null && tb === null) return 0;
			if (ta === null) return -1;
			if (tb === null) return 1;
			return ta - tb;
		});
	});

	const timeBounds = $derived.by(() => {
		const parsedFrom = parseTelemetryTimeMs(from);
		const parsedTo = parseTelemetryTimeMs(to);
		if (parsedFrom !== null && parsedTo !== null && parsedTo > parsedFrom) {
			return { fromMs: parsedFrom, toMs: parsedTo };
		}
		const times = sortedPoints
			.map((p) => parseTelemetryTimeMs(p.timestamp))
			.filter((t): t is number => t !== null);
		if (times.length >= 2) {
			const minT = Math.min(...times);
			const maxT = Math.max(...times);
			if (maxT > minT) return { fromMs: minT, toMs: maxT };
		}
		if (times.length === 1) {
			return { fromMs: times[0] - 3600_000, toMs: times[0] };
		}
		const now = Date.now();
		return { fromMs: now - 3600_000, toMs: now };
	});

	const yAxis = $derived.by(() => {
		const vals: number[] = [];
		for (const p of sortedPoints) {
			if (p.status === 'offline' || p.status === 'unknown') continue;
			const avgVal = getAvg(p);
			if (typeof avgVal === 'number' && Number.isFinite(avgVal)) {
				vals.push(avgVal);
			}
			const maxVal = getMax(p);
			if (typeof maxVal === 'number' && Number.isFinite(maxVal)) {
				vals.push(maxVal);
			}
		}
		return computeYAxis(vals, fixedMin, fixedMax);
	});

	function yForValue(val: number): number {
		const ratio = clamp((val - yAxis.min) / (yAxis.max - yAxis.min), 0, 1);
		return PLOT_BOTTOM - ratio * PLOT_HEIGHT;
	}

	interface MappedPoint {
		raw: TelemetryPoint;
		tMs: number | null;
		x: number;
		avg: number | null;
		max: number | null;
		avgY: number | null;
		maxY: number | null;
		isGap: boolean;
	}

	const mappedPoints = $derived.by((): MappedPoint[] => {
		const { fromMs, toMs } = timeBounds;
		const span = toMs - fromMs;
		return sortedPoints.map((raw, idx) => {
			const tMs = parseTelemetryTimeMs(raw.timestamp);
			const ratio =
				tMs !== null && span > 0
					? clamp((tMs - fromMs) / span, 0, 1)
					: sortedPoints.length > 1
						? idx / (sortedPoints.length - 1)
						: 0.5;
			const x = PAD_LEFT + ratio * PLOT_WIDTH;

			const rawAvg = getAvg(raw);
			const rawMax = getMax(raw);
			const isGap =
				rawAvg === null ||
				!Number.isFinite(rawAvg) ||
				raw.status === 'offline' ||
				raw.status === 'unknown';

			const avg = isGap ? null : rawAvg;
			const max = isGap || rawMax === null || !Number.isFinite(rawMax) ? null : rawMax;

			return {
				raw,
				tMs,
				x,
				avg,
				max,
				avgY: avg !== null ? yForValue(avg) : null,
				maxY: max !== null ? yForValue(max) : null,
				isGap
			};
		});
	});

	function buildSegments(
		list: MappedPoint[],
		pickY: (pt: MappedPoint) => number | null
	): Array<Array<{ x: number; y: number }>> {
		const segments: Array<Array<{ x: number; y: number }>> = [];
		let current: Array<{ x: number; y: number }> = [];
		for (const pt of list) {
			const y = pickY(pt);
			if (y === null) {
				if (current.length > 0) {
					segments.push(current);
					current = [];
				}
			} else {
				current.push({ x: pt.x, y });
			}
		}
		if (current.length > 0) segments.push(current);
		return segments;
	}

	function segmentsToLinePath(segments: Array<Array<{ x: number; y: number }>>): string {
		const parts: string[] = [];
		for (const seg of segments) {
			if (seg.length < 2) continue;
			const commands = seg.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`);
			parts.push(commands.join(' '));
		}
		return parts.join(' ');
	}

	function segmentsToAreaPaths(segments: Array<Array<{ x: number; y: number }>>): string[] {
		const areas: string[] = [];
		for (const seg of segments) {
			if (seg.length < 2) continue;
			const first = seg[0];
			const last = seg[seg.length - 1];
			const line = seg.map((pt) => `L ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`).join(' ');
			areas.push(
				`M ${first.x.toFixed(2)} ${PLOT_BOTTOM.toFixed(2)} ${line} L ${last.x.toFixed(2)} ${PLOT_BOTTOM.toFixed(2)} Z`
			);
		}
		return areas;
	}

	const avgSegments = $derived(buildSegments(mappedPoints, (pt) => pt.avgY));
	const avgLinePath = $derived(segmentsToLinePath(avgSegments));
	const avgAreaPaths = $derived(segmentsToAreaPaths(avgSegments));
	const avgSinglePoints = $derived(
		avgSegments.filter((seg) => seg.length === 1).map((seg) => seg[0])
	);

	const hasDistinctPeak = $derived(
		mappedPoints.some(
			(pt) => pt.avg !== null && pt.max !== null && Math.abs(pt.max - pt.avg) > 1e-6
		)
	);
	const peakSegments = $derived(
		hasDistinctPeak ? buildSegments(mappedPoints, (pt) => pt.maxY) : []
	);
	const peakLinePath = $derived(segmentsToLinePath(peakSegments));

	interface MappedAlert {
		alert: TelemetryAlertMarker;
		ms: number;
		x: number;
	}

	const mappedAlerts = $derived.by((): MappedAlert[] => {
		const { fromMs, toMs } = timeBounds;
		const span = toMs - fromMs;
		if (span <= 0) return [];
		const out: MappedAlert[] = [];
		for (const alert of alerts) {
			const ms = parseTelemetryTimeMs(alert.timestamp);
			if (ms === null || ms < fromMs || ms > toMs) continue;
			const x = PAD_LEFT + ((ms - fromMs) / span) * PLOT_WIDTH;
			out.push({ alert, ms, x });
		}
		return out;
	});

	const xTicks = $derived.by(() => {
		const { fromMs, toMs } = timeBounds;
		const span = toMs - fromMs;
		return [0, 0.5, 1].map((ratio) => ({
			x: PAD_LEFT + ratio * PLOT_WIDTH,
			label: formatTelemetryAxisTime(fromMs + ratio * span, span),
			anchor: ratio === 0 ? 'start' : ratio === 1 ? 'end' : 'middle'
		}));
	});

	const activePoint = $derived(
		activeIndex !== null ? (mappedPoints[activeIndex] ?? null) : null
	);

	const nearbyAlerts = $derived.by(() => {
		if (!activePoint) return [];
		const { fromMs, toMs } = timeBounds;
		const span = toMs - fromMs;
		const approxBucketMs = mappedPoints.length > 1 ? span / mappedPoints.length : span / 2;
		const halfWindowMs = Math.max(approxBucketMs * 0.6, 60_000);
		return mappedAlerts
			.filter((item) => {
				if (Math.abs(item.x - activePoint.x) <= 18) return true;
				return activePoint.tMs !== null && Math.abs(item.ms - activePoint.tMs) <= halfWindowMs;
			})
			.map((item) => item.alert);
	});

	const tooltipAlignment = $derived.by(() => {
		if (!activePoint) return { side: 'left' as const, offsetPercent: 0 };
		const ratio = (activePoint.x / SVG_WIDTH) * 100;
		if (activePoint.x > SVG_WIDTH * 0.58) {
			return { side: 'right' as const, offsetPercent: Math.max(2, 100 - ratio) };
		}
		return { side: 'left' as const, offsetPercent: Math.max(2, ratio) };
	});

	function updateActiveFromClientX(clientX: number) {
		if (mappedPoints.length === 0) return;
		let svgX = clamp(clientX, PAD_LEFT, SVG_WIDTH - PAD_RIGHT);
		if (svgEl) {
			const rect = svgEl.getBoundingClientRect();
			if (rect.width > 0) {
				svgX = ((clientX - rect.left) / rect.width) * SVG_WIDTH;
			}
		}

		let closestIdx = 0;
		let closestDist = Infinity;
		for (let i = 0; i < mappedPoints.length; i++) {
			const dist = Math.abs(mappedPoints[i].x - svgX);
			if (dist < closestDist) {
				closestDist = dist;
				closestIdx = i;
			}
		}
		activeIndex = closestIdx;
	}

	function handlePointerMove(event: PointerEvent | MouseEvent) {
		updateActiveFromClientX(event.clientX);
	}

	function handlePointerLeave() {
		activeIndex = null;
	}

	function handleKeyDown(event: KeyboardEvent) {
		if (mappedPoints.length === 0) return;
		switch (event.key) {
			case 'ArrowRight':
				event.preventDefault();
				activeIndex =
					activeIndex === null ? 0 : Math.min(mappedPoints.length - 1, activeIndex + 1);
				break;
			case 'ArrowLeft':
				event.preventDefault();
				activeIndex =
					activeIndex === null ? mappedPoints.length - 1 : Math.max(0, activeIndex - 1);
				break;
			case 'Home':
				event.preventDefault();
				activeIndex = 0;
				break;
			case 'End':
				event.preventDefault();
				activeIndex = mappedPoints.length - 1;
				break;
			case 'Escape':
				activeIndex = null;
				break;
		}
	}
</script>

<article class="rounded-lg border border-border bg-card p-4" data-testid="metric-trend-chart">
	<div class="mb-2 flex flex-wrap items-baseline justify-between gap-2">
		<div class="flex items-center gap-2">
			<span class={`size-2 rounded-full ${accentStyle.badge}`} aria-hidden="true"></span>
			<h3 class="text-sm font-medium text-foreground">{title}</h3>
		</div>

		<dl class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums">
			<div class="flex items-center gap-1">
				<dt class="text-muted-foreground">Latest</dt>
				<dd class="font-medium text-foreground">
					{formatMetricValue(stats.latest, unit, decimals)}
				</dd>
			</div>
			<div class="flex items-center gap-1">
				<dt class="text-muted-foreground">Avg</dt>
				<dd class="font-medium text-foreground">
					{formatMetricValue(stats.avg, unit, decimals)}
				</dd>
			</div>
			<div class="flex items-center gap-1">
				<dt class="text-muted-foreground">Peak</dt>
				<dd class="font-medium text-foreground">
					{formatMetricValue(stats.max, unit, decimals)}
				</dd>
			</div>
		</dl>
	</div>

	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
	<div
		class="relative rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
		tabindex="0"
		role="region"
		aria-label={`${title} trend chart. Use left and right arrow keys to inspect samples.`}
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
			class={`block h-auto w-full select-none ${accentStyle.text}`}
			role="img"
			aria-label={`${title} telemetry trend`}
		>
			<defs>
				<linearGradient id={`area-grad-${uid}`} x1="0" y1="0" x2="0" y2="1">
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
					{formatAxisTick(tick, unit, decimals)}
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

			<!-- Avg area fill -->
			{#each avgAreaPaths as areaD, i (i)}
				<path d={areaD} fill={`url(#area-grad-${uid})`} data-series="avg-area" />
			{/each}

			<!-- Peak dashed series -->
			{#if peakLinePath}
				<path
					d={peakLinePath}
					fill="none"
					class={accentStyle.peak}
					stroke-width="1.5"
					stroke-dasharray="4 3"
					stroke-linejoin="round"
					stroke-linecap="round"
					data-series="peak"
				/>
			{/if}

			<!-- Avg solid series -->
			{#if avgLinePath}
				<path
					d={avgLinePath}
					fill="none"
					class={accentStyle.stroke}
					stroke-width="2"
					stroke-linejoin="round"
					stroke-linecap="round"
					data-series="avg"
				/>
			{/if}

			<!-- Lone single-point samples -->
			{#each avgSinglePoints as pt, i (i)}
				<circle
					cx={pt.x}
					cy={pt.y}
					r="3.5"
					class={`${accentStyle.dot} stroke-card`}
					stroke-width="1.5"
					data-single-point="true"
				/>
			{/each}

			<!-- Interactive crosshair & active sample highlight -->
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
				{#if activePoint.maxY !== null && hasDistinctPeak}
					<circle
						cx={activePoint.x}
						cy={activePoint.maxY}
						r="3"
						class="fill-card stroke-muted-foreground"
						stroke-width="1.5"
					/>
				{/if}
				{#if activePoint.avgY !== null}
					<circle
						cx={activePoint.x}
						cy={activePoint.avgY}
						r="4.5"
						class={`${accentStyle.dot} stroke-card`}
						stroke-width="2"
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
						{STATUS_LABELS[activePoint.raw.status]}
					</span>
				</div>
				<dl class="space-y-0.5 tabular-nums">
					<div class="flex items-center justify-between gap-3">
						<dt class="text-muted-foreground">Avg</dt>
						<dd class="font-medium">{formatMetricValue(activePoint.avg, unit, decimals)}</dd>
					</div>
					<div class="flex items-center justify-between gap-3">
						<dt class="text-muted-foreground">Peak</dt>
						<dd class="font-medium">{formatMetricValue(activePoint.max, unit, decimals)}</dd>
					</div>
					{#if activePoint.raw.sampleCount > 0}
						<div class="flex items-center justify-between gap-3">
							<dt class="text-muted-foreground">Samples</dt>
							<dd class="text-muted-foreground">{activePoint.raw.sampleCount}</dd>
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
</article>
