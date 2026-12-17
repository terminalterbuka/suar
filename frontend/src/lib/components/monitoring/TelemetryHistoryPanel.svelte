<script lang="ts">
	import { untrack } from 'svelte';
	import { Activity, AlertCircle, Info, Loader2, RefreshCw } from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import ChartExpandModal from '$lib/components/monitoring/ChartExpandModal.svelte';
	import CpuBreakdownChart from '$lib/components/monitoring/CpuBreakdownChart.svelte';
	import LoadAverageCard from '$lib/components/monitoring/LoadAverageCard.svelte';
	import MetricTrendChart from '$lib/components/monitoring/MetricTrendChart.svelte';
	import NetworkThroughputCard from '$lib/components/monitoring/NetworkThroughputCard.svelte';
	import TemperatureCard from '$lib/components/monitoring/TemperatureCard.svelte';
	import type { MonitoringTemperature } from '$lib/fleet/types';
	import {
		fetchServerTelemetryHistory,
		formatMetricValue,
		formatTelemetryTimestamp,
		type TelemetryHistoryResponse,
		type TelemetryRange
	} from '$lib/monitoring/telemetry';

	let {
		serverId,
		refreshSignal = 0,
		embedded = false,
		cpuCores = null,
		temperature = null
	}: {
		serverId: number;
		refreshSignal?: number;
		embedded?: boolean;
		cpuCores?: number | null;
		temperature?: MonitoringTemperature | null;
	} = $props();

	const RANGE_OPTIONS: Array<{ value: TelemetryRange; label: string }> = [
		{ value: '15m', label: '15M' },
		{ value: '30m', label: '30M' },
		{ value: '1h', label: '1H' },
		{ value: '6h', label: '6H' },
		{ value: '24h', label: '24H' },
		{ value: '7d', label: '7D' },
		{ value: '30d', label: '30D' }
	];

	function formatBucketWindow(seconds: number): string {
		if (seconds < 60) return `${seconds}-second`;
		if (seconds < 3600) return `${Math.round(seconds / 60)}-minute`;
		return `${Math.round(seconds / 3600)}-hour`;
	}

	type ExpandableChartKey =
		| 'cpu'
		| 'memory'
		| 'load'
		| 'network'
		| 'disk'
		| 'latency'
		| 'power'
		| 'temperature';

	const INITIAL_HIDDEN_SERIES: Record<ExpandableChartKey, ReadonlySet<string>> = {
		cpu: new Set(),
		memory: new Set(),
		load: new Set(),
		network: new Set(),
		disk: new Set(),
		latency: new Set(),
		power: new Set(),
		temperature: new Set()
	};

	const PINNED_CHARTS_STORAGE_PREFIX = 'suar:telemetry:pinned-charts';
	const DEFAULT_CHART_ORDER: readonly ExpandableChartKey[] = [
		'cpu',
		'memory',
		'load',
		'network',
		'disk',
		'latency',
		'temperature',
		'power'
	];
	const VALID_CHART_KEYS: ReadonlySet<string> = new Set<ExpandableChartKey>(DEFAULT_CHART_ORDER);

	function pinnedStorageKey(id: number): string {
		return `${PINNED_CHARTS_STORAGE_PREFIX}:${id}`;
	}

	function loadPinnedCharts(id: number): ExpandableChartKey[] {
		if (typeof window === 'undefined' || !Number.isFinite(id) || id <= 0) return [];
		try {
			const raw = window.localStorage.getItem(pinnedStorageKey(id));
			if (!raw) return [];
			const parsed = JSON.parse(raw);
			if (!Array.isArray(parsed)) return [];
			const seen = new Set<ExpandableChartKey>();
			const out: ExpandableChartKey[] = [];
			for (const item of parsed) {
				if (typeof item === 'string' && VALID_CHART_KEYS.has(item)) {
					const key = item as ExpandableChartKey;
					if (!seen.has(key)) {
						seen.add(key);
						out.push(key);
					}
				}
			}
			return out;
		} catch {
			return [];
		}
	}

	function savePinnedCharts(id: number, pinned: readonly ExpandableChartKey[]) {
		if (typeof window === 'undefined' || !Number.isFinite(id) || id <= 0) return;
		try {
			window.localStorage.setItem(pinnedStorageKey(id), JSON.stringify(pinned));
		} catch {
			// Ignore storage errors (private browsing / quota).
		}
	}

	let selectedRange = $state<TelemetryRange>('24h');
	let manualReloadTick = $state(0);
	let data = $state<TelemetryHistoryResponse | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let expandedChartKey = $state<ExpandableChartKey | null>(null);
	let pinnedOrder = $state<ExpandableChartKey[]>(loadPinnedCharts(untrack(() => serverId)));
	let hiddenSeriesByChart = $state<Record<ExpandableChartKey, ReadonlySet<string>>>({
		...INITIAL_HIDDEN_SERIES
	});

	const pinnedSet = $derived(new Set(pinnedOrder));

	function isPinned(key: ExpandableChartKey): boolean {
		return pinnedSet.has(key);
	}

	function togglePin(key: ExpandableChartKey) {
		const next = pinnedSet.has(key)
			? pinnedOrder.filter((k) => k !== key)
			: [key, ...pinnedOrder];
		pinnedOrder = next;
		savePinnedCharts(serverId, next);
	}

	function isChartVisible(key: ExpandableChartKey): boolean {
		if (key === 'temperature') return hasTemperatureData;
		if (key === 'power') return Boolean(hasPowerSamples && data?.summary.powerWatts);
		return true;
	}

	const orderedChartKeys = $derived.by(() => {
		const pinnedVisible = pinnedOrder.filter((key) => isChartVisible(key));
		const unpinnedVisible = DEFAULT_CHART_ORDER.filter(
			(key) => !pinnedSet.has(key) && isChartVisible(key)
		);
		return [...pinnedVisible, ...unpinnedVisible];
	});

	let lastServerId: number | null = null;
	let lastRefreshSignal = 0;
	let requestSeq = 0;

	$effect(() => {
		const currentServerId = serverId;
		const currentRange = selectedRange;
		const currentRefreshSignal = refreshSignal;
		void manualReloadTick;

		const serverChanged = lastServerId !== currentServerId;
		if (serverChanged) {
			lastServerId = currentServerId;
			data = null;
			error = null;
			expandedChartKey = null;
			pinnedOrder = loadPinnedCharts(currentServerId);
		}
		const isBackground =
			!serverChanged && currentRefreshSignal > 0 && currentRefreshSignal !== lastRefreshSignal;
		lastRefreshSignal = currentRefreshSignal;

		if (!Number.isFinite(currentServerId) || currentServerId <= 0) {
			loading = false;
			data = null;
			return;
		}

		const seq = ++requestSeq;
		const controller = new AbortController();
		loading = true;
		error = null;

		fetchServerTelemetryHistory(currentServerId, currentRange, fetch, {
			signal: controller.signal,
			background: isBackground
		})
			.then((res) => {
				if (controller.signal.aborted || seq !== requestSeq) return;
				data = res;
				loading = false;
			})
			.catch((err) => {
				if (controller.signal.aborted || seq !== requestSeq) return;
				if (err instanceof ApiError && err.code === 'aborted') return;
				error =
					err instanceof Error && err.message
						? err.message
						: 'Unable to load telemetry history.';
				loading = false;
			});

		return () => {
			controller.abort();
		};
	});

	function selectRange(next: TelemetryRange) {
		if (selectedRange === next) return;
		selectedRange = next;
	}

	function handleReload() {
		manualReloadTick += 1;
	}

	function openExpand(key: ExpandableChartKey) {
		expandedChartKey = key;
	}

	function toggleSeries(chartKey: ExpandableChartKey, seriesKey: string) {
		const current = hiddenSeriesByChart[chartKey];
		const next = new Set(current);
		if (next.has(seriesKey)) {
			next.delete(seriesKey);
		} else {
			next.add(seriesKey);
		}
		hiddenSeriesByChart = {
			...hiddenSeriesByChart,
			[chartKey]: next
		};
	}

	const hasSamples = $derived(
		Boolean(data && data.points.length > 0 && data.summary.totalSamples > 0)
	);
	const effectiveCpuCores = $derived(
		cpuCores ??
			data?.summary.cpuCores ??
			data?.points.find((p) => p.cpuCores != null)?.cpuCores ??
			null
	);
	const effectiveNetInterface = $derived(data?.summary.netInterface ?? null);
	const hasCpuBreakdown = $derived(
		Boolean(
			data &&
				data.points.some(
					(p) =>
						p.status !== 'offline' &&
						p.status !== 'unknown' &&
						(p.cpuUserPctAvg != null ||
							p.cpuSystemPctAvg != null ||
							p.cpuIowaitPctAvg != null ||
							p.cpuIrqPctAvg != null ||
							p.cpuOtherPctAvg != null)
				)
		)
	);
	const hasPowerSamples = $derived(
		Boolean(
			data &&
				(data.points.some((p) => p.powerWattsAvg != null || p.powerWattsMax != null) ||
					data.summary.powerWatts?.latest != null)
		)
	);
	const hasTemperatureData = $derived(
		Boolean(
			(temperature?.sensors?.length ?? 0) > 0 ||
				data?.points.some((p) => p.tempCpuCAvg != null || p.tempMaxCAvg != null)
		)
	);
	const firingAlertCount = $derived(
		data ? data.alerts.filter((a) => a.eventType === 'firing').length : 0
	);
	const resolvedAlertCount = $derived(
		data ? data.alerts.filter((a) => a.eventType === 'resolved').length : 0
	);

	interface ExpandModalMeta {
		title: string;
		subtitle: string;
		series: Array<{ key: string; label: string; colorClass: string; visible: boolean }>;
	}

	const expandedModalMeta = $derived.by((): ExpandModalMeta => {
		if (!expandedChartKey || !data) {
			return { title: '', subtitle: '', series: [] };
		}
		const hidden = hiddenSeriesByChart[expandedChartKey];
		const baseSubtitle = `${formatBucketWindow(data.bucketSeconds)} buckets · ${data.summary.totalSamples} ${data.summary.totalSamples === 1 ? 'sample' : 'samples'}`;

		switch (expandedChartKey) {
			case 'cpu':
				return {
					title: 'CPU Usage',
					subtitle: baseSubtitle,
					series: hasCpuBreakdown
						? [
								{ key: 'user', label: 'User', colorClass: 'bg-sky-500', visible: !hidden.has('user') },
								{ key: 'system', label: 'System', colorClass: 'bg-violet-500', visible: !hidden.has('system') },
								{ key: 'iowait', label: 'Iowait', colorClass: 'bg-orange-500 dark:bg-amber-500', visible: !hidden.has('iowait') },
								{ key: 'irq', label: 'IRQ', colorClass: 'bg-emerald-500', visible: !hidden.has('irq') },
								{ key: 'other', label: 'Other', colorClass: 'bg-slate-500', visible: !hidden.has('other') }
							]
						: [
								{ key: 'avg', label: 'Average', colorClass: 'bg-sky-500', visible: !hidden.has('avg') },
								{ key: 'max', label: 'Peak', colorClass: 'bg-sky-400/70', visible: !hidden.has('max') }
							]
				};
			case 'memory':
				return {
					title: 'Memory Usage',
					subtitle: baseSubtitle,
					series: [
						{ key: 'avg', label: 'Average', colorClass: 'bg-emerald-500', visible: !hidden.has('avg') },
						{ key: 'max', label: 'Peak', colorClass: 'bg-emerald-400/70', visible: !hidden.has('max') }
					]
				};
			case 'load':
				return {
					title: 'Load Average',
					subtitle: effectiveCpuCores ? `${effectiveCpuCores} vCPU · ${baseSubtitle}` : baseSubtitle,
					series: [
						{ key: 'load1', label: '1m', colorClass: 'bg-violet-500', visible: !hidden.has('load1') },
						{ key: 'load5', label: '5m', colorClass: 'bg-sky-500', visible: !hidden.has('load5') },
						{ key: 'load15', label: '15m', colorClass: 'bg-orange-500 dark:bg-amber-500', visible: !hidden.has('load15') }
					]
				};
			case 'network':
				return {
					title: 'Network Throughput',
					subtitle: effectiveNetInterface
						? `Interface ${effectiveNetInterface} · ${baseSubtitle}`
						: baseSubtitle,
					series: [
						{ key: 'rx', label: 'RX', colorClass: 'bg-sky-500', visible: !hidden.has('rx') },
						{ key: 'tx', label: 'TX', colorClass: 'bg-emerald-500', visible: !hidden.has('tx') }
					]
				};
			case 'disk':
				return {
					title: 'Disk Usage',
					subtitle: baseSubtitle,
					series: [
						{ key: 'avg', label: 'Average', colorClass: 'bg-orange-500 dark:bg-amber-500', visible: !hidden.has('avg') },
						{ key: 'max', label: 'Peak', colorClass: 'bg-orange-400/80 dark:bg-amber-400/70', visible: !hidden.has('max') }
					]
				};
			case 'latency':
				return {
					title: 'SSH Latency',
					subtitle: baseSubtitle,
					series: [
						{ key: 'avg', label: 'Average', colorClass: 'bg-cyan-500', visible: !hidden.has('avg') },
						{ key: 'max', label: 'Peak', colorClass: 'bg-cyan-400/70', visible: !hidden.has('max') }
					]
				};
			case 'power':
				return {
					title: 'Power Draw',
					subtitle: baseSubtitle,
					series: [
						{ key: 'avg', label: 'Average', colorClass: 'bg-orange-500 dark:bg-amber-500', visible: !hidden.has('avg') },
						{ key: 'max', label: 'Peak', colorClass: 'bg-orange-400/80 dark:bg-amber-400/70', visible: !hidden.has('max') }
					]
				};
			case 'temperature':
				return {
					title: 'Temperature',
					subtitle:
						(temperature?.sensors?.length ?? 0) > 0
							? `${temperature!.sensors!.length} ${temperature!.sensors!.length === 1 ? 'sensor' : 'sensors'} · ${baseSubtitle}`
							: baseSubtitle,
					series: [
						{ key: 'cpu', label: 'CPU', colorClass: 'bg-orange-600 dark:bg-amber-400', visible: !hidden.has('cpu') },
						{ key: 'max', label: 'Max', colorClass: 'bg-destructive dark:bg-rose-400', visible: !hidden.has('max') }
					]
				};
		}
	});
</script>

{#snippet telemetryBody()}
	{#if error}
			<div
				role="alert"
				class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-sm text-destructive"
			>
				<div class="flex items-center gap-2">
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{error}</span>
				</div>
				<Button type="button" variant="outline" size="sm" onclick={handleReload}>
					Retry
				</Button>
			</div>
		{/if}

		{#if loading && !data}
			<div
				class="grid grid-cols-1 gap-4 lg:grid-cols-2"
				aria-busy="true"
				aria-label="Loading telemetry history"
				data-testid="telemetry-skeleton"
			>
				{#each [0, 1, 2, 3, 4] as idx (idx)}
					<div
						class={`rounded-lg border border-border bg-card p-4 ${idx === 4 ? 'lg:col-span-2' : ''}`}
					>
						<div class="mb-3 flex items-center justify-between gap-2">
							<div class="h-4 w-28 animate-pulse rounded bg-muted"></div>
							<div class="h-3 w-40 animate-pulse rounded bg-muted"></div>
						</div>
						<div class="h-36 w-full animate-pulse rounded bg-muted/60"></div>
					</div>
				{/each}
			</div>
		{:else if data && !hasSamples}
			<div
				class="flex items-start gap-2.5 rounded-md border border-border bg-muted/20 px-3.5 py-4 text-sm text-muted-foreground"
				data-testid="telemetry-empty-state"
			>
				<Info class="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
				<p>
					No telemetry samples recorded in this time range yet. Samples are collected
					automatically during monitoring polls and manual refreshes.
				</p>
			</div>
		{:else if data}
			{#if data.points.length === 1}
				<div
					class="flex items-center gap-2 rounded-md border border-border bg-muted/20 px-3 py-2 text-xs text-muted-foreground"
					data-testid="telemetry-single-point-note"
				>
					<Info class="size-3.5 shrink-0" aria-hidden="true" />
					<span>
						{#if data.summary.totalSamples === 1}
							Single sample recorded in this time range — trend lines expand as more samples arrive.
						{:else}
							All {data.summary.totalSamples} samples fall within a single {formatBucketWindow(data.bucketSeconds)} bucket — switch to a shorter range or wait for additional intervals to expand trend lines.
						{/if}
					</span>
				</div>
			{/if}

			{#if data.alerts.length > 0}
				<div
					class="flex flex-wrap items-center gap-2 rounded-md border border-border bg-muted/20 px-3 py-2 text-xs"
					data-testid="telemetry-alert-legend"
				>
					<span class="font-medium text-foreground">
						Incidents in range ({data.alerts.length}):
					</span>
					{#if firingAlertCount > 0}
						<span class="inline-flex items-center gap-1.5 text-destructive">
							<span class="size-2 rounded-full bg-destructive" aria-hidden="true"></span>
							<span>{firingAlertCount} firing</span>
						</span>
					{/if}
					{#if resolvedAlertCount > 0}
						<span class="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-300">
							<span class="size-2 rounded-full bg-emerald-600 dark:bg-emerald-400" aria-hidden="true"></span>
							<span>{resolvedAlertCount} resolved</span>
						</span>
					{/if}
					<div class="flex flex-wrap items-center gap-1.5">
						{#each data.alerts as alert (alert.id + '-' + alert.timestamp)}
							<Badge
								variant={alert.eventType === 'firing' ? 'destructive' : 'outline'}
								class={alert.eventType === 'resolved'
									? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
									: ''}
								title={`${alert.summary} (${formatTelemetryTimestamp(alert.timestamp)})`}
							>
								{alert.ruleName} · {alert.eventType}
							</Badge>
						{/each}
					</div>
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-4 lg:grid-cols-2" data-testid="telemetry-charts-grid">
				{#each orderedChartKeys as chartKey (chartKey)}
					<div class={isPinned(chartKey) ? 'lg:col-span-2' : ''} data-chart-key={chartKey}>
						{#if chartKey === 'cpu'}
							<CpuBreakdownChart
								stats={data.summary.cpuPercent}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								pinned={isPinned('cpu')}
								onTogglePin={() => togglePin('cpu')}
								hiddenSeries={hiddenSeriesByChart.cpu}
								onExpand={() => (expandedChartKey = 'cpu')}
							/>
						{:else if chartKey === 'memory'}
							<MetricTrendChart
								title="Memory Usage"
								unit="%"
								stats={data.summary.memoryPercent}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								getAvg={(p) => p.memoryPercentAvg}
								getMax={(p) => p.memoryPercentMax}
								fixedMin={0}
								fixedMax={100}
								decimals={1}
								accent="emerald"
								pinned={isPinned('memory')}
								onTogglePin={() => togglePin('memory')}
								hiddenSeries={hiddenSeriesByChart.memory}
								onExpand={() => (expandedChartKey = 'memory')}
							/>
						{:else if chartKey === 'load'}
							<LoadAverageCard
								stats={data.summary.load1}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								cpuCores={effectiveCpuCores}
								pinned={isPinned('load')}
								onTogglePin={() => togglePin('load')}
								hiddenSeries={hiddenSeriesByChart.load}
								onExpand={() => (expandedChartKey = 'load')}
							/>
						{:else if chartKey === 'network'}
							<NetworkThroughputCard
								points={data.points}
								rxStats={data.summary.netRxBps}
								txStats={data.summary.netTxBps}
								netInterface={effectiveNetInterface}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								pinned={isPinned('network')}
								onTogglePin={() => togglePin('network')}
								hiddenSeries={hiddenSeriesByChart.network}
								onExpand={() => (expandedChartKey = 'network')}
							/>
						{:else if chartKey === 'disk'}
							<MetricTrendChart
								title="Disk Usage"
								unit="%"
								stats={data.summary.diskPercent}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								getAvg={(p) => p.diskPercentAvg}
								getMax={(p) => p.diskPercentMax}
								fixedMin={0}
								fixedMax={100}
								decimals={1}
								accent="amber"
								pinned={isPinned('disk')}
								onTogglePin={() => togglePin('disk')}
								hiddenSeries={hiddenSeriesByChart.disk}
								onExpand={() => (expandedChartKey = 'disk')}
							/>
						{:else if chartKey === 'latency'}
							<MetricTrendChart
								title="SSH Latency"
								unit="ms"
								stats={data.summary.latencyMs}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								getAvg={(p) => p.latencyMsAvg}
								getMax={(p) => p.latencyMsMax}
								fixedMin={0}
								decimals={0}
								accent="cyan"
								includeOfflineValues={true}
								pinned={isPinned('latency')}
								onTogglePin={() => togglePin('latency')}
								hiddenSeries={hiddenSeriesByChart.latency}
								onExpand={() => (expandedChartKey = 'latency')}
							/>
						{:else if chartKey === 'temperature'}
							<TemperatureCard
								{temperature}
								cpuStats={data.summary.tempCpuC ?? null}
								maxStats={data.summary.tempMaxC ?? null}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								pinned={isPinned('temperature')}
								onTogglePin={() => togglePin('temperature')}
								hiddenSeries={hiddenSeriesByChart.temperature}
								onExpand={() => openExpand('temperature')}
							/>
						{:else if chartKey === 'power' && data.summary.powerWatts}
							<MetricTrendChart
								title="Power Draw"
								unit="W"
								stats={data.summary.powerWatts}
								points={data.points}
								alerts={data.alerts}
								from={data.from}
								to={data.to}
								getAvg={(p) => p.powerWattsAvg ?? null}
								getMax={(p) => p.powerWattsMax ?? null}
								fixedMin={0}
								decimals={1}
								accent="amber"
								pinned={isPinned('power')}
								onTogglePin={() => togglePin('power')}
								hiddenSeries={hiddenSeriesByChart.power}
								onExpand={() => (expandedChartKey = 'power')}
							/>
						{/if}
					</div>
				{/each}

				{#if !(hasPowerSamples && data.summary.powerWatts)}
					<div class="lg:col-span-2">
						<div
							class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-4 py-3 text-xs text-muted-foreground"
							data-testid="telemetry-power-empty"
						>
							<span>No power sensor detected in this time range.</span>
							<a href="/servers/{serverId}/edit" class="font-medium text-primary hover:underline">
								Configure power settings
							</a>
						</div>
					</div>
				{/if}
			</div>

			<ChartExpandModal
				open={expandedChartKey !== null}
				title={expandedModalMeta.title}
				subtitle={expandedModalMeta.subtitle}
				onClose={() => (expandedChartKey = null)}
				ranges={RANGE_OPTIONS}
				selectedRange={selectedRange}
				onSelectRange={(next) => selectRange(next as TelemetryRange)}
				series={expandedModalMeta.series}
				onToggleSeries={(key) => {
					if (expandedChartKey) toggleSeries(expandedChartKey, key);
				}}
			>
				{#if expandedChartKey === 'cpu'}
					<CpuBreakdownChart
						stats={data.summary.cpuPercent}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.cpu}
					/>
				{:else if expandedChartKey === 'memory'}
					<MetricTrendChart
						title="Memory Usage"
						unit="%"
						stats={data.summary.memoryPercent}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						getAvg={(p) => p.memoryPercentAvg}
						getMax={(p) => p.memoryPercentMax}
						fixedMin={0}
						fixedMax={100}
						decimals={1}
						accent="emerald"
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.memory}
					/>
				{:else if expandedChartKey === 'load'}
					<LoadAverageCard
						stats={data.summary.load1}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						cpuCores={effectiveCpuCores}
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.load}
					/>
				{:else if expandedChartKey === 'network'}
					<NetworkThroughputCard
						points={data.points}
						rxStats={data.summary.netRxBps}
						txStats={data.summary.netTxBps}
						netInterface={effectiveNetInterface}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.network}
					/>
				{:else if expandedChartKey === 'disk'}
					<MetricTrendChart
						title="Disk Usage"
						unit="%"
						stats={data.summary.diskPercent}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						getAvg={(p) => p.diskPercentAvg}
						getMax={(p) => p.diskPercentMax}
						fixedMin={0}
						fixedMax={100}
						decimals={1}
						accent="amber"
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.disk}
					/>
				{:else if expandedChartKey === 'latency'}
					<MetricTrendChart
						title="SSH Latency"
						unit="ms"
						stats={data.summary.latencyMs}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						getAvg={(p) => p.latencyMsAvg}
						getMax={(p) => p.latencyMsMax}
						fixedMin={0}
						decimals={0}
						accent="cyan"
						includeOfflineValues={true}
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.latency}
					/>
				{:else if expandedChartKey === 'power' && hasPowerSamples && data.summary.powerWatts}
					<MetricTrendChart
						title="Power Draw"
						unit="W"
						stats={data.summary.powerWatts}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						getAvg={(p) => p.powerWattsAvg ?? null}
						getMax={(p) => p.powerWattsMax ?? null}
						fixedMin={0}
						decimals={1}
						accent="amber"
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.power}
					/>
				{:else if expandedChartKey === 'temperature' && hasTemperatureData}
					<TemperatureCard
						{temperature}
						cpuStats={data.summary.tempCpuC ?? null}
						maxStats={data.summary.tempMaxC ?? null}
						points={data.points}
						alerts={data.alerts}
						from={data.from}
						to={data.to}
						expanded={true}
						hiddenSeries={hiddenSeriesByChart.temperature}
					/>
				{/if}
			</ChartExpandModal>
		{/if}
{/snippet}

{#snippet telemetryHeader()}
	<div class={embedded ? 'flex flex-wrap items-center justify-between gap-3' : 'flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3'}>
		<div class="flex flex-wrap items-center gap-2.5">
			<div class="flex items-center gap-2">
				<Activity class="size-4 text-muted-foreground" aria-hidden="true" />
				{#if embedded}
					<h3 id="telemetry-history-heading" class="text-xs font-semibold">Telemetry History</h3>
				{:else}
					<h2 id="telemetry-history-heading" class="text-sm font-semibold">Telemetry History</h2>
				{/if}
			</div>

			{#if data}
				<div class="flex flex-wrap items-center gap-2 text-xs tabular-nums">
					<Badge variant="outline" aria-label="Telemetry uptime">
						Uptime {data.summary.uptimePercent !== null
							? formatMetricValue(data.summary.uptimePercent, '%', 1)
							: '—'}
					</Badge>
				</div>
			{/if}
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<div
				role="group"
				aria-label="Telemetry time range"
				class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5"
			>
				{#each RANGE_OPTIONS as option (option.value)}
					{@const active = selectedRange === option.value}
					<button
						type="button"
						aria-pressed={active}
						onclick={() => selectRange(option.value)}
						class={`rounded-xs px-2 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
							active
								? 'bg-background text-foreground shadow-xs'
								: 'text-muted-foreground hover:text-foreground'
						}`}
					>
						{option.label}
					</button>
				{/each}
			</div>

			{#if !embedded}
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={handleReload}
					disabled={loading}
					aria-label="Refresh telemetry history"
				>
					{#if loading}
						<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					{:else}
						<RefreshCw class="size-4" aria-hidden="true" />
					{/if}
					Refresh
				</Button>
			{/if}
		</div>
	</div>
{/snippet}

{#if embedded}
	<div class="space-y-4" data-testid="telemetry-history-panel">
		{@render telemetryHeader()}
		<div class="space-y-4">
			{@render telemetryBody()}
		</div>
	</div>
{:else}
	<section
		aria-labelledby="telemetry-history-heading"
		class="rounded-md border bg-card"
		data-testid="telemetry-history-panel"
	>
		{@render telemetryHeader()}
		<div class="space-y-4 px-4 py-4">
			{@render telemetryBody()}
		</div>
	</section>
{/if}
