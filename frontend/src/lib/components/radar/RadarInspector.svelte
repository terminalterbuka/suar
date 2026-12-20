<script lang="ts">
	import {
		AlertTriangle,
		ArrowDown,
		ArrowUp,
		ExternalLink,
		Route,
		Terminal,
		X
	} from '@lucide/svelte';
	import { getAlertOverview } from '$lib/alerts/client';
	import type { AlertIncident } from '$lib/alerts/types';
	import type { RadarNode, RadarVisualState } from '$lib/api/radar';
	import {
		fetchServerTelemetryHistory,
		formatBytesPerSec,
		type TelemetryPoint
	} from '$lib/monitoring/telemetry';
	import { deriveRadarVisualState } from '$lib/radar';
	import { formatLocalTime } from '$lib/utils/datetime';

	interface Props {
		node: RadarNode;
		canConnect?: boolean;
		onClose?: () => void;
	}

	let { node, canConnect = false, onClose }: Props = $props();

	let latencyPoints = $state<number[]>([]);
	let latencyLoading = $state(false);
	let latencyError = $state<string | null>(null);

	let alerts = $state<AlertIncident[]>([]);
	let alertsLoading = $state(false);
	let alertsError = $state<string | null>(null);

	const visualState = $derived(deriveRadarVisualState(node));

	const statusBadge = $derived.by(() => {
		const map: Record<RadarVisualState, { label: string; cls: string }> = {
			healthy: {
				label: 'Online',
				cls: 'border-emerald-600/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
			},
			warning: {
				label: 'Warning',
				cls: 'border-amber-700/35 bg-amber-500/15 text-amber-800 dark:text-amber-400'
			},
			critical: {
				label: 'Critical',
				cls: 'border-red-600/35 bg-red-500/15 text-red-700 dark:text-red-400'
			},
			offline: {
				label: 'Offline',
				cls: 'border-red-700/35 bg-red-500/15 text-red-800 dark:text-red-400'
			},
			paused: {
				label: 'Paused',
				cls: 'border-slate-500/35 bg-slate-500/10 text-slate-700 dark:text-slate-300'
			},
			unknown: {
				label: 'Unknown',
				cls: 'border-slate-500/35 bg-slate-500/10 text-slate-700 dark:text-slate-300'
			}
		};
		return map[visualState];
	});

	const routeLabel = $derived(
		node.jumpHopCount <= 0
			? 'Direct'
			: node.jumpHopCount === 1
				? 'via 1 hop'
				: `via ${node.jumpHopCount} hops`
	);

	const lastSeenLabel = $derived(
		node.lastSeenAt ? (formatLocalTime(node.lastSeenAt) ?? node.lastSeenAt) : '—'
	);

	const sparklinePath = $derived.by(() => {
		if (latencyPoints.length === 0) return '';
		const width = 220;
		const height = 44;
		const pad = 3;
		const min = Math.min(...latencyPoints);
		const max = Math.max(...latencyPoints);
		const span = Math.max(max - min, 1);
		if (latencyPoints.length === 1) {
			const y = height / 2;
			return `M 0 ${y} L ${width} ${y}`;
		}
		return latencyPoints
			.map((v, i) => {
				const x = (i / (latencyPoints.length - 1)) * width;
				const y = height - pad - ((v - min) / span) * (height - pad * 2);
				return `${i === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)}`;
			})
			.join(' ');
	});

	const sparklineAreaPath = $derived(
		sparklinePath ? `${sparklinePath} L 220 44 L 0 44 Z` : ''
	);

	const sparklineSummary = $derived.by(() => {
		if (latencyPoints.length === 0) return null;
		const min = Math.round(Math.min(...latencyPoints));
		const max = Math.round(Math.max(...latencyPoints));
		const latest = Math.round(latencyPoints[latencyPoints.length - 1]);
		return { min, max, latest };
	});

	function formatPct(value: number | null): string {
		if (value === null || !Number.isFinite(value)) return '—';
		return `${Math.round(value)}%`;
	}

	function clampPct(value: number | null): number {
		if (value === null || !Number.isFinite(value)) return 0;
		return Math.min(100, Math.max(0, value));
	}

	function barColor(value: number | null): string {
		if (value === null) return 'bg-muted';
		if (value >= 85) return 'bg-red-600 dark:bg-red-400';
		if (value >= 65) return 'bg-amber-600 dark:bg-amber-400';
		return 'bg-emerald-600 dark:bg-emerald-400';
	}

	function extractLatencyValues(points: TelemetryPoint[]): number[] {
		const values: number[] = [];
		for (const pt of points) {
			const val = pt.latencyMsAvg ?? pt.latencyMsMax;
			if (typeof val === 'number' && Number.isFinite(val)) {
				values.push(val);
			}
		}
		return values;
	}

	function isAbortError(err: unknown): boolean {
		return (
			typeof err === 'object' &&
			err !== null &&
			(('code' in err && (err as { code?: unknown }).code === 'aborted') ||
				('name' in err && (err as { name?: unknown }).name === 'AbortError'))
		);
	}

	// Lazy-fetch telemetry history and active alerts with AbortController race safety.
	$effect(() => {
		const targetId = node.id;
		const hasAlerts = node.activeAlertsCount > 0;
		const controller = new AbortController();

		latencyLoading = true;
		latencyError = null;
		latencyPoints = [];

		fetchServerTelemetryHistory(targetId, '15m', fetch, { signal: controller.signal })
			.then((res) => {
				if (controller.signal.aborted) return;
				latencyPoints = extractLatencyValues(res.points ?? []);
			})
			.catch((err) => {
				if (controller.signal.aborted || isAbortError(err)) return;
				latencyError = 'Unable to load latency history.';
			})
			.finally(() => {
				if (!controller.signal.aborted) {
					latencyLoading = false;
				}
			});

		if (hasAlerts) {
			alertsLoading = true;
			alertsError = null;
			alerts = [];
			getAlertOverview(fetch, { signal: controller.signal })
				.then((res) => {
					if (controller.signal.aborted) return;
					alerts = (res.firing ?? []).filter((item) => item.serverId === targetId);
				})
				.catch((err) => {
					if (controller.signal.aborted || isAbortError(err)) return;
					alertsError = 'Unable to load active alerts.';
				})
				.finally(() => {
					if (!controller.signal.aborted) {
						alertsLoading = false;
					}
				});
		} else {
			alertsLoading = false;
			alertsError = null;
			alerts = [];
		}

		return () => {
			controller.abort();
		};
	});
</script>

<aside
	class="fixed inset-x-0 bottom-0 z-30 max-h-[65vh] overflow-y-auto rounded-t-2xl border border-border bg-card/95 p-4 shadow-xl backdrop-blur-md lg:absolute lg:inset-x-auto lg:top-3 lg:right-3 lg:bottom-auto lg:max-h-[calc(100%-1.5rem)] lg:w-80 lg:rounded-xl"
	data-testid="radar-inspector"
	aria-label="Server quick inspector"
>
	<!-- Mobile drag handle -->
	<div class="mx-auto mb-2 h-1 w-10 rounded-full bg-muted-foreground/30 lg:hidden" aria-hidden="true"></div>

	<!-- Header -->
	<div class="flex items-start justify-between gap-2">
		<div class="min-w-0">
			<h2 class="truncate text-sm font-semibold text-foreground" data-testid="inspector-name">
				{node.name}
			</h2>
			<p class="truncate text-xs text-muted-foreground" data-testid="inspector-hostname">
				{node.hostname}
			</p>
		</div>
		<button
			type="button"
			class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="inspector-close"
			aria-label="Close inspector"
			onclick={() => onClose?.()}
		>
			<X class="h-4 w-4" aria-hidden="true" />
		</button>
	</div>

	<!-- Status & route badges -->
	<div class="mt-2.5 flex flex-wrap items-center gap-1.5">
		<span
			class="inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold {statusBadge.cls}"
			data-testid="inspector-status"
		>
			{statusBadge.label}
		</span>
		<span
			class="inline-flex items-center gap-1 rounded-full border border-border bg-muted/60 px-2 py-0.5 text-[11px] font-medium text-muted-foreground"
			data-testid="inspector-route"
		>
			<Route class="h-3 w-3" aria-hidden="true" />
			{routeLabel}
		</span>
		{#if node.primaryGroup}
			<span class="rounded-full border border-border px-2 py-0.5 text-[11px] text-muted-foreground">
				{node.primaryGroup.name}
			</span>
		{/if}
		{#each node.tags.slice(0, 3) as tag (tag.id)}
			<span class="rounded-full bg-muted px-2 py-0.5 text-[10px] font-medium text-muted-foreground">
				#{tag.name}
			</span>
		{/each}
	</div>

	<!-- Resource bars -->
	<div class="mt-4 space-y-2.5">
		{#each [
			{ key: 'cpu', label: 'CPU', value: node.cpuPercent },
			{ key: 'memory', label: 'RAM', value: node.memoryPercent },
			{ key: 'disk', label: 'Disk', value: node.diskPercent }
		] as metric (metric.key)}
			<div>
				<div class="mb-1 flex items-center justify-between text-xs">
					<span class="font-medium text-muted-foreground">{metric.label}</span>
					<span
						class="font-semibold tabular-nums text-foreground"
						data-testid="inspector-metric-{metric.key}"
					>
						{formatPct(metric.value)}
					</span>
				</div>
				<div class="h-1.5 w-full overflow-hidden rounded-full bg-muted">
					<div
						class="h-full rounded-full transition-all duration-300 {barColor(metric.value)}"
						style="width: {clampPct(metric.value)}%"
					></div>
				</div>
			</div>
		{/each}
	</div>

	<!-- Network RX / TX & last seen -->
	<div class="mt-3.5 grid grid-cols-2 gap-2 rounded-lg border border-border bg-background/60 p-2.5 text-xs">
		<div>
			<div class="flex items-center gap-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
				<ArrowDown class="h-3 w-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
				RX
			</div>
			<div class="mt-0.5 font-semibold tabular-nums text-foreground" data-testid="inspector-net-rx">
				{formatBytesPerSec(node.netRxBps)}
			</div>
		</div>
		<div>
			<div class="flex items-center gap-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
				<ArrowUp class="h-3 w-3 text-sky-600 dark:text-sky-400" aria-hidden="true" />
				TX
			</div>
			<div class="mt-0.5 font-semibold tabular-nums text-foreground" data-testid="inspector-net-tx">
				{formatBytesPerSec(node.netTxBps)}
			</div>
		</div>
	</div>

	<p class="mt-2 text-[11px] text-muted-foreground" data-testid="inspector-last-seen">
		Last seen: <span class="tabular-nums text-foreground">{lastSeenLabel}</span>
	</p>

	<!-- Lazy-fetched SSH Latency Sparkline -->
	<div class="mt-3.5 rounded-lg border border-border bg-background/60 p-2.5">
		<div class="mb-1.5 flex items-center justify-between text-[11px]">
			<span class="font-medium text-muted-foreground">SSH Latency (15m)</span>
			{#if sparklineSummary}
				<span class="tabular-nums text-foreground">
					{sparklineSummary.latest} ms
				</span>
			{/if}
		</div>
		{#if latencyLoading}
			<div class="h-11 w-full animate-pulse rounded bg-muted" data-testid="inspector-sparkline-loading"></div>
		{:else if latencyError}
			<p class="text-[11px] text-muted-foreground" data-testid="inspector-sparkline-error">
				{latencyError}
			</p>
		{:else if sparklinePath}
			<svg
				class="h-11 w-full text-emerald-600 dark:text-emerald-400"
				viewBox="0 0 220 44"
				preserveAspectRatio="none"
				data-testid="inspector-sparkline"
				aria-label="SSH latency sparkline over the last 15 minutes"
			>
				<path d={sparklineAreaPath} fill="currentColor" fill-opacity="0.12" />
				<path d={sparklinePath} fill="none" stroke="currentColor" stroke-width="1.6" />
			</svg>
			{#if sparklineSummary}
				<div class="mt-1 flex justify-between text-[10px] tabular-nums text-muted-foreground">
					<span>Min {sparklineSummary.min} ms</span>
					<span>Max {sparklineSummary.max} ms</span>
				</div>
			{/if}
		{:else}
			<p class="text-[11px] text-muted-foreground" data-testid="inspector-sparkline-empty">
				No recent latency samples
			</p>
		{/if}
	</div>

	<!-- Active Alerts -->
	<div class="mt-3 rounded-lg border border-border bg-background/60 p-2.5">
		<div class="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
			<AlertTriangle class="h-3.5 w-3.5" aria-hidden="true" />
			Active Alerts
		</div>
		{#if node.activeAlertsCount === 0}
			<p class="text-[11px] text-muted-foreground" data-testid="inspector-alerts-none">
				No active alerts
			</p>
		{:else if alertsLoading}
			<div class="h-8 w-full animate-pulse rounded bg-muted" data-testid="inspector-alerts-loading"></div>
		{:else if alertsError}
			<p class="text-[11px] text-muted-foreground" data-testid="inspector-alerts-error">
				{alertsError}
			</p>
		{:else if alerts.length === 0}
			<p class="text-[11px] text-muted-foreground" data-testid="inspector-alerts-empty">
				{node.activeAlertsCount} active alert(s)
			</p>
		{:else}
			<ul class="space-y-1.5" data-testid="inspector-alerts-list">
				{#each alerts as alert (`${alert.ruleId}-${alert.serverId}`)}
					<li class="rounded-md border border-border bg-card px-2 py-1.5 text-[11px]">
						<div class="flex items-center justify-between gap-2">
							<span class="truncate font-semibold text-foreground">{alert.ruleName}</span>
							<span
								class="shrink-0 uppercase tracking-wide {alert.severity === 'critical'
									? 'text-red-700 dark:text-red-400'
									: 'text-amber-800 dark:text-amber-400'}"
							>
								{alert.severity}
							</span>
						</div>
						{#if alert.firedAt}
							<p class="mt-0.5 text-[10px] tabular-nums text-muted-foreground">
								Fired {formatLocalTime(alert.firedAt) ?? alert.firedAt}
							</p>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</div>

	<!-- Actions -->
	<div class="mt-4 flex items-center gap-2">
		<a
			href="/servers/{node.id}"
			class="inline-flex h-8 flex-1 items-center justify-center gap-1.5 rounded-md border border-input bg-background px-3 text-xs font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="inspector-open-server"
		>
			<ExternalLink class="h-3.5 w-3.5" aria-hidden="true" />
			Open Server
		</a>
		{#if canConnect}
			<a
				href="/servers/{node.id}/terminal"
				class="inline-flex h-8 flex-1 items-center justify-center gap-1.5 rounded-md bg-primary px-3 text-xs font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				data-testid="inspector-ssh-terminal"
			>
				<Terminal class="h-3.5 w-3.5" aria-hidden="true" />
				SSH Terminal
			</a>
		{/if}
	</div>
</aside>
