<script lang="ts">
	import { Info } from '@lucide/svelte';
	import { formatKWh, formatWatts } from '$lib/fleet/format';
	import type { FleetSummary } from '$lib/fleet/types';

	let { summary }: { summary: FleetSummary } = $props();

	const STALE_NOTE = 'Stale describes snapshot age and can overlap any health category.';

	const metrics = $derived([
		{ label: 'Total', value: summary.total, tone: 'text-foreground', info: null },
		{ label: 'Online', value: summary.online, tone: 'text-emerald-600 dark:text-emerald-400', info: null },
		{ label: 'Degraded', value: summary.degraded, tone: 'text-amber-600 dark:text-amber-400', info: null },
		{ label: 'Offline', value: summary.offline, tone: 'text-destructive', info: null },
		{ label: 'Unknown', value: summary.unknown, tone: 'text-muted-foreground', info: null },
		{ label: 'Stale', value: summary.stale, tone: 'text-amber-700 dark:text-amber-300', info: STALE_NOTE }
	]);

	const hasPowerTelemetry = $derived(
		summary.totalPowerWatts != null ||
			summary.totalEnergyKwh24h != null ||
			summary.totalEnergyKwh30d != null
	);
	const formattedPower = $derived(formatWatts(summary.totalPowerWatts));
	const formattedEnergy24h = $derived(formatKWh(summary.totalEnergyKwh24h));
	const formattedEnergy30d = $derived(formatKWh(summary.totalEnergyKwh30d));

	const announcement = $derived(
		`Fleet summary: ${summary.total} servers, ${summary.online} online, ` +
			`${summary.degraded} degraded, ${summary.offline} offline, ` +
			`${summary.unknown} unknown, ${summary.stale} stale.`
	);
</script>

<section aria-label="Fleet summary" class="rounded-lg border border-border bg-card px-4 py-2.5">
	<p role="status" aria-live="polite" aria-atomic="true" class="sr-only" data-testid="fleet-summary-announcement">
		{announcement}
	</p>
	<div class="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
		<dl class="flex flex-wrap items-center gap-x-6 gap-y-2">
			{#each metrics as metric, idx (metric.label)}
				<div
					class="flex items-baseline gap-2 {idx > 0 ? 'sm:border-l sm:border-border sm:pl-6' : ''}"
					title={metric.info ?? undefined}
				>
					<dt class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground">
						<span>{metric.label}</span>
						{#if metric.info}
							<span
								class="inline-flex items-center text-muted-foreground/80"
								title={metric.info}
								aria-label={metric.info}
							>
								<Info class="size-3" aria-hidden="true" />
							</span>
						{/if}
					</dt>
					<dd class="text-base font-semibold tabular-nums {metric.tone}">{metric.value}</dd>
				</div>
			{/each}
		</dl>

		{#if hasPowerTelemetry}
			<dl class="flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-border pt-2 sm:border-t-0 sm:border-l sm:pt-0 sm:pl-6" data-testid="fleet-power-summary">
				<div class="flex items-baseline gap-2">
					<dt class="text-xs font-medium text-muted-foreground">Power</dt>
					<dd class="text-sm font-semibold tabular-nums text-foreground" data-testid="fleet-total-power">
						{formattedPower ?? '—'}
					</dd>
				</div>
				<div class="flex items-baseline gap-2">
					<dt class="text-xs font-medium text-muted-foreground">24h</dt>
					<dd class="text-sm font-medium tabular-nums text-muted-foreground" data-testid="fleet-total-energy-24h">
						{formattedEnergy24h ?? '—'}
					</dd>
				</div>
				<div class="flex items-baseline gap-2">
					<dt class="text-xs font-medium text-muted-foreground">30d</dt>
					<dd class="text-sm font-medium tabular-nums text-muted-foreground" data-testid="fleet-total-energy-30d">
						{formattedEnergy30d ?? '—'}
					</dd>
				</div>
			</dl>
		{/if}
	</div>
</section>
