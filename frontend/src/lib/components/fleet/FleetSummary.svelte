<script lang="ts">
	import { Info } from '@lucide/svelte';
	import type { FleetSummary } from '$lib/fleet/types';

	let { summary }: { summary: FleetSummary } = $props();

	const STALE_NOTE = 'Stale describes snapshot age and can overlap any health category.';

	const metrics = $derived([
		{ label: 'Total', value: summary.total, tone: 'text-foreground', info: null },
		{ label: 'Online', value: summary.online, tone: 'text-emerald-600 dark:text-emerald-400', info: null },
		{ label: 'Degraded', value: summary.degraded, tone: 'text-orange-600 dark:text-amber-400', info: null },
		{ label: 'Offline', value: summary.offline, tone: 'text-destructive', info: null },
		{ label: 'Unknown', value: summary.unknown, tone: 'text-muted-foreground', info: null },
		{ label: 'Stale', value: summary.stale, tone: 'text-orange-600 dark:text-amber-300', info: STALE_NOTE }
	]);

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
	</div>
</section>
