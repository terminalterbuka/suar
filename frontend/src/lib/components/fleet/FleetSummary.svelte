<script lang="ts">
	import type { FleetSummary } from '$lib/fleet/types';

	let { summary }: { summary: FleetSummary } = $props();

	const metrics = $derived([
		{ label: 'Total', value: summary.total, tone: 'text-foreground' },
		{ label: 'Online', value: summary.online, tone: 'text-foreground' },
		{ label: 'Degraded', value: summary.degraded, tone: 'text-foreground' },
		{ label: 'Offline', value: summary.offline, tone: 'text-destructive' },
		{ label: 'Unknown', value: summary.unknown, tone: 'text-muted-foreground' },
		{ label: 'Stale', value: summary.stale, tone: 'text-muted-foreground' }
	]);

	const announcement = $derived(
		`Fleet summary: ${summary.total} servers, ${summary.online} online, ` +
			`${summary.degraded} degraded, ${summary.offline} offline, ` +
			`${summary.unknown} unknown, ${summary.stale} stale.`
	);
</script>

<section aria-label="Fleet summary" class="rounded-md border bg-card">
	<p role="status" aria-live="polite" aria-atomic="true" class="sr-only" data-testid="fleet-summary-announcement">
		{announcement}
	</p>
	<dl class="flex flex-wrap gap-x-8 gap-y-3 px-4 py-3">
		{#each metrics as metric (metric.label)}
			<div class="flex items-baseline gap-2">
				<dt class="text-xs text-muted-foreground">{metric.label}</dt>
				<dd class="text-lg font-semibold tabular-nums {metric.tone}">{metric.value}</dd>
			</div>
		{/each}
	</dl>
	<p class="border-t px-4 py-2 text-xs text-muted-foreground">
		Stale describes snapshot age and can overlap any health category.
	</p>
</section>
