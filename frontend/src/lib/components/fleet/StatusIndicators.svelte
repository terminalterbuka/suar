<script lang="ts">
	import { Badge } from '$lib/components/ui/badge';
	import { formatAbsoluteTime, formatFreshness, formatHealth } from '$lib/fleet/format';
	import type { Freshness, Health } from '$lib/fleet/types';

	let {
		kind,
		value,
		checkedAt = null
	}: {
		kind: 'health' | 'freshness';
		value: Health | Freshness;
		checkedAt?: string | null;
	} = $props();

	const healthClass = $derived(
		value === 'online'
			? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300'
			: value === 'degraded'
				? 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300'
				: value === 'offline'
					? 'border-destructive/30'
					: 'border-border bg-muted/60 text-muted-foreground'
	);

	const healthDotClass = $derived(
		value === 'online'
			? 'bg-emerald-500 dark:bg-emerald-400'
			: value === 'degraded'
				? 'bg-amber-500 dark:bg-amber-400'
				: value === 'offline'
					? 'bg-destructive'
					: 'bg-muted-foreground/70'
	);

	const freshnessClass = $derived(
		value === 'fresh'
			? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-700 dark:border-emerald-400/25 dark:bg-emerald-500/10 dark:text-emerald-300'
			: value === 'stale'
				? 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300'
				: 'border-border bg-muted/40 text-muted-foreground'
	);
</script>

{#if kind === 'health'}
	<Badge
		variant={value === 'offline' ? 'destructive' : 'outline'}
		class={healthClass}
		aria-label="Health: {formatHealth(value)}"
	>
		<span class="size-1.5 rounded-full {healthDotClass}" aria-hidden="true"></span>
		{formatHealth(value)}
	</Badge>
{:else}
	<Badge
		variant="outline"
		class={freshnessClass}
		aria-label="Freshness: {formatFreshness(value)}"
		title={formatAbsoluteTime(checkedAt) ?? 'No monitoring snapshot'}
	>
		{formatFreshness(value)}
	</Badge>
{/if}
