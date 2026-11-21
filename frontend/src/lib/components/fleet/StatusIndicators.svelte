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

	const healthVariant = $derived(
		value === 'online' ? 'default' : value === 'offline' ? 'destructive' : 'secondary'
	);
</script>

{#if kind === 'health'}
	<Badge variant={healthVariant} aria-label="Health: {formatHealth(value)}">
		{formatHealth(value)}
	</Badge>
{:else}
	<Badge
		variant={value === 'stale' ? 'secondary' : 'outline'}
		aria-label="Freshness: {formatFreshness(value)}"
		title={formatAbsoluteTime(checkedAt) ?? 'No monitoring snapshot'}
	>
		{formatFreshness(value)}
	</Badge>
{/if}
