<script lang="ts">
	import { formatAbsoluteTime, formatHealth, formatPercent, formatUtcTime } from '$lib/fleet/format';
	import type { FleetHeartbeat } from '$lib/fleet/types';

	let {
		heartbeats = [],
		uptimePercent = null,
		slots = 24
	}: {
		heartbeats?: FleetHeartbeat[];
		uptimePercent?: number | null;
		slots?: number;
	} = $props();

	const slotCount = $derived(Math.max(1, Math.floor(slots)));
	const recent = $derived((heartbeats ?? []).slice(-slotCount));
	const bars = $derived.by(() => {
		const padCount = Math.max(0, slotCount - recent.length);
		const empty: Array<FleetHeartbeat | null> = Array.from({ length: padCount }, () => null);
		return [...empty, ...recent];
	});

	const formattedUptime = $derived(formatPercent(uptimePercent) ?? '—');

	const uptimeTextClass = $derived(
		uptimePercent == null
			? 'text-muted-foreground'
			: uptimePercent >= 99
				? 'text-emerald-700 dark:text-emerald-300'
				: uptimePercent >= 80
					? 'text-orange-600 dark:text-amber-300'
					: 'text-destructive'
	);

	const summaryAriaLabel = $derived(
		formattedUptime !== '—'
			? `Uptime ${formattedUptime} across last ${recent.length} ${recent.length === 1 ? 'check' : 'checks'}`
			: 'Uptime unavailable, no monitoring samples'
	);

	function slotColorClass(bar: FleetHeartbeat | null): string {
		if (!bar) return 'bg-muted-foreground/20 dark:bg-muted-foreground/25';
		switch (bar.status) {
			case 'online':
				return 'bg-emerald-500 dark:bg-emerald-400';
			case 'degraded':
				return 'bg-amber-500 dark:bg-amber-400';
			case 'offline':
				return 'bg-destructive';
			default:
				return 'bg-muted-foreground/55 dark:bg-muted-foreground/50';
		}
	}

	function slotTitle(bar: FleetHeartbeat | null): string {
		if (!bar) return 'No sample data';
		const localLabel = formatAbsoluteTime(bar.recordedAt) ?? bar.recordedAt;
		const utcLabel = formatUtcTime(bar.recordedAt);
		const timePart = utcLabel && utcLabel !== localLabel ? `${localLabel} (${utcLabel})` : localLabel;
		return `${timePart} — ${formatHealth(bar.status)}`;
	}
</script>

<div class="inline-flex items-center gap-1.5" data-testid="heartbeat-strip" role="img" aria-label={summaryAriaLabel}>
	<span class="inline-flex items-center gap-[3px]" data-testid="heartbeat-bars">
		{#each bars as bar, idx (idx)}
			<span
				class="inline-block h-5 w-1 shrink-0 rounded-[1px] {slotColorClass(bar)}"
				data-testid="heartbeat-slot"
				data-status={bar ? bar.status : 'empty'}
				title={slotTitle(bar)}
			></span>
		{/each}
	</span>
	<span
		class="min-w-[2.4rem] text-right text-[11px] font-medium tabular-nums {uptimeTextClass}"
		data-testid="heartbeat-uptime"
	>
		{formattedUptime}
	</span>
</div>
