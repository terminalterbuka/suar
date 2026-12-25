<script lang="ts">
	import { X } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';

	let {
		open,
		title,
		subtitle = '',
		onClose,
		ranges = [],
		selectedRange = '',
		onSelectRange,
		series = [],
		onToggleSeries,
		children
	}: {
		open: boolean;
		title: string;
		subtitle?: string;
		onClose: () => void;
		ranges?: Array<{ value: string; label: string }>;
		selectedRange?: string;
		onSelectRange?: (range: string) => void;
		series?: Array<{ key: string; label: string; colorClass: string; visible: boolean }>;
		onToggleSeries?: (key: string) => void;
		children: import('svelte').Snippet;
	} = $props();

	const uid = $props.id();
	const titleId = $derived(`${uid}-chart-expand-title`);

	const showRanges = $derived(ranges.length > 0 && Boolean(onSelectRange));
	const showSeries = $derived(series.length > 0 && Boolean(onToggleSeries));
	const showToolbar = $derived(showRanges || showSeries);

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (!open) return;
		if (event.key === 'Escape') {
			event.preventDefault();
			onClose();
		}
	}
</script>

<ModalShell
	{open}
	{title}
	{titleId}
	descriptionText={subtitle ?? undefined}
	size="6xl"
	panelClass="max-h-[90vh] overflow-y-auto"
	closeOnBackdrop={true}
	closeLabel="Close expanded chart"
	testId="chart-expand-modal-root"
	{onClose}
>

			{#if showToolbar}
				<div
					class="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-muted/20 px-5 py-2.5"
					data-testid="chart-expand-toolbar"
				>
					{#if showRanges && onSelectRange}
						<div
							role="group"
							aria-label="Time range"
							class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5"
						>
							{#each ranges as r (r.value)}
								{@const active = r.value === selectedRange}
								<button
									type="button"
									aria-pressed={active}
									onclick={() => onSelectRange(r.value)}
									class={`rounded-xs px-2 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
										active
											? 'bg-background text-foreground shadow-xs'
											: 'text-muted-foreground hover:text-foreground'
									}`}
								>
									{r.label}
								</button>
							{/each}
						</div>
					{/if}

					{#if showSeries && onToggleSeries}
						<div
							role="group"
							aria-label="Chart series"
							class="flex flex-wrap items-center gap-1.5"
						>
							{#each series as s (s.key)}
								<button
									type="button"
									aria-pressed={s.visible}
									onclick={() => onToggleSeries(s.key)}
									class={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
										s.visible
											? 'border-border bg-background text-foreground hover:bg-accent/50'
											: 'border-border/60 bg-muted/40 text-muted-foreground line-through opacity-60 hover:opacity-80'
									}`}
								>
									<span
										class={`size-2 shrink-0 rounded-full ${s.colorClass} ${s.visible ? '' : 'opacity-40'}`}
										aria-hidden="true"
									></span>
									<span>{s.label}</span>
								</button>
							{/each}
						</div>
					{/if}
				</div>
			{/if}

			<div class="p-5">
				{@render children()}
			</div>
</ModalShell>
