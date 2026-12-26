<script lang="ts">
	import {
		Maximize2,
		Minimize2,
		Minus,
		Pause,
		Play,
		Plus,
		RotateCcw
	} from '@lucide/svelte';
	import type {
		RadarGroup,
		RadarLabelMode,
		RadarRingMode,
		RadarStatusFilter,
		RadarSummary
	} from '$lib/api/radar';

	interface Props {
		groups: RadarGroup[];
		summary: RadarSummary;
		groupId: number | null;
		ringMode: RadarRingMode;
		statusFilter: RadarStatusFilter;
		labelMode: RadarLabelMode;
		paused: boolean;
		zoom: number;
		isFullscreen?: boolean;
		onGroupChange?: (groupId: number | null) => void;
		onRingModeChange?: (mode: RadarRingMode) => void;
		onStatusFilterChange?: (status: RadarStatusFilter) => void;
		onLabelModeChange?: (mode: RadarLabelMode) => void;
		onTogglePaused?: () => void;
		onZoomIn?: () => void;
		onZoomOut?: () => void;
		onResetView?: () => void;
		onToggleFullscreen?: () => void;
		extraControls?: import('svelte').Snippet;
	}

	let {
		groups,
		summary,
		groupId,
		ringMode,
		statusFilter,
		labelMode,
		paused,
		zoom,
		isFullscreen = false,
		onGroupChange,
		onRingModeChange,
		onStatusFilterChange,
		onLabelModeChange,
		onTogglePaused,
		onZoomIn,
		onZoomOut,
		onResetView,
		onToggleFullscreen,
		extraControls
	}: Props = $props();

	const zoomPercent = $derived(`${Math.round(zoom * 100)}%`);

	function toggleSummaryStatus(target: 'online' | 'warning' | 'offline' | 'unknown') {
		onStatusFilterChange?.(statusFilter === target ? 'all' : target);
	}

	function handleGroupSelect(event: Event) {
		const raw = (event.currentTarget as HTMLSelectElement).value;
		onGroupChange?.(raw === '' ? null : Number(raw));
	}

	function handleRingSelect(event: Event) {
		const raw = (event.currentTarget as HTMLSelectElement).value as RadarRingMode;
		onRingModeChange?.(raw);
	}

	function handleStatusSelect(event: Event) {
		const raw = (event.currentTarget as HTMLSelectElement).value as RadarStatusFilter;
		onStatusFilterChange?.(raw);
	}

	function handleLabelSelect(event: Event) {
		const raw = (event.currentTarget as HTMLSelectElement).value as RadarLabelMode;
		onLabelModeChange?.(raw);
	}
</script>

<div
	class="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-card/90 px-3 py-2 shadow-sm backdrop-blur-sm"
	data-testid="radar-toolbar"
>
	<!-- Left: Filters & Ring Mode -->
	<div class="flex flex-wrap items-center gap-2">
		<label class="sr-only" for="radar-group-filter">Group filter</label>
		<select
			id="radar-group-filter"
			class="h-8 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="radar-group-select"
			value={groupId === null ? '' : String(groupId)}
			onchange={handleGroupSelect}
		>
			<option value="">All Groups</option>
			{#each groups as group (group.id)}
				<option value={String(group.id)}>{group.name}</option>
			{/each}
		</select>

		<label class="sr-only" for="radar-ring-mode">Ring mode</label>
		<select
			id="radar-ring-mode"
			class="h-8 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="radar-ring-select"
			value={ringMode}
			onchange={handleRingSelect}
		>
			<option value="latency">Ring: Latency</option>
			<option value="pressure">Ring: Pressure</option>
		</select>

		<label class="sr-only" for="radar-status-filter">Status filter</label>
		<select
			id="radar-status-filter"
			class="h-8 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="radar-status-select"
			value={statusFilter}
			onchange={handleStatusSelect}
		>
			<option value="all">All Status</option>
			<option value="issues">Issues Only</option>
			<option value="online">Online</option>
			<option value="warning">Warning</option>
			<option value="offline">Offline</option>
			<option value="unknown">Unknown</option>
		</select>
	</div>

	<!-- Center: Clickable Summary Pill -->
	<div
		class="flex flex-wrap items-center gap-1 rounded-full border border-border bg-background/80 px-2.5 py-1 text-xs font-medium tabular-nums"
		data-testid="radar-summary-pill"
		role="group"
		aria-label="Fleet status summary"
	>
		<button
			type="button"
			class="rounded-full px-1.5 py-0.5 transition-colors hover:bg-muted {statusFilter === 'online'
				? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
				: 'text-emerald-700 dark:text-emerald-400'}"
			data-testid="radar-summary-online"
			aria-pressed={statusFilter === 'online'}
			onclick={() => toggleSummaryStatus('online')}
		>
			{summary.online} Online
		</button>
		<span class="text-muted-foreground" aria-hidden="true">•</span>
		<button
			type="button"
			class="rounded-full px-1.5 py-0.5 transition-colors hover:bg-muted {statusFilter === 'warning'
				? 'bg-amber-500/15 text-amber-800 dark:text-amber-400'
				: 'text-amber-800 dark:text-amber-400'}"
			data-testid="radar-summary-warning"
			aria-pressed={statusFilter === 'warning'}
			onclick={() => toggleSummaryStatus('warning')}
		>
			{summary.warning} Warning
		</button>
		<span class="text-muted-foreground" aria-hidden="true">•</span>
		<button
			type="button"
			class="rounded-full px-1.5 py-0.5 transition-colors hover:bg-muted {statusFilter === 'offline'
				? 'bg-destructive/15 text-destructive'
				: 'text-destructive'}"
			data-testid="radar-summary-offline"
			aria-pressed={statusFilter === 'offline'}
			onclick={() => toggleSummaryStatus('offline')}
		>
			{summary.offline} Offline
		</button>
		{#if summary.unknown > 0}
			<span class="text-muted-foreground" aria-hidden="true">•</span>
			<button
				type="button"
				class="rounded-full px-1.5 py-0.5 transition-colors hover:bg-muted {statusFilter === 'unknown'
					? 'bg-muted text-foreground'
					: 'text-muted-foreground'}"
				data-testid="radar-summary-unknown"
				aria-pressed={statusFilter === 'unknown'}
				onclick={() => toggleSummaryStatus('unknown')}
			>
				{summary.unknown} Unknown
			</button>
		{/if}
	</div>

	<!-- Right: Live/Pause, Labels, Zoom, NOC Fullscreen -->
	<div class="flex flex-wrap items-center gap-1.5">
		<button
			type="button"
			class="inline-flex h-8 items-center gap-1.5 rounded-md border border-input bg-background px-2.5 text-xs font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="radar-live-toggle"
			aria-pressed={!paused}
			onclick={() => onTogglePaused?.()}
		>
			{#if paused}
				<Play class="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
				<span>Paused</span>
			{:else}
				<span class="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true"></span>
				<Pause class="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
				<span>Live</span>
			{/if}
		</button>

		<label class="sr-only" for="radar-label-mode">Labels mode</label>
		<select
			id="radar-label-mode"
			class="h-8 rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="radar-label-select"
			value={labelMode}
			onchange={handleLabelSelect}
		>
			<option value="auto">Labels: Auto</option>
			<option value="all">Labels: All</option>
			<option value="off">Labels: Off</option>
		</select>

		<div class="inline-flex h-8 items-center rounded-md border border-input bg-background">
			<button
				type="button"
				class="inline-flex h-full w-7 items-center justify-center rounded-l-md text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				data-testid="radar-zoom-out"
				aria-label="Zoom out"
				onclick={() => onZoomOut?.()}
			>
				<Minus class="h-3.5 w-3.5" aria-hidden="true" />
			</button>
			<span
				class="min-w-[44px] text-center text-xs font-medium tabular-nums text-foreground"
				data-testid="radar-zoom-value"
			>
				{zoomPercent}
			</span>
			<button
				type="button"
				class="inline-flex h-full w-7 items-center justify-center text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				data-testid="radar-zoom-in"
				aria-label="Zoom in"
				onclick={() => onZoomIn?.()}
			>
				<Plus class="h-3.5 w-3.5" aria-hidden="true" />
			</button>
			<button
				type="button"
				class="inline-flex h-full w-7 items-center justify-center rounded-r-md border-l border-input text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				data-testid="radar-zoom-reset"
				aria-label="Reset zoom and pan"
				onclick={() => onResetView?.()}
			>
				<RotateCcw class="h-3 w-3" aria-hidden="true" />
			</button>
		</div>

		<button
			type="button"
			class="inline-flex h-8 items-center gap-1.5 rounded-md border border-input bg-background px-2.5 text-xs font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
			data-testid="radar-fullscreen-toggle"
			aria-pressed={isFullscreen}
			onclick={() => onToggleFullscreen?.()}
		>
			{#if isFullscreen}
				<Minimize2 class="h-3.5 w-3.5" aria-hidden="true" />
				<span class="hidden sm:inline">Exit NOC</span>
			{:else}
				<Maximize2 class="h-3.5 w-3.5" aria-hidden="true" />
				<span class="hidden sm:inline">NOC</span>
			{/if}
		</button>

		{#if extraControls}
			{@render extraControls()}
		{/if}
	</div>
</div>
