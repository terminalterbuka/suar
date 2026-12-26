<script lang="ts">
	import { page } from '$app/state';
	import { onDestroy, onMount } from 'svelte';
	import { AlertCircle, RefreshCw, Volume2, VolumeX } from '@lucide/svelte';
	import {
		ApiError,
		type CurrentUserWithPermissions
	} from '$lib/api/client';
	import {
		fetchRadarSnapshot,
		type RadarLabelMode,
		type RadarRingMode,
		type RadarSnapshot,
		type RadarStatusFilter
	} from '$lib/api/radar';
	import { hasPermission } from '$lib/auth/permissions';
	import NotificationBell from '$lib/components/notifications/NotificationBell.svelte';
	import RadarCanvas from '$lib/components/radar/RadarCanvas.svelte';
	import RadarInspector from '$lib/components/radar/RadarInspector.svelte';
	import RadarToolbar from '$lib/components/radar/RadarToolbar.svelte';
	import { notificationsStore } from '$lib/stores/notifications.svelte';

	const PREFS_STORAGE_KEY = 'suar.radar.prefs.v1';
	const DEFAULT_POLL_MS = 30_000;
	const MIN_POLL_MS = 15_000;
	const MAX_POLL_MS = 60_000;

	const currentUser = $derived(
		(page.data?.user as CurrentUserWithPermissions | null | undefined) ?? null
	);
	const canRead = $derived(hasPermission(currentUser, 'servers.read'));
	const canConnect = $derived(hasPermission(currentUser, 'servers.connect'));

	let snapshot = $state<RadarSnapshot | null>(null);
	let loading = $state(false);
	let refreshing = $state(false);
	let initialError = $state<string | null>(null);
	let refreshError = $state<string | null>(null);

	let groupId = $state<number | null>(null);
	let statusFilter = $state<RadarStatusFilter>('all');
	let ringMode = $state<RadarRingMode>('latency');
	let labelMode = $state<RadarLabelMode>('auto');
	let paused = $state(false);
	let zoom = $state(1);
	let selectedId = $state<number | null>(null);
	let isFullscreen = $state(false);
	let isNocOverlay = $state(false);
	let tabHidden = $state(false);

	let containerEl: HTMLDivElement | null = $state(null);
	let canvasRef: RadarCanvas | null = $state(null);
	let activeController: AbortController | null = null;
	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let pollIntervalMs = $state(DEFAULT_POLL_MS);
	let destroyed = false;

	const nodes = $derived(snapshot?.nodes ?? []);
	const groups = $derived(snapshot?.groups ?? []);
	const summary = $derived(
		snapshot?.summary ?? { total: 0, online: 0, warning: 0, offline: 0, paused: 0, unknown: 0 }
	);
	const selectedNode = $derived(
		selectedId !== null ? nodes.find((n) => n.id === selectedId) ?? null : null
	);

	function loadPrefs() {
		if (typeof window === 'undefined' || !window.localStorage) return;
		try {
			const raw = window.localStorage.getItem(PREFS_STORAGE_KEY);
			if (!raw) return;
			const parsed = JSON.parse(raw) as { ringMode?: unknown; labelMode?: unknown };
			if (parsed.ringMode === 'latency' || parsed.ringMode === 'pressure') {
				ringMode = parsed.ringMode;
			}
			if (
				parsed.labelMode === 'auto' ||
				parsed.labelMode === 'all' ||
				parsed.labelMode === 'off'
			) {
				labelMode = parsed.labelMode;
			}
		} catch {
			// Ignore malformed or unavailable localStorage.
		}
	}

	function savePrefs() {
		if (typeof window === 'undefined' || !window.localStorage) return;
		try {
			window.localStorage.setItem(
				PREFS_STORAGE_KEY,
				JSON.stringify({ ringMode, labelMode })
			);
		} catch {
			// Ignore quota or privacy mode errors.
		}
	}

	function clampPollMs(intervalSeconds?: number): number {
		if (!intervalSeconds || !Number.isFinite(intervalSeconds) || intervalSeconds <= 0) {
			return DEFAULT_POLL_MS;
		}
		return Math.min(MAX_POLL_MS, Math.max(MIN_POLL_MS, intervalSeconds * 1000));
	}

	function schedulePolling(nextMs: number) {
		pollIntervalMs = nextMs;
		if (pollTimer !== null) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
		if (destroyed || !canRead) return;
		pollTimer = setInterval(() => {
			if (paused || tabHidden || loading || refreshing) return;
			void loadSnapshot({ background: true });
		}, nextMs);
	}

	async function loadSnapshot(options: { background?: boolean } = {}) {
		if (!canRead || destroyed) return;
		const isBg = options.background === true;

		if (activeController) {
			activeController.abort();
		}
		const controller = new AbortController();
		activeController = controller;

		if (isBg) {
			refreshing = true;
		} else {
			loading = true;
			initialError = null;
		}

		try {
			const data = await fetchRadarSnapshot(
				{
					groupId: groupId ?? undefined,
					status: statusFilter
				},
				{
					signal: controller.signal,
					background: isBg
				}
			);
			if (destroyed || controller.signal.aborted) return;

			snapshot = data;
			refreshError = null;
			initialError = null;

			// Sync selection: clear cleanly if selected server dropped out due to filters.
			if (selectedId !== null && !data.nodes.some((n) => n.id === selectedId)) {
				selectedId = null;
			}

			const desiredMs = clampPollMs(data.poller?.intervalSeconds);
			if (desiredMs !== pollIntervalMs) {
				schedulePolling(desiredMs);
			}
		} catch (err) {
			if (destroyed || controller.signal.aborted) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			const msg = err instanceof ApiError ? err.message : 'Unable to load radar snapshot.';
			if (snapshot) {
				refreshError = msg;
			} else {
				initialError = msg;
			}
		} finally {
			if (activeController === controller) {
				activeController = null;
			}
			if (!destroyed) {
				loading = false;
				refreshing = false;
			}
		}
	}

	function handleGroupChange(next: number | null) {
		groupId = next;
		void loadSnapshot();
	}

	function handleStatusFilterChange(next: RadarStatusFilter) {
		statusFilter = next;
		void loadSnapshot();
	}

	function handleRingModeChange(next: RadarRingMode) {
		ringMode = next;
		savePrefs();
	}

	function handleLabelModeChange(next: RadarLabelMode) {
		labelMode = next;
		savePrefs();
	}

	function handleTogglePaused() {
		paused = !paused;
	}

	function handleZoomIn() {
		canvasRef?.zoomIn();
	}

	function handleZoomOut() {
		canvasRef?.zoomOut();
	}

	function handleResetView() {
		canvasRef?.resetView();
	}

	async function handleToggleFullscreen() {
		if (isNocOverlay) {
			isNocOverlay = false;
			isFullscreen = false;
			return;
		}
		if (typeof document !== 'undefined' && document.fullscreenElement) {
			try {
				await document.exitFullscreen();
			} catch {
				// Ignore exit errors.
			}
			isFullscreen = false;
			return;
		}
		if (containerEl && typeof containerEl.requestFullscreen === 'function') {
			try {
				await containerEl.requestFullscreen();
				isFullscreen = true;
				return;
			} catch {
				// Fall back to full-viewport overlay.
			}
		}
		isNocOverlay = true;
		isFullscreen = true;
	}

	function handleFullscreenChange() {
		if (typeof document === 'undefined') return;
		const active = Boolean(document.fullscreenElement);
		if (!isNocOverlay) {
			isFullscreen = active;
		}
	}

	function handleVisibilityChange() {
		tabHidden = typeof document !== 'undefined' ? document.hidden : false;
	}

	function handleWindowKeyDown(event: KeyboardEvent) {
		if (event.key !== 'Escape') return;
		if (selectedId !== null) {
			selectedId = null;
			return;
		}
		if (isNocOverlay) {
			isNocOverlay = false;
			isFullscreen = false;
		}
	}

	onMount(() => {
		loadPrefs();
		tabHidden = typeof document !== 'undefined' ? document.hidden : false;
		document.addEventListener('visibilitychange', handleVisibilityChange);
		document.addEventListener('fullscreenchange', handleFullscreenChange);
		window.addEventListener('keydown', handleWindowKeyDown);
		if (canRead) {
			void loadSnapshot();
			schedulePolling(DEFAULT_POLL_MS);
		}
	});

	$effect(() => {
		notificationsStore.setRadarFullscreen(isFullscreen);
	});

	onDestroy(() => {
		destroyed = true;
		notificationsStore.setRadarFullscreen(false);
		if (pollTimer !== null) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
		if (activeController) {
			activeController.abort();
			activeController = null;
		}
		if (typeof document !== 'undefined') {
			document.removeEventListener('visibilitychange', handleVisibilityChange);
			document.removeEventListener('fullscreenchange', handleFullscreenChange);
		}
		if (typeof window !== 'undefined') {
			window.removeEventListener('keydown', handleWindowKeyDown);
		}
	});
</script>

<svelte:head>
	<title>Radar — Suar</title>
</svelte:head>

{#if !canRead}
	<div class="mx-auto max-w-xl py-12 text-center" data-testid="radar-access-denied">
		<h1 class="text-lg font-semibold text-foreground">Access denied</h1>
		<p class="mt-2 text-sm text-muted-foreground">
			You do not have permission to view the fleet radar.
		</p>
	</div>
{:else}
	<div
		bind:this={containerEl}
		class="flex flex-col gap-3 {isNocOverlay
			? 'fixed inset-0 z-50 h-screen w-screen bg-background p-3'
			: 'h-[calc(100vh-5rem)] min-h-[540px]'}"
		data-testid="radar-page"
		data-noc-overlay={isNocOverlay ? 'true' : 'false'}
	>
		<RadarToolbar
			{groups}
			{summary}
			{groupId}
			{ringMode}
			{statusFilter}
			{labelMode}
			{paused}
			{zoom}
			{isFullscreen}
			onGroupChange={handleGroupChange}
			onRingModeChange={handleRingModeChange}
			onStatusFilterChange={handleStatusFilterChange}
			onLabelModeChange={handleLabelModeChange}
			onTogglePaused={handleTogglePaused}
			onZoomIn={handleZoomIn}
			onZoomOut={handleZoomOut}
			onResetView={handleResetView}
			onToggleFullscreen={handleToggleFullscreen}
		>
			{#snippet extraControls()}
				{#if isFullscreen}
					{#if notificationsStore.reconnecting}
						<span
							role="status"
							data-testid="radar-reconnecting-pill"
							class="inline-flex h-8 items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 text-xs font-medium text-amber-800 dark:text-amber-300"
						>
							<span class="size-2 rounded-full bg-amber-500" aria-hidden="true"></span>
							Live feed reconnecting…
						</span>
					{/if}

					{#if notificationsStore.sound.needsArming}
						<button
							type="button"
							data-testid="radar-arm-audio-pill"
							onclick={() => void notificationsStore.armSound()}
							class="inline-flex h-8 items-center gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/20 px-2.5 text-xs font-medium text-amber-900 transition-colors hover:bg-amber-500/30 dark:text-amber-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							<Volume2 class="size-3.5" aria-hidden="true" />
							Click anywhere to arm audio
						</button>
					{:else if notificationsStore.sound.supported}
						<button
							type="button"
							data-testid="radar-audio-toggle"
							aria-pressed={notificationsStore.sound.enabled}
							aria-label={notificationsStore.sound.enabled ? 'Mute alert audio' : 'Enable alert audio'}
							onclick={() =>
								void notificationsStore.setSoundEnabled(!notificationsStore.sound.enabled)}
							class="inline-flex h-8 items-center gap-1.5 rounded-md border border-input bg-background px-2.5 text-xs font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							{#if notificationsStore.sound.enabled}
								<Volume2 class="size-3.5 text-emerald-500" aria-hidden="true" />
								<span class="hidden sm:inline">Armed</span>
							{:else}
								<VolumeX class="size-3.5 text-muted-foreground" aria-hidden="true" />
								<span class="hidden sm:inline">Muted</span>
							{/if}
						</button>
					{/if}

					<NotificationBell compact popoverClass="z-50" />
				{/if}
			{/snippet}
		</RadarToolbar>

		{#if refreshError}
			<div
				class="flex items-center justify-between gap-2 rounded-lg border border-amber-700/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
				data-testid="radar-refresh-error"
				role="status"
			>
				<span class="flex items-center gap-1.5">
					<AlertCircle class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
					Showing last known data — {refreshError}
				</span>
				<button
					type="button"
					class="inline-flex items-center gap-1 rounded border border-amber-700/35 bg-background/80 px-2 py-0.5 font-medium text-foreground hover:bg-muted"
					data-testid="radar-retry-button"
					onclick={() => void loadSnapshot({ background: true })}
				>
					<RefreshCw class="h-3 w-3" aria-hidden="true" />
					Retry
				</button>
			</div>
		{/if}

		{#if initialError && !snapshot}
			<div
				class="flex flex-1 flex-col items-center justify-center gap-3 rounded-xl border border-border bg-card p-6 text-center"
				data-testid="radar-initial-error"
			>
				<AlertCircle class="h-6 w-6 text-destructive" aria-hidden="true" />
				<p class="text-sm font-medium text-foreground">{initialError}</p>
				<button
					type="button"
					class="inline-flex h-8 items-center gap-1.5 rounded-md border border-input bg-background px-3 text-xs font-medium text-foreground hover:bg-muted"
					onclick={() => void loadSnapshot()}
				>
					<RefreshCw class="h-3.5 w-3.5" aria-hidden="true" />
					Retry
				</button>
			</div>
		{:else}
			<div class="relative min-h-0 flex-1">
				<RadarCanvas
					bind:this={canvasRef}
					{nodes}
					{ringMode}
					{labelMode}
					{paused}
					poller={snapshot?.poller ?? null}
					{selectedId}
					{zoom}
					onSelect={(id) => (selectedId = id)}
					onZoomChange={(next) => (zoom = next)}
				/>

				{#if selectedNode}
					<RadarInspector
						node={selectedNode}
						{canConnect}
						onClose={() => (selectedId = null)}
					/>
				{/if}
			</div>
		{/if}
	</div>
{/if}
