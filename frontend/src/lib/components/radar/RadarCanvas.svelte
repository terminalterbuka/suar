<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { Radar } from '@lucide/svelte';
	import type {
		RadarLabelMode,
		RadarNode,
		RadarPollerStatus,
		RadarRingMode,
		RadarVisualState
	} from '$lib/api/radar';
	import {
		RADAR_GEOMETRY,
		clusterRadarNodes,
		computePressurePercent,
		computeRadarLayout,
		computeVisibleLabels,
		type RadarCluster,
		type RadarLabelPlacement,
		type RadarLabelSide,
		type RadarRenderItem
	} from '$lib/radar';

	const MIN_ZOOM = 0.6;
	const MAX_ZOOM = 3.0;
	const ZOOM_STEP = 0.25;
	const CLUSTER_EXPAND_ZOOM = 1.8;
	const VIEWBOX_HALF = 430;

	interface Props {
		nodes: RadarNode[];
		ringMode: RadarRingMode;
		labelMode: RadarLabelMode;
		paused?: boolean;
		poller?: RadarPollerStatus | null;
		selectedId?: number | null;
		zoom?: number;
		sweepDurationSec?: number;
		onSelect?: (nodeId: number | null) => void;
		onZoomChange?: (zoom: number) => void;
	}

	let {
		nodes,
		ringMode,
		labelMode,
		paused = false,
		poller = null,
		selectedId = null,
		zoom = 1,
		sweepDurationSec = 7,
		onSelect,
		onZoomChange
	}: Props = $props();

	let internalZoom = $state(1);
	let panX = $state(0);
	let panY = $state(0);
	let hoveredId = $state<number | null>(null);
	let tabHidden = $state(false);
	let containerEl: HTMLDivElement | null = null;

	// Sync controlled zoom prop cleanly while keeping clamped bounds.
	$effect(() => {
		internalZoom = clampZoom(zoom);
	});

	let activePointers = new Map<number, { x: number; y: number }>();
	let dragMoved = false;
	let dragOrigin = { x: 0, y: 0, panX: 0, panY: 0 };
	let pinchStartDist = 0;
	let pinchStartZoom = 1;

	function clampZoom(value: number): number {
		if (!Number.isFinite(value)) return 1;
		return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Number(value.toFixed(2))));
	}

	function setZoom(next: number) {
		const clamped = clampZoom(next);
		internalZoom = clamped;
		onZoomChange?.(clamped);
	}

	export function resetView() {
		panX = 0;
		panY = 0;
		setZoom(1);
	}

	export function zoomIn() {
		setZoom(internalZoom + ZOOM_STEP);
	}

	export function zoomOut() {
		setZoom(internalZoom - ZOOM_STEP);
	}

	const animationsPaused = $derived(paused || tabHidden);

	const layout = $derived(
		computeRadarLayout(nodes, {
			ringMode,
			sweepDurationSec
		})
	);

	const renderItems = $derived(
		clusterRadarNodes(layout, {
			zoom: internalZoom,
			selectedId,
			sweepDurationSec
		})
	);

	const visibleLabels = $derived(
		computeVisibleLabels(renderItems, {
			mode: labelMode,
			selectedId,
			hoveredId
		})
	);

	const labelById = $derived.by(() => {
		const map = new Map<string, RadarLabelPlacement>();
		for (const label of visibleLabels) {
			map.set(label.itemId, label);
		}
		return map;
	});

	const focusedItem = $derived.by(() => {
		if (selectedId !== null) {
			const match = renderItems.find(
				(it) => it.kind === 'node' && it.node.node.id === selectedId
			);
			if (match) return match;
		}
		if (hoveredId !== null) {
			return (
				renderItems.find((it) => it.kind === 'node' && it.node.node.id === hoveredId) ?? null
			);
		}
		return null;
	});

	const selectedItem = $derived(
		selectedId !== null
			? renderItems.find((it) => it.kind === 'node' && it.node.node.id === selectedId) ?? null
			: null
	);

	const hubSubStatus = $derived.by(() => {
		if (paused) return 'Paused';
		if (!poller || !poller.enabled) return 'Poller Idle';
		if (poller.status === 'running') return 'Active • Polling';
		return 'Poller Idle';
	});

	// Sweep wedge path starting at 12 o'clock (-90°) spanning 48° trailing counterclockwise.
	const sweepWedgePath = $derived.by(() => {
		const r = RADAR_GEOMETRY.maxRadius;
		const startRad = (-90 - 48) * (Math.PI / 180);
		const endRad = -90 * (Math.PI / 180);
		const x1 = Math.cos(startRad) * r;
		const y1 = Math.sin(startRad) * r;
		const x2 = Math.cos(endRad) * r;
		const y2 = Math.sin(endRad) * r;
		return `M 0 0 L ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)} Z`;
	});

	function formatPrimaryMetric(node: RadarNode): string {
		if (ringMode === 'latency') {
			if (node.sshLatencyMs === null) return 'N/A';
			return `${Math.round(node.sshLatencyMs)} ms`;
		}
		const pressure = computePressurePercent(node);
		if (pressure === null) return 'N/A';
		return `${Math.round(pressure)}%`;
	}

	function blipAriaLabel(node: RadarNode, state: RadarVisualState): string {
		const metric = ringMode === 'latency' ? 'latency' : 'pressure';
		return `${node.name}, status ${state}, ${metric} ${formatPrimaryMetric(node)}`;
	}

	function clusterAriaLabel(cluster: RadarCluster): string {
		return `Cluster of ${cluster.count} servers, worst status ${cluster.worstVisualState}. Activate to zoom in.`;
	}

	function labelCoords(
		x: number,
		y: number,
		side: RadarLabelSide
	): { tx: number; ty: number; anchor: 'start' | 'end' | 'middle' } {
		switch (side) {
			case 'right':
				return { tx: x + 15, ty: y + 4, anchor: 'start' };
			case 'left':
				return { tx: x - 15, ty: y + 4, anchor: 'end' };
			case 'top':
				return { tx: x, ty: y - 16, anchor: 'middle' };
			case 'bottom':
				return { tx: x, ty: y + 22, anchor: 'middle' };
		}
	}

	function shouldShowHost(item: RadarRenderItem, visualState: RadarVisualState): boolean {
		if (item.kind !== 'node') return false;
		const id = item.node.node.id;
		return (
			id === selectedId ||
			id === hoveredId ||
			visualState === 'warning' ||
			visualState === 'critical' ||
			visualState === 'offline'
		);
	}

	function handleVisibilityChange() {
		tabHidden = document.hidden;
	}

	onMount(() => {
		tabHidden = typeof document !== 'undefined' ? document.hidden : false;
		document.addEventListener('visibilitychange', handleVisibilityChange);
	});

	onDestroy(() => {
		if (typeof document !== 'undefined') {
			document.removeEventListener('visibilitychange', handleVisibilityChange);
		}
	});

	function handlePointerDown(event: PointerEvent) {
		activePointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
		if (activePointers.size === 1) {
			dragMoved = false;
			dragOrigin = { x: event.clientX, y: event.clientY, panX, panY };
		} else if (activePointers.size === 2) {
			const [p1, p2] = Array.from(activePointers.values());
			pinchStartDist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
			pinchStartZoom = internalZoom;
			dragMoved = true;
		}
	}

	function handlePointerMove(event: PointerEvent) {
		if (!activePointers.has(event.pointerId)) return;
		activePointers.set(event.pointerId, { x: event.clientX, y: event.clientY });

		if (activePointers.size === 2 && pinchStartDist > 0) {
			const [p1, p2] = Array.from(activePointers.values());
			const dist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
			if (dist > 0) {
				setZoom(pinchStartZoom * (dist / pinchStartDist));
			}
			return;
		}

		if (activePointers.size === 1) {
			const dx = event.clientX - dragOrigin.x;
			const dy = event.clientY - dragOrigin.y;
			if (!dragMoved && Math.hypot(dx, dy) > 4) {
				dragMoved = true;
			}
			if (dragMoved) {
				panX = dragOrigin.panX + dx;
				panY = dragOrigin.panY + dy;
			}
		}
	}

	function handlePointerUp(event: PointerEvent) {
		activePointers.delete(event.pointerId);
		if (activePointers.size < 2) {
			pinchStartDist = 0;
		}
	}

	function handleCanvasClick(event: MouseEvent) {
		if (dragMoved) {
			dragMoved = false;
			return;
		}
		const target = event.target as Element | null;
		if (target && target.closest('[data-radar-interactive="true"]')) {
			return;
		}
		onSelect?.(null);
	}

	function handleWheel(event: WheelEvent) {
		event.preventDefault();
		const delta = event.deltaY < 0 ? ZOOM_STEP : -ZOOM_STEP;
		setZoom(internalZoom + delta);
	}

	function handleNodeActivate(nodeId: number, event: Event) {
		event.stopPropagation();
		onSelect?.(nodeId);
	}

	function handleClusterActivate(cluster: RadarCluster, event: Event) {
		event.stopPropagation();
		const nextZoom = clampZoom(Math.max(internalZoom, CLUSTER_EXPAND_ZOOM));
		panX = -cluster.x * nextZoom;
		panY = -cluster.y * nextZoom;
		setZoom(nextZoom);
	}

	function handleCanvasKeyDown(event: KeyboardEvent) {
		const target = event.target as HTMLElement | null;
		if (
			target &&
			(target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT')
		) {
			return;
		}
		if (event.key === 'Escape') {
			if (selectedId !== null) {
				event.stopPropagation();
				onSelect?.(null);
			}
			return;
		}
		if (event.key === '+' || event.key === '=') {
			event.preventDefault();
			zoomIn();
			return;
		}
		if (event.key === '-') {
			event.preventDefault();
			zoomOut();
			return;
		}
		if (event.key === '0') {
			event.preventDefault();
			resetView();
		}
	}

	function handleItemKeyDown(item: RadarRenderItem, event: KeyboardEvent) {
		if (event.key === 'Enter' || event.key === ' ') {
			event.preventDefault();
			if (item.kind === 'node') {
				handleNodeActivate(item.node.node.id, event);
			} else {
				handleClusterActivate(item, event);
			}
		}
	}

	function ringAxisLabel(label: string): string {
		return label === 'Offline / N/A' ? 'Offline' : label;
	}
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
<div
	bind:this={containerEl}
	class="radar-shell relative h-full w-full overflow-hidden rounded-xl border border-border select-none"
	data-testid="radar-canvas"
	data-ring-mode={ringMode}
	data-label-mode={labelMode}
	data-animations-paused={animationsPaused ? 'true' : 'false'}
	role="application"
	tabindex="0"
	aria-label="Suar Fleet Radar Canvas"
	onpointerdown={handlePointerDown}
	onpointermove={handlePointerMove}
	onpointerup={handlePointerUp}
	onpointercancel={handlePointerUp}
	onclick={handleCanvasClick}
	onwheel={handleWheel}
	onkeydown={handleCanvasKeyDown}
>
	<svg
		class="h-full w-full touch-none"
		viewBox="{-VIEWBOX_HALF} {-VIEWBOX_HALF} {VIEWBOX_HALF * 2} {VIEWBOX_HALF * 2}"
		preserveAspectRatio="xMidYMid meet"
	>
		<defs>
			<linearGradient id="radar-sweep-grad" x1="0%" y1="0%" x2="100%" y2="100%">
				<stop offset="0%" stop-color="var(--radar-sweep)" stop-opacity="0" />
				<stop offset="100%" stop-color="var(--radar-sweep)" stop-opacity="0.24" />
			</linearGradient>
		</defs>

		<g
			class="radar-viewport"
			style="transform: translate({panX}px, {panY}px) scale({internalZoom}); transform-origin: 0 0;"
		>
			<!-- Concentric range rings -->
			{#each layout.rings as ring (ring.index)}
				<circle
					cx="0"
					cy="0"
					r={ring.outerRadius}
					fill="none"
					stroke="var(--radar-ring-stroke)"
					stroke-width={ring.index === 3 ? '1.2' : '1'}
					stroke-dasharray={ring.index === 3 ? '4 4' : undefined}
					data-testid="radar-ring-{ring.index}"
				/>
			{/each}

			<!-- Sector dividers & outer labels -->
			{#each layout.sectors as sector (sector.key)}
				{@const startRad = sector.startAngleDeg * (Math.PI / 180)}
				{@const midRad = sector.midAngleDeg * (Math.PI / 180)}
				{@const labelR = RADAR_GEOMETRY.maxRadius + 24}
				{#if layout.showDividers}
					<line
						x1={Math.cos(startRad) * RADAR_GEOMETRY.hubRadius}
						y1={Math.sin(startRad) * RADAR_GEOMETRY.hubRadius}
						x2={Math.cos(startRad) * RADAR_GEOMETRY.maxRadius}
						y2={Math.sin(startRad) * RADAR_GEOMETRY.maxRadius}
						stroke="var(--radar-divider)"
						stroke-width="1"
						data-testid="radar-sector-divider"
					/>
				{/if}
				<text
					x={Math.cos(midRad) * labelR}
					y={Math.sin(midRad) * labelR}
					text-anchor="middle"
					dominant-baseline="middle"
					class="radar-sector-label"
					data-testid="radar-sector-label"
				>
					{sector.label.toUpperCase()}
				</text>
			{/each}

			<!-- Vertical axis ring labels -->
			{#each layout.rings as ring (ring.index)}
				<text
					x="0"
					y={-(ring.outerRadius - 10)}
					text-anchor="middle"
					class="radar-axis-label"
					data-testid="radar-ring-label-{ring.index}"
				>
					{ringAxisLabel(ring.label)}
				</text>
			{/each}

			<!-- Pure-CSS rotating radar sweep beam -->
			<g
				class="radar-sweep"
				style="animation-duration: {sweepDurationSec}s;"
				aria-hidden="true"
			>
				<path d={sweepWedgePath} fill="url(#radar-sweep-grad)" />
				<line
					x1="0"
					y1={-RADAR_GEOMETRY.hubRadius}
					x2="0"
					y2={-RADAR_GEOMETRY.maxRadius}
					stroke="var(--radar-sweep)"
					stroke-width="1.5"
					stroke-opacity="0.7"
				/>
			</g>

			<!-- Single radial bearing hairline ONLY for hovered/selected node -->
			{#if focusedItem && focusedItem.kind === 'node'}
				{@const angRad = Math.atan2(focusedItem.y, focusedItem.x)}
				<line
					x1={Math.cos(angRad) * RADAR_GEOMETRY.hubRadius}
					y1={Math.sin(angRad) * RADAR_GEOMETRY.hubRadius}
					x2={focusedItem.x}
					y2={focusedItem.y}
					stroke="var(--radar-bearing)"
					stroke-width="1"
					data-testid="radar-bearing-hairline"
				/>
			{/if}

			<!-- Target-lock corner brackets for selected node -->
			{#if selectedItem && selectedItem.kind === 'node'}
				{@const sx = selectedItem.x}
				{@const sy = selectedItem.y}
				{@const b = 12}
				{@const k = 4}
				<g
					class="radar-target-lock"
					transform="translate({sx}, {sy})"
					data-testid="radar-target-lock"
					aria-hidden="true"
				>
					<path d="M {-b} {-b + k} L {-b} {-b} L {-b + k} {-b}" />
					<path d="M {b - k} {-b} L {b} {-b} L {b} {-b + k}" />
					<path d="M {b} {b - k} L {b} {b} L {b - k} {b}" />
					<path d="M {-b + k} {b} L {-b} {b} L {-b} {b - k}" />
				</g>
			{/if}

			<!-- Server blips & cluster blips -->
			{#each renderItems as item (item.id)}
				{@const label = labelById.get(item.id)}
				{#if item.kind === 'node'}
					{@const srv = item.node.node}
					{@const state = item.visualState}
					{@const isSelected = selectedId === srv.id}
					<g
						class="radar-node-group"
						style="transform: translate({item.x}px, {item.y}px);"
						data-testid="radar-node-{srv.id}"
						data-visual-state={state}
						data-radar-interactive="true"
						role="button"
						tabindex="0"
						aria-label={blipAriaLabel(srv, state)}
						aria-pressed={isSelected}
						onclick={(e) => handleNodeActivate(srv.id, e)}
						onkeydown={(e) => handleItemKeyDown(item, e)}
						onmouseenter={() => (hoveredId = srv.id)}
						onmouseleave={() => {
							if (hoveredId === srv.id) hoveredId = null;
						}}
						onfocus={() => (hoveredId = srv.id)}
						onblur={() => {
							if (hoveredId === srv.id) hoveredId = null;
						}}
					>
						<!-- Generous transparent touch target (>= 36px diameter) -->
						<circle cx="0" cy="0" r="18" fill="transparent" />

						<!-- Phosphor afterglow ring synchronized with sweep -->
						{#if state === 'healthy' || state === 'warning' || state === 'critical'}
							<circle
								cx="0"
								cy="0"
								r="10"
								class="radar-afterglow radar-state-{state}"
								style="animation-duration: {sweepDurationSec}s; animation-delay: {item.sweepDelaySec}s;"
							/>
						{/if}

						<!-- Severity pulse halo for warning/critical/offline -->
						{#if state === 'warning' || state === 'critical' || state === 'offline'}
							<circle
								cx="0"
								cy="0"
								r={state === 'critical' ? '13' : '11'}
								class="radar-pulse radar-pulse-{state}"
							/>
						{/if}

						<!-- Blip core -->
						{#if state === 'paused'}
							<circle cx="0" cy="0" r="6" class="radar-blip-paused" />
						{:else}
							<circle
								cx="0"
								cy="0"
								r={isSelected ? '7' : '5.5'}
								class="radar-blip radar-blip-{state}"
							/>
						{/if}
					</g>

					{#if label}
						{@const pos = labelCoords(item.x, item.y, label.side)}
						<g
							class="radar-label-card"
							data-testid="radar-label-{srv.id}"
							data-label-side={label.side}
							pointer-events="none"
						>
							<text x={pos.tx} y={pos.ty} text-anchor={pos.anchor} class="radar-label-name">
								{srv.name}
							</text>
							<text
								x={pos.tx}
								y={pos.ty + 11}
								text-anchor={pos.anchor}
								class="radar-label-meta"
							>
								{formatPrimaryMetric(srv)}{shouldShowHost(item, state)
									? ` • ${srv.hostname}`
									: ''}
							</text>
						</g>
					{/if}
				{:else}
					<g
						class="radar-node-group"
						style="transform: translate({item.x}px, {item.y}px);"
						data-testid="radar-cluster"
						data-cluster-count={item.count}
						data-visual-state={item.worstVisualState}
						data-radar-interactive="true"
						role="button"
						tabindex="0"
						aria-label={clusterAriaLabel(item)}
						onclick={(e) => handleClusterActivate(item, e)}
						onkeydown={(e) => handleItemKeyDown(item, e)}
					>
						<circle cx="0" cy="0" r="18" fill="transparent" />
						<circle
							cx="0"
							cy="0"
							r="13"
							class="radar-cluster-circle radar-cluster-{item.worstVisualState}"
						/>
						<text
							x="0"
							y="0.5"
							text-anchor="middle"
							dominant-baseline="middle"
							class="radar-cluster-count"
						>
							{item.count}
						</text>
					</g>
				{/if}
			{/each}

			<!-- Central Suar Hub -->
			<g class="radar-hub" data-testid="radar-hub">
				<circle
					cx="0"
					cy="0"
					r={RADAR_GEOMETRY.hubRadius}
					fill="var(--radar-hub-bg)"
					stroke="var(--radar-hub-stroke)"
					stroke-width="1.5"
				/>
				<foreignObject x="-12" y="-30" width="24" height="24">
					<div class="flex h-6 w-6 items-center justify-center text-[var(--radar-sweep)]">
						<Radar class="h-4 w-4" aria-hidden="true" />
					</div>
				</foreignObject>
				<text x="0" y="6" text-anchor="middle" class="radar-hub-title">SUAR HUB</text>
				<text x="0" y="19" text-anchor="middle" class="radar-hub-status">
					{hubSubStatus}
				</text>
			</g>
		</g>
	</svg>

	{#if nodes.length === 0}
		<div
			class="pointer-events-none absolute inset-x-0 bottom-6 flex justify-center"
			data-testid="radar-empty-state"
		>
			<div
				class="rounded-full border border-border bg-card/90 px-4 py-1.5 text-xs font-medium text-muted-foreground shadow-sm"
			>
				No servers in radar scope
			</div>
		</div>
	{/if}
</div>

<style>
	.radar-shell {
		--radar-bg: #f8fafc;
		--radar-dot: rgba(15, 23, 42, 0.12);
		--radar-ring-stroke: rgba(15, 23, 42, 0.16);
		--radar-divider: rgba(15, 23, 42, 0.14);
		--radar-axis-text: #475569;
		--radar-sector-text: #334155;
		--radar-hub-bg: #ffffff;
		--radar-hub-stroke: rgba(5, 150, 105, 0.55);
		--radar-hub-text: #0f172a;
		--radar-hub-sub: #475569;
		--radar-sweep: #059669;
		--radar-bearing: rgba(15, 23, 42, 0.5);
		--radar-label-text: #0f172a;
		--radar-label-meta: #475569;

		--radar-healthy: #059669;
		--radar-warning: #b45309;
		--radar-critical: #dc2626;
		--radar-offline: #b91c1c;
		--radar-paused: #64748b;
		--radar-unknown: #475569;

		background-color: var(--radar-bg);
		background-image: radial-gradient(var(--radar-dot) 1px, transparent 1px);
		background-size: 22px 22px;
	}

	:global(.dark) .radar-shell {
		--radar-bg: #0f1216;
		--radar-dot: rgba(148, 163, 184, 0.12);
		--radar-ring-stroke: rgba(148, 163, 184, 0.18);
		--radar-divider: rgba(148, 163, 184, 0.14);
		--radar-axis-text: #94a3b8;
		--radar-sector-text: #cbd5e1;
		--radar-hub-bg: #151920;
		--radar-hub-stroke: rgba(16, 185, 129, 0.5);
		--radar-hub-text: #f1f5f9;
		--radar-hub-sub: #94a3b8;
		--radar-sweep: #10b981;
		--radar-bearing: rgba(226, 232, 240, 0.55);
		--radar-label-text: #f1f5f9;
		--radar-label-meta: #94a3b8;

		--radar-healthy: #10b981;
		--radar-warning: #f59e0b;
		--radar-critical: #f87171;
		--radar-offline: #ef4444;
		--radar-paused: #94a3b8;
		--radar-unknown: #64748b;
	}

	.radar-viewport {
		transition: transform 180ms ease-out;
	}

	.radar-node-group {
		cursor: pointer;
		outline: none;
		transition: transform 280ms ease-out;
	}

	.radar-node-group:focus-visible circle:first-child {
		stroke: var(--radar-sweep);
		stroke-width: 1.5;
		stroke-dasharray: 3 3;
	}

	.radar-axis-label {
		fill: var(--radar-axis-text);
		font-size: 9px;
		font-weight: 500;
		letter-spacing: 0.04em;
	}

	.radar-sector-label {
		fill: var(--radar-sector-text);
		font-size: 10px;
		font-weight: 600;
		letter-spacing: 0.12em;
	}

	.radar-hub-title {
		fill: var(--radar-hub-text);
		font-size: 9px;
		font-weight: 700;
		letter-spacing: 0.12em;
	}

	.radar-hub-status {
		fill: var(--radar-hub-sub);
		font-size: 7.5px;
		font-weight: 500;
	}

	.radar-target-lock path {
		fill: none;
		stroke: var(--radar-sweep);
		stroke-width: 1.5;
		stroke-linecap: square;
	}

	.radar-label-name {
		fill: var(--radar-label-text);
		font-size: 10px;
		font-weight: 600;
	}

	.radar-label-meta {
		fill: var(--radar-label-meta);
		font-size: 8.5px;
		font-weight: 500;
		font-variant-numeric: tabular-nums;
	}

	.radar-blip-healthy {
		fill: var(--radar-healthy);
	}
	.radar-blip-warning {
		fill: var(--radar-warning);
	}
	.radar-blip-critical {
		fill: var(--radar-critical);
	}
	.radar-blip-offline {
		fill: var(--radar-offline);
	}
	.radar-blip-unknown {
		fill: var(--radar-unknown);
	}
	.radar-blip-paused {
		fill: var(--radar-bg);
		stroke: var(--radar-paused);
		stroke-width: 2;
	}

	.radar-cluster-circle {
		stroke-width: 2;
		fill: var(--radar-hub-bg);
	}
	.radar-cluster-healthy {
		stroke: var(--radar-healthy);
	}
	.radar-cluster-warning {
		stroke: var(--radar-warning);
	}
	.radar-cluster-critical {
		stroke: var(--radar-critical);
	}
	.radar-cluster-offline {
		stroke: var(--radar-offline);
	}
	.radar-cluster-paused {
		stroke: var(--radar-paused);
	}
	.radar-cluster-unknown {
		stroke: var(--radar-unknown);
	}
	.radar-cluster-count {
		fill: var(--radar-label-text);
		font-size: 10px;
		font-weight: 700;
		font-variant-numeric: tabular-nums;
	}

	.radar-sweep {
		transform-origin: 0 0;
		animation-name: radar-spin;
		animation-timing-function: linear;
		animation-iteration-count: infinite;
		pointer-events: none;
	}

	.radar-afterglow {
		fill: none;
		stroke-width: 1.5;
		opacity: 0;
		pointer-events: none;
		animation-name: radar-glow;
		animation-timing-function: ease-out;
		animation-iteration-count: infinite;
	}

	.radar-state-healthy {
		stroke: var(--radar-healthy);
	}
	.radar-state-warning {
		stroke: var(--radar-warning);
	}
	.radar-state-critical {
		stroke: var(--radar-critical);
	}

	.radar-pulse {
		fill: none;
		stroke-width: 1.4;
		pointer-events: none;
		animation-name: radar-severity-pulse;
		animation-duration: 2.2s;
		animation-timing-function: ease-out;
		animation-iteration-count: infinite;
	}

	.radar-pulse-warning {
		stroke: var(--radar-warning);
	}
	.radar-pulse-critical {
		stroke: var(--radar-critical);
		animation-duration: 1.4s;
	}
	.radar-pulse-offline {
		stroke: var(--radar-offline);
		animation-duration: 1.8s;
	}

	.radar-shell[data-animations-paused='true'] .radar-sweep,
	.radar-shell[data-animations-paused='true'] .radar-afterglow,
	.radar-shell[data-animations-paused='true'] .radar-pulse {
		animation-play-state: paused;
	}

	@keyframes radar-spin {
		from {
			transform: rotate(0deg);
		}
		to {
			transform: rotate(360deg);
		}
	}

	@keyframes radar-glow {
		0% {
			opacity: 0.75;
			transform: scale(0.7);
		}
		22% {
			opacity: 0.35;
			transform: scale(1.25);
		}
		100% {
			opacity: 0;
			transform: scale(1.6);
		}
	}

	@keyframes radar-severity-pulse {
		0% {
			opacity: 0.65;
			transform: scale(0.85);
		}
		100% {
			opacity: 0;
			transform: scale(1.7);
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.radar-sweep,
		.radar-afterglow,
		.radar-pulse {
			animation: none !important;
			opacity: 0;
		}
		.radar-viewport,
		.radar-node-group {
			transition: none !important;
		}
	}
</style>
