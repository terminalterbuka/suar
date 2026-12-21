// Pure polar layout, sectoring, anti-overlap, clustering, and label visibility
// engine for the Suar Radar view. Zero DOM/window dependencies.

import type {
	RadarLabelMode,
	RadarNode,
	RadarRingMode,
	RadarVisualState
} from '$lib/api/radar';
import { compareNatural } from '$lib/utils/naturalSort';

export interface RadarRingDefinition {
	index: 0 | 1 | 2 | 3;
	innerRadius: number;
	outerRadius: number;
	label: string;
}

export interface RadarGeometry {
	hubRadius: number;
	maxRadius: number;
	blipRingPadding: number;
	minSectorAngleDeg: number;
	sectorPaddingDeg: number;
	minSeparation: number;
	maxRepulsionIterations: number;
	clusterNodeThreshold: number;
	clusterZoomThreshold: number;
	clusterRadiusPx: number;
	maxAutoLabels: number;
	maxAllLabels: number;
	ringsByMode: Record<RadarRingMode, readonly RadarRingDefinition[]>;
}

export const RADAR_GEOMETRY: RadarGeometry = {
	hubRadius: 46,
	maxRadius: 320,
	blipRingPadding: 10,
	minSectorAngleDeg: 28,
	sectorPaddingDeg: 4,
	minSeparation: 16,
	maxRepulsionIterations: 24,
	clusterNodeThreshold: 60,
	clusterZoomThreshold: 1.6,
	clusterRadiusPx: 28,
	maxAutoLabels: 12,
	maxAllLabels: 60,
	ringsByMode: {
		latency: [
			{ index: 0, innerRadius: 56, outerRadius: 122, label: '< 30 ms' },
			{ index: 1, innerRadius: 122, outerRadius: 192, label: '30–100 ms' },
			{ index: 2, innerRadius: 192, outerRadius: 262, label: '> 100 ms' },
			{ index: 3, innerRadius: 262, outerRadius: 320, label: 'Offline / N/A' }
		],
		pressure: [
			{ index: 0, innerRadius: 56, outerRadius: 122, label: '< 50%' },
			{ index: 1, innerRadius: 122, outerRadius: 192, label: '50–80%' },
			{ index: 2, innerRadius: 192, outerRadius: 262, label: '> 80%' },
			{ index: 3, innerRadius: 262, outerRadius: 320, label: 'Offline / N/A' }
		]
	}
};

export interface RadarSector {
	key: string;
	label: string;
	groupId: number | null;
	nodeCount: number;
	startAngleDeg: number;
	endAngleDeg: number;
	midAngleDeg: number;
	showDividers: boolean;
}

export interface RadarPositionedNode {
	node: RadarNode;
	visualState: RadarVisualState;
	sectorKey: string;
	ringIndex: 0 | 1 | 2 | 3;
	radius: number;
	angleDeg: number;
	x: number;
	y: number;
	sweepDelaySec: number;
}

export interface RadarLayoutResult {
	ringMode: RadarRingMode;
	rings: readonly RadarRingDefinition[];
	sectors: RadarSector[];
	showDividers: boolean;
	nodes: RadarPositionedNode[];
}

export interface RadarCluster {
	kind: 'cluster';
	id: string;
	sectorKey: string;
	ringIndex: 0 | 1 | 2 | 3;
	count: number;
	members: RadarPositionedNode[];
	worstVisualState: RadarVisualState;
	x: number;
	y: number;
	radius: number;
	angleDeg: number;
	sweepDelaySec: number;
}

export interface RadarSingleRenderItem {
	kind: 'node';
	id: string;
	node: RadarPositionedNode;
	x: number;
	y: number;
	visualState: RadarVisualState;
	sweepDelaySec: number;
}

export type RadarRenderItem = RadarSingleRenderItem | RadarCluster;

export type RadarLabelSide = 'left' | 'right' | 'top' | 'bottom';

export interface RadarLabelPlacement {
	itemId: string;
	side: RadarLabelSide;
	priority: number;
}

const DEG_TO_RAD = Math.PI / 180;
const RAD_TO_DEG = 180 / Math.PI;
const LOG_LATENCY_MIN = 100;
const LOG_LATENCY_MAX = 5000;
const UNGROUPED_KEY = '__ungrouped__';
const OTHER_KEY = '__other__';

const VISUAL_SEVERITY_RANK: Record<RadarVisualState, number> = {
	offline: 5,
	critical: 4,
	warning: 3,
	paused: 2,
	unknown: 1,
	healthy: 0
};

function clamp(v: number, min: number, max: number): number {
	if (v < min) return min;
	if (v > max) return max;
	return v;
}

function normalizeAngleDeg(deg: number): number {
	const mod = deg % 360;
	return mod < 0 ? mod + 360 : mod;
}

function fnv1a32(input: string): number {
	let hash = 0x811c9dc5;
	for (let i = 0; i < input.length; i++) {
		hash ^= input.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193);
	}
	return hash >>> 0;
}

function hashUnit(seed: number): number {
	return fnv1a32(String(seed)) / 0xffffffff;
}

function ringBounds(
	rings: readonly RadarRingDefinition[],
	ringIndex: 0 | 1 | 2 | 3,
	padding: number
): { minR: number; maxR: number } {
	const ring = rings[ringIndex];
	const span = ring.outerRadius - ring.innerRadius;
	const safePad = Math.min(padding, span * 0.25);
	return {
		minR: ring.innerRadius + safePad,
		maxR: ring.outerRadius - safePad
	};
}

function sectorUsableArc(sector: RadarSector, paddingDeg: number): { start: number; end: number } {
	const span = sector.endAngleDeg - sector.startAngleDeg;
	if (!sector.showDividers || span >= 359.999) {
		return { start: sector.startAngleDeg, end: sector.endAngleDeg };
	}
	const safePad = Math.min(paddingDeg, span * 0.15);
	return {
		start: sector.startAngleDeg + safePad,
		end: sector.endAngleDeg - safePad
	};
}

function polarToCartesian(radius: number, angleDeg: number): { x: number; y: number } {
	const rad = angleDeg * DEG_TO_RAD;
	return {
		x: Math.cos(rad) * radius,
		y: Math.sin(rad) * radius
	};
}

/**
 * Derives the semantic visual state of a radar node, escalating online nodes
 * with firing critical/warning alerts while keeping offline/paused/unknown
 * distinct.
 */
export function deriveRadarVisualState(node: RadarNode): RadarVisualState {
	if (node.status === 'offline') return 'offline';
	if (node.status === 'paused') return 'paused';
	if (node.status === 'unknown') return 'unknown';
	if (node.maxAlertSeverity === 'critical') return 'critical';
	if (node.status === 'warning' || node.maxAlertSeverity === 'warning') return 'warning';
	return 'healthy';
}

/**
 * Returns the maximum non-null resource utilization percentage (CPU, memory,
 * disk), or null when all three metrics are unavailable.
 */
export function computePressurePercent(node: RadarNode): number | null {
	const values: number[] = [];
	if (typeof node.cpuPercent === 'number' && Number.isFinite(node.cpuPercent)) {
		values.push(node.cpuPercent);
	}
	if (typeof node.memoryPercent === 'number' && Number.isFinite(node.memoryPercent)) {
		values.push(node.memoryPercent);
	}
	if (typeof node.diskPercent === 'number' && Number.isFinite(node.diskPercent)) {
		values.push(node.diskPercent);
	}
	if (values.length === 0) return null;
	return Math.max(...values);
}

/**
 * Computes the concentric ring index (0..3) and exact radial coordinate inside
 * that ring for a given node and ring mode.
 */
export function computeNodeRadius(
	node: RadarNode,
	ringMode: RadarRingMode,
	geometry: RadarGeometry = RADAR_GEOMETRY
): { ringIndex: 0 | 1 | 2 | 3; radius: number } {
	const rings = geometry.ringsByMode[ringMode];
	const outerRing = () => {
		const { minR, maxR } = ringBounds(rings, 3, geometry.blipRingPadding);
		// Deterministic small spread across the outer ring for non-metric nodes.
		const t = 0.2 + 0.6 * hashUnit(node.id * 2654435761);
		return { ringIndex: 3 as const, radius: minR + (maxR - minR) * t };
	};

	if (node.status === 'offline' || node.status === 'paused' || node.status === 'unknown') {
		return outerRing();
	}

	if (ringMode === 'latency') {
		const ms = node.sshLatencyMs;
		if (ms === null || !Number.isFinite(ms) || ms < 0) {
			return outerRing();
		}
		if (ms < 30) {
			const { minR, maxR } = ringBounds(rings, 0, geometry.blipRingPadding);
			const t = clamp(ms / 30, 0, 1);
			return { ringIndex: 0, radius: minR + (maxR - minR) * t };
		}
		if (ms <= 100) {
			const { minR, maxR } = ringBounds(rings, 1, geometry.blipRingPadding);
			const t = clamp((ms - 30) / 70, 0, 1);
			return { ringIndex: 1, radius: minR + (maxR - minR) * t };
		}
		const { minR, maxR } = ringBounds(rings, 2, geometry.blipRingPadding);
		const clampedMs = clamp(ms, LOG_LATENCY_MIN, LOG_LATENCY_MAX);
		const t =
			(Math.log10(clampedMs) - Math.log10(LOG_LATENCY_MIN)) /
			(Math.log10(LOG_LATENCY_MAX) - Math.log10(LOG_LATENCY_MIN));
		return { ringIndex: 2, radius: minR + (maxR - minR) * clamp(t, 0, 1) };
	}

	const pressure = computePressurePercent(node);
	if (pressure === null) {
		return outerRing();
	}
	const clamped = clamp(pressure, 0, 100);
	if (clamped < 50) {
		const { minR, maxR } = ringBounds(rings, 0, geometry.blipRingPadding);
		return { ringIndex: 0, radius: minR + (maxR - minR) * (clamped / 50) };
	}
	if (clamped <= 80) {
		const { minR, maxR } = ringBounds(rings, 1, geometry.blipRingPadding);
		return { ringIndex: 1, radius: minR + (maxR - minR) * ((clamped - 50) / 30) };
	}
	const { minR, maxR } = ringBounds(rings, 2, geometry.blipRingPadding);
	return { ringIndex: 2, radius: minR + (maxR - minR) * ((clamped - 80) / 20) };
}

/**
 * Computes negative CSS animation-delay (seconds) for a clockwise radar sweep
 * starting at 12 o'clock (-90° in standard SVG coordinates).
 */
export function computeSweepDelaySec(angleDeg: number, sweepDurationSec: number): number {
	if (!Number.isFinite(sweepDurationSec) || sweepDurationSec <= 0) return 0;
	const clockwiseFromTop = normalizeAngleDeg(angleDeg + 90);
	const fraction = clockwiseFromTop / 360;
	if (fraction === 0) return 0;
	return -Number((fraction * sweepDurationSec).toFixed(6));
}

function compareCategoryOrder(
	a: { label: string; groupId: number | null; count: number },
	b: { label: string; groupId: number | null; count: number }
): number {
	if (b.count !== a.count) return b.count - a.count;
	const nameCmp = compareNatural(a.label, b.label);
	if (nameCmp !== 0) return nameCmp;
	const aId = a.groupId ?? Number.MAX_SAFE_INTEGER;
	const bId = b.groupId ?? Number.MAX_SAFE_INTEGER;
	return aId - bId;
}

interface SectorBucket {
	key: string;
	label: string;
	groupId: number | null;
	count: number;
}

function allocateSectorAngles(
	buckets: SectorBucket[],
	minAngleDeg: number,
	showDividers: boolean
): RadarSector[] {
	const totalNodes = buckets.reduce((acc, b) => acc + b.count, 0);
	const n = buckets.length;
	const safeMin = Math.min(minAngleDeg, 360 / Math.max(n, 1));

	let spans: number[];
	if (n === 1) {
		spans = [360];
	} else {
		const rawSpans = buckets.map((b) =>
			totalNodes > 0 ? (b.count / totalNodes) * 360 : 360 / n
		);
		const locked = new Array<boolean>(n).fill(false);
		spans = new Array<number>(n).fill(0);

		let remainingDeg = 360;
		let remainingWeight = totalNodes > 0 ? totalNodes : n;

		for (let iter = 0; iter < n; iter++) {
			let lockedAny = false;
			for (let i = 0; i < n; i++) {
				if (locked[i]) continue;
				const weight = totalNodes > 0 ? buckets[i].count : 1;
				const share = remainingWeight > 0 ? (weight / remainingWeight) * remainingDeg : 0;
				if (share < safeMin) {
					locked[i] = true;
					spans[i] = safeMin;
					remainingDeg -= safeMin;
					remainingWeight -= weight;
					lockedAny = true;
				}
			}
			if (!lockedAny) break;
		}
		for (let i = 0; i < n; i++) {
			if (locked[i]) continue;
			const weight = totalNodes > 0 ? buckets[i].count : 1;
			spans[i] = remainingWeight > 0 ? (weight / remainingWeight) * remainingDeg : remainingDeg / n;
		}
		// Normalize tiny floating drift so total span equals exactly 360°.
		const spanSum = spans.reduce((acc, s) => acc + s, 0);
		if (spanSum > 0 && Math.abs(spanSum - 360) > 1e-6) {
			spans[n - 1] += 360 - spanSum;
		}
		void rawSpans;
	}

	// Start at 12 o'clock (-90°) moving clockwise.
	let cursor = -90;
	return buckets.map((bucket, idx) => {
		const start = cursor;
		const end = idx === n - 1 ? 270 : cursor + spans[idx];
		cursor = end;
		return {
			key: bucket.key,
			label: bucket.label,
			groupId: bucket.groupId,
			nodeCount: bucket.count,
			startAngleDeg: start,
			endAngleDeg: end,
			midAngleDeg: (start + end) / 2,
			showDividers
		};
	});
}

function buildSectorBuckets(nodes: RadarNode[]): {
	buckets: SectorBucket[];
	nodeSectorKey: Map<number, string>;
	showDividers: boolean;
} {
	const nodeSectorKey = new Map<number, string>();
	if (nodes.length === 0) {
		return {
			buckets: [{ key: UNGROUPED_KEY, label: 'All Servers', groupId: null, count: 0 }],
			nodeSectorKey,
			showDividers: false
		};
	}

	const groupCounts = new Map<number, { groupId: number; label: string; count: number }>();
	let ungroupedCount = 0;
	for (const node of nodes) {
		if (node.primaryGroup) {
			const existing = groupCounts.get(node.primaryGroup.id);
			if (existing) {
				existing.count++;
			} else {
				groupCounts.set(node.primaryGroup.id, {
					groupId: node.primaryGroup.id,
					label: node.primaryGroup.name,
					count: 1
				});
			}
		} else {
			ungroupedCount++;
		}
	}

	const sortedGroups = Array.from(groupCounts.values()).sort(compareCategoryOrder);

	if (sortedGroups.length === 0) {
		for (const node of nodes) nodeSectorKey.set(node.id, UNGROUPED_KEY);
		return {
			buckets: [{ key: UNGROUPED_KEY, label: 'All Servers', groupId: null, count: ungroupedCount }],
			nodeSectorKey,
			showDividers: false
		};
	}

	if (sortedGroups.length === 1 && ungroupedCount === 0) {
		const only = sortedGroups[0];
		const key = `group:${only.groupId}`;
		for (const node of nodes) nodeSectorKey.set(node.id, key);
		return {
			buckets: [{ key, label: only.label, groupId: only.groupId, count: only.count }],
			nodeSectorKey,
			showDividers: false
		};
	}

	const totalCategories = sortedGroups.length + (ungroupedCount > 0 ? 1 : 0);
	if (totalCategories <= 6) {
		const buckets: SectorBucket[] = sortedGroups.map((g) => ({
			key: `group:${g.groupId}`,
			label: g.label,
			groupId: g.groupId,
			count: g.count
		}));
		if (ungroupedCount > 0) {
			buckets.push({
				key: UNGROUPED_KEY,
				label: 'Ungrouped',
				groupId: null,
				count: ungroupedCount
			});
		}
		for (const node of nodes) {
			nodeSectorKey.set(
				node.id,
				node.primaryGroup ? `group:${node.primaryGroup.id}` : UNGROUPED_KEY
			);
		}
		return { buckets, nodeSectorKey, showDividers: true };
	}

	// More than 6 categories: Top 5 groups + "Other" containing the rest + ungrouped.
	const topFive = sortedGroups.slice(0, 5);
	const topFiveIds = new Set(topFive.map((g) => g.groupId));
	const otherCount =
		sortedGroups.slice(5).reduce((acc, g) => acc + g.count, 0) + ungroupedCount;

	const buckets: SectorBucket[] = topFive.map((g) => ({
		key: `group:${g.groupId}`,
		label: g.label,
		groupId: g.groupId,
		count: g.count
	}));
	buckets.push({
		key: OTHER_KEY,
		label: 'Other',
		groupId: null,
		count: otherCount
	});

	for (const node of nodes) {
		if (node.primaryGroup && topFiveIds.has(node.primaryGroup.id)) {
			nodeSectorKey.set(node.id, `group:${node.primaryGroup.id}`);
		} else {
			nodeSectorKey.set(node.id, OTHER_KEY);
		}
	}
	return { buckets, nodeSectorKey, showDividers: true };
}

/**
 * Computes deterministic sector divisions from the nodes' primary groups.
 */
export function computeRadarSectors(
	nodes: RadarNode[],
	geometry: RadarGeometry = RADAR_GEOMETRY
): RadarSector[] {
	const sorted = [...nodes].sort((a, b) => a.id - b.id);
	const { buckets, showDividers } = buildSectorBuckets(sorted);
	return allocateSectorAngles(buckets, geometry.minSectorAngleDeg, showDividers);
}

export interface RadarLayoutOptions {
	ringMode: RadarRingMode;
	sweepDurationSec?: number;
	geometry?: RadarGeometry;
}

/**
 * Computes deterministic polar coordinates for every node, applying bounded
 * micro-repulsion locked inside each node's ring and sector.
 */
export function computeRadarLayout(
	inputNodes: RadarNode[],
	options: RadarLayoutOptions
): RadarLayoutResult {
	const geometry = options.geometry ?? RADAR_GEOMETRY;
	const sweepDurationSec = options.sweepDurationSec ?? 6;
	const rings = geometry.ringsByMode[options.ringMode];
	const sortedNodes = [...inputNodes].sort((a, b) => a.id - b.id);

	const { buckets, nodeSectorKey, showDividers } = buildSectorBuckets(sortedNodes);
	const sectors = allocateSectorAngles(buckets, geometry.minSectorAngleDeg, showDividers);
	const sectorByKey = new Map(sectors.map((s) => [s.key, s]));

	const placed: RadarPositionedNode[] = sortedNodes.map((node) => {
		const sectorKey = nodeSectorKey.get(node.id) ?? UNGROUPED_KEY;
		const sector = sectorByKey.get(sectorKey) ?? sectors[0];
		const arc = sectorUsableArc(sector, geometry.sectorPaddingDeg);
		const angleFrac = hashUnit(node.id);
		const angleDeg = arc.start + (arc.end - arc.start) * angleFrac;
		const { ringIndex, radius } = computeNodeRadius(node, options.ringMode, geometry);
		const { x, y } = polarToCartesian(radius, angleDeg);
		return {
			node,
			visualState: deriveRadarVisualState(node),
			sectorKey: sector.key,
			ringIndex,
			radius,
			angleDeg,
			x,
			y,
			sweepDelaySec: computeSweepDelaySec(angleDeg, sweepDurationSec)
		};
	});

	// Bounded micro-repulsion prioritizing angular separation inside each sector
	// and keeping radial jitter strictly locked within the node's own ring.
	const minSep = geometry.minSeparation;
	const minSepSq = minSep * minSep;
	for (let iter = 0; iter < geometry.maxRepulsionIterations; iter++) {
		let moved = false;
		for (let i = 0; i < placed.length; i++) {
			const a = placed[i];
			const sectorA = sectorByKey.get(a.sectorKey) ?? sectors[0];
			const arcA = sectorUsableArc(sectorA, geometry.sectorPaddingDeg);
			const rbA = ringBounds(rings, a.ringIndex, geometry.blipRingPadding);

			for (let j = i + 1; j < placed.length; j++) {
				const b = placed[j];
				const dx = b.x - a.x;
				const dy = b.y - a.y;
				const distSq = dx * dx + dy * dy;
				if (distSq >= minSepSq) continue;

				moved = true;
				const sectorB = sectorByKey.get(b.sectorKey) ?? sectors[0];
				const arcB = sectorUsableArc(sectorB, geometry.sectorPaddingDeg);
				const rbB = ringBounds(rings, b.ringIndex, geometry.blipRingPadding);

				// Prioritize angular push along the circle.
				const avgR = Math.max((a.radius + b.radius) * 0.5, geometry.hubRadius);
				const overlap = minSep - Math.sqrt(Math.max(distSq, 0.0001));
				const dThetaDeg = ((overlap * 0.55) / avgR) * RAD_TO_DEG;

				let sign = 1;
				if (Math.abs(b.angleDeg - a.angleDeg) > 1e-4) {
					sign = b.angleDeg > a.angleDeg ? 1 : -1;
				} else {
					sign = b.node.id > a.node.id ? 1 : -1;
				}

				a.angleDeg = clamp(a.angleDeg - sign * dThetaDeg, arcA.start, arcA.end);
				b.angleDeg = clamp(b.angleDeg + sign * dThetaDeg, arcB.start, arcB.end);

				// Small radial jitter locked strictly inside each ring's bounds.
				const radialPush = Math.min(overlap * 0.18, 2.5);
				const rSign = (a.node.id + b.node.id + iter) % 2 === 0 ? 1 : -1;
				a.radius = clamp(a.radius - rSign * radialPush, rbA.minR, rbA.maxR);
				b.radius = clamp(b.radius + rSign * radialPush, rbB.minR, rbB.maxR);

				const pA = polarToCartesian(a.radius, a.angleDeg);
				a.x = pA.x;
				a.y = pA.y;
				const pB = polarToCartesian(b.radius, b.angleDeg);
				b.x = pB.x;
				b.y = pB.y;
			}
		}
		if (!moved) break;
	}

	for (const p of placed) {
		p.sweepDelaySec = computeSweepDelaySec(p.angleDeg, sweepDurationSec);
	}

	return {
		ringMode: options.ringMode,
		rings,
		sectors,
		showDividers,
		nodes: placed
	};
}

export interface RadarClusterOptions {
	zoom: number;
	selectedId?: number | null;
	sweepDurationSec?: number;
	geometry?: RadarGeometry;
}

/**
 * Clusters dense non-selected nodes at low zoom while preserving selected nodes
 * and keeping critical/offline nodes standalone whenever possible.
 */
export function clusterRadarNodes(
	layout: RadarLayoutResult,
	options: RadarClusterOptions
): RadarRenderItem[] {
	const geometry = options.geometry ?? RADAR_GEOMETRY;
	const sweepDurationSec = options.sweepDurationSec ?? 6;
	const shouldCluster =
		layout.nodes.length > geometry.clusterNodeThreshold &&
		options.zoom < geometry.clusterZoomThreshold;

	if (!shouldCluster) {
		return layout.nodes.map((n) => ({
			kind: 'node',
			id: `node:${n.node.id}`,
			node: n,
			x: n.x,
			y: n.y,
			visualState: n.visualState,
			sweepDelaySec: n.sweepDelaySec
		}));
	}

	const items: RadarRenderItem[] = [];
	const candidates: RadarPositionedNode[] = [];

	for (const n of layout.nodes) {
		const isSelected = options.selectedId !== undefined && options.selectedId === n.node.id;
		const isHighPriority = n.visualState === 'critical' || n.visualState === 'offline';
		if (isSelected || isHighPriority) {
			items.push({
				kind: 'node',
				id: `node:${n.node.id}`,
				node: n,
				x: n.x,
				y: n.y,
				visualState: n.visualState,
				sweepDelaySec: n.sweepDelaySec
			});
		} else {
			candidates.push(n);
		}
	}

	// Greedy deterministic clustering within the same sector and ring.
	const radiusSq = geometry.clusterRadiusPx * geometry.clusterRadiusPx;
	const visited = new Set<number>();

	for (let i = 0; i < candidates.length; i++) {
		const seed = candidates[i];
		if (visited.has(seed.node.id)) continue;
		visited.add(seed.node.id);

		const group: RadarPositionedNode[] = [seed];
		for (let j = i + 1; j < candidates.length; j++) {
			const other = candidates[j];
			if (visited.has(other.node.id)) continue;
			if (other.sectorKey !== seed.sectorKey || other.ringIndex !== seed.ringIndex) continue;
			const dx = other.x - seed.x;
			const dy = other.y - seed.y;
			if (dx * dx + dy * dy <= radiusSq) {
				visited.add(other.node.id);
				group.push(other);
			}
		}

		if (group.length === 1) {
			items.push({
				kind: 'node',
				id: `node:${seed.node.id}`,
				node: seed,
				x: seed.x,
				y: seed.y,
				visualState: seed.visualState,
				sweepDelaySec: seed.sweepDelaySec
			});
			continue;
		}

		let sumX = 0;
		let sumY = 0;
		let worst: RadarVisualState = group[0].visualState;
		for (const member of group) {
			sumX += member.x;
			sumY += member.y;
			if (VISUAL_SEVERITY_RANK[member.visualState] > VISUAL_SEVERITY_RANK[worst]) {
				worst = member.visualState;
			}
		}
		const cx = sumX / group.length;
		const cy = sumY / group.length;
		const radius = Math.hypot(cx, cy);
		const angleDeg = Math.atan2(cy, cx) * RAD_TO_DEG;

		items.push({
			kind: 'cluster',
			id: `cluster:${seed.sectorKey}:${seed.ringIndex}:${group[0].node.id}`,
			sectorKey: seed.sectorKey,
			ringIndex: seed.ringIndex,
			count: group.length,
			members: group,
			worstVisualState: worst,
			x: cx,
			y: cy,
			radius,
			angleDeg,
			sweepDelaySec: computeSweepDelaySec(angleDeg, sweepDurationSec)
		});
	}

	return items;
}

export interface RadarLabelVisibilityOptions {
	mode: RadarLabelMode;
	selectedId?: number | null;
	hoveredId?: number | null;
	geometry?: RadarGeometry;
}

function labelSideAwayFromCenter(x: number, y: number): RadarLabelSide {
	if (Math.abs(x) >= Math.abs(y)) {
		return x >= 0 ? 'right' : 'left';
	}
	return y >= 0 ? 'bottom' : 'top';
}

function matchesServerId(item: RadarRenderItem, serverId?: number | null): boolean {
	if (serverId === undefined || serverId === null) return false;
	return item.kind === 'node' && item.node.node.id === serverId;
}

/**
 * Selects which radar items display text labels and determines the card side
 * pointing away from the central hub.
 */
export function computeVisibleLabels(
	items: RadarRenderItem[],
	options: RadarLabelVisibilityOptions
): RadarLabelPlacement[] {
	const geometry = options.geometry ?? RADAR_GEOMETRY;
	const chosen = new Map<string, RadarLabelPlacement>();

	const add = (item: RadarRenderItem, priority: number) => {
		const existing = chosen.get(item.id);
		if (existing && existing.priority >= priority) return;
		chosen.set(item.id, {
			itemId: item.id,
			side: labelSideAwayFromCenter(item.x, item.y),
			priority
		});
	};

	// Selected and hovered nodes always show labels in every mode.
	for (const item of items) {
		if (matchesServerId(item, options.selectedId)) add(item, 100);
		if (matchesServerId(item, options.hoveredId)) add(item, 90);
	}

	if (options.mode === 'off') {
		return Array.from(chosen.values());
	}

	if (options.mode === 'auto') {
		const autoCandidates = items
			.filter((item) => {
				if (chosen.has(item.id)) return false;
				const state = item.kind === 'node' ? item.visualState : item.worstVisualState;
				return state === 'offline' || state === 'critical' || state === 'warning';
			})
			.map((item) => {
				const state = item.kind === 'node' ? item.visualState : item.worstVisualState;
				const priority = state === 'offline' ? 30 : state === 'critical' ? 20 : 10;
				const sortId = item.kind === 'node' ? item.node.node.id : Number.MAX_SAFE_INTEGER;
				return { item, priority, sortId };
			})
			.sort((a, b) => (b.priority !== a.priority ? b.priority - a.priority : a.sortId - b.sortId));

		const remaining = Math.max(geometry.maxAutoLabels - chosen.size, 0);
		for (const candidate of autoCandidates.slice(0, remaining)) {
			add(candidate.item, candidate.priority);
		}
		return Array.from(chosen.values());
	}

	// mode === 'all' (capped safely on very dense fleets)
	const sortedAll = [...items].sort((a, b) => {
		const aState = a.kind === 'node' ? a.visualState : a.worstVisualState;
		const bState = b.kind === 'node' ? b.visualState : b.worstVisualState;
		return VISUAL_SEVERITY_RANK[bState] - VISUAL_SEVERITY_RANK[aState];
	});
	const remaining = Math.max(geometry.maxAllLabels - chosen.size, 0);
	let added = 0;
	for (const item of sortedAll) {
		if (chosen.has(item.id)) continue;
		if (added >= remaining) break;
		add(item, 5);
		added++;
	}
	return Array.from(chosen.values());
}
