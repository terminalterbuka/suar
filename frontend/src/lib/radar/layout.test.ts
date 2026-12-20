import { describe, expect, it } from 'vitest';
import type { RadarNode } from '$lib/api/radar';
import {
	RADAR_GEOMETRY,
	clusterRadarNodes,
	computeNodeRadius,
	computeRadarLayout,
	computeRadarSectors,
	computeSweepDelaySec,
	computeVisibleLabels,
	deriveRadarVisualState
} from './layout';

function makeNode(overrides: Partial<RadarNode> & { id: number }): RadarNode {
	const group = overrides.primaryGroup ?? null;
	return {
		id: overrides.id,
		name: overrides.name ?? `srv-${overrides.id}`,
		hostname: overrides.hostname ?? `10.0.0.${overrides.id % 255}`,
		status: overrides.status ?? 'online',
		primaryGroup: group,
		groups: overrides.groups ?? (group ? [group] : []),
		tags: overrides.tags ?? [],
		sshLatencyMs: overrides.sshLatencyMs !== undefined ? overrides.sshLatencyMs : 20,
		cpuPercent: overrides.cpuPercent !== undefined ? overrides.cpuPercent : 25,
		memoryPercent: overrides.memoryPercent !== undefined ? overrides.memoryPercent : 40,
		diskPercent: overrides.diskPercent !== undefined ? overrides.diskPercent : 35,
		netRxBps: overrides.netRxBps ?? null,
		netTxBps: overrides.netTxBps ?? null,
		activeAlertsCount: overrides.activeAlertsCount ?? 0,
		maxAlertSeverity: overrides.maxAlertSeverity ?? null,
		jumpHopCount: overrides.jumpHopCount ?? 0,
		lastSeenAt: overrides.lastSeenAt ?? '2026-12-20T12:00:00Z'
	};
}

function shuffle<T>(items: T[]): T[] {
	const out = [...items];
	for (let i = out.length - 1; i > 0; i--) {
		const j = (i * 7 + 3) % (i + 1);
		[out[i], out[j]] = [out[j], out[i]];
	}
	return out;
}

describe('deriveRadarVisualState', () => {
	it('escalates online nodes with critical/warning alerts and preserves offline/paused/unknown', () => {
		expect(deriveRadarVisualState(makeNode({ id: 1, status: 'online' }))).toBe('healthy');
		expect(
			deriveRadarVisualState(
				makeNode({ id: 2, status: 'online', activeAlertsCount: 1, maxAlertSeverity: 'critical' })
			)
		).toBe('critical');
		expect(
			deriveRadarVisualState(
				makeNode({ id: 3, status: 'online', activeAlertsCount: 1, maxAlertSeverity: 'warning' })
			)
		).toBe('warning');
		expect(deriveRadarVisualState(makeNode({ id: 4, status: 'warning' }))).toBe('warning');
		expect(deriveRadarVisualState(makeNode({ id: 5, status: 'offline' }))).toBe('offline');
		expect(deriveRadarVisualState(makeNode({ id: 6, status: 'paused' }))).toBe('paused');
		expect(deriveRadarVisualState(makeNode({ id: 7, status: 'unknown' }))).toBe('unknown');
	});
});

describe('computeNodeRadius', () => {
	it('maps latency boundary values strictly into expected rings and clamps extremes', () => {
		const rings = RADAR_GEOMETRY.ringsByMode.latency;
		const cases: Array<{ ms: number | null; expectedRing: 0 | 1 | 2 | 3 }> = [
			{ ms: 0, expectedRing: 0 },
			{ ms: 15, expectedRing: 0 },
			{ ms: 29.9, expectedRing: 0 },
			{ ms: 30, expectedRing: 1 },
			{ ms: 100, expectedRing: 1 },
			{ ms: 500, expectedRing: 2 },
			{ ms: 25000, expectedRing: 2 },
			{ ms: null, expectedRing: 3 }
		];

		for (const tc of cases) {
			const res = computeNodeRadius(makeNode({ id: 10, sshLatencyMs: tc.ms }), 'latency');
			expect(res.ringIndex).toBe(tc.expectedRing);
			const ring = rings[res.ringIndex];
			expect(res.radius).toBeGreaterThanOrEqual(ring.innerRadius);
			expect(res.radius).toBeLessThanOrEqual(ring.outerRadius);
		}
	});

	it('maps pressure boundary values strictly into expected rings and places non-metric/paused/unknown in ring 3', () => {
		const rings = RADAR_GEOMETRY.ringsByMode.pressure;
		const cases: Array<{ pct: number | null; expectedRing: 0 | 1 | 2 | 3 }> = [
			{ pct: 0, expectedRing: 0 },
			{ pct: 49, expectedRing: 0 },
			{ pct: 50, expectedRing: 1 },
			{ pct: 80, expectedRing: 1 },
			{ pct: 100, expectedRing: 2 },
			{ pct: null, expectedRing: 3 }
		];

		for (const tc of cases) {
			const res = computeNodeRadius(
				makeNode({ id: 20, cpuPercent: tc.pct, memoryPercent: null, diskPercent: null }),
				'pressure'
			);
			expect(res.ringIndex).toBe(tc.expectedRing);
			const ring = rings[res.ringIndex];
			expect(res.radius).toBeGreaterThanOrEqual(ring.innerRadius);
			expect(res.radius).toBeLessThanOrEqual(ring.outerRadius);
		}

		for (const status of ['offline', 'paused', 'unknown'] as const) {
			const res = computeNodeRadius(makeNode({ id: 30, status, sshLatencyMs: 5 }), 'latency');
			expect(res.ringIndex).toBe(3);
			if (status !== 'offline') {
				expect(deriveRadarVisualState(makeNode({ id: 30, status }))).not.toBe('offline');
			}
		}
	});
});

describe('computeRadarSectors', () => {
	it('handles 0 groups, 1 group, 4 groups, and 9 groups (Top 5 + Other)', () => {
		// 0 groups
		const zero = computeRadarSectors([makeNode({ id: 1 }), makeNode({ id: 2 })]);
		expect(zero).toHaveLength(1);
		expect(zero[0].showDividers).toBe(false);
		expect(zero[0].endAngleDeg - zero[0].startAngleDeg).toBeCloseTo(360, 5);

		// 1 group (all nodes in that group)
		const one = computeRadarSectors([
			makeNode({ id: 1, primaryGroup: { id: 10, name: 'Core' } }),
			makeNode({ id: 2, primaryGroup: { id: 10, name: 'Core' } })
		]);
		expect(one).toHaveLength(1);
		expect(one[0].label).toBe('Core');
		expect(one[0].showDividers).toBe(false);

		// 4 groups
		const four = computeRadarSectors([
			makeNode({ id: 1, primaryGroup: { id: 1, name: 'A' } }),
			makeNode({ id: 2, primaryGroup: { id: 2, name: 'B' } }),
			makeNode({ id: 3, primaryGroup: { id: 3, name: 'C' } }),
			makeNode({ id: 4, primaryGroup: { id: 4, name: 'D' } })
		]);
		expect(four).toHaveLength(4);
		expect(four.every((s) => s.showDividers)).toBe(true);
		const sumFour = four.reduce((acc, s) => acc + (s.endAngleDeg - s.startAngleDeg), 0);
		expect(sumFour).toBeCloseTo(360, 5);

		// 9 groups -> Top 5 + Other (6 sectors total)
		const nineNodes: RadarNode[] = [];
		let idSeq = 1;
		for (let g = 1; g <= 9; g++) {
			const count = 10 - g; // group 1 has 9, group 9 has 1
			for (let k = 0; k < count; k++) {
				nineNodes.push(
					makeNode({ id: idSeq++, primaryGroup: { id: g, name: `Group-${g}` } })
				);
			}
		}
		const nine = computeRadarSectors(nineNodes);
		expect(nine).toHaveLength(6);
		expect(nine[5].label).toBe('Other');
		expect(nine[5].nodeCount).toBe(4 + 3 + 2 + 1);
		const sumNine = nine.reduce((acc, s) => acc + (s.endAngleDeg - s.startAngleDeg), 0);
		expect(sumNine).toBeCloseTo(360, 5);
	});
});

describe('computeRadarLayout', () => {
	it('handles empty and single-node fleets cleanly', () => {
		const empty = computeRadarLayout([], { ringMode: 'latency' });
		expect(empty.nodes).toEqual([]);
		expect(empty.sectors).toHaveLength(1);

		const single = computeRadarLayout([makeNode({ id: 42, sshLatencyMs: 12 })], {
			ringMode: 'latency'
		});
		expect(single.nodes).toHaveLength(1);
		expect(single.nodes[0].ringIndex).toBe(0);
	});

	it('is 100% deterministic regardless of input array order', () => {
		const mixed = Array.from({ length: 15 }, (_, i) =>
			makeNode({
				id: 100 + i * 3,
				primaryGroup: { id: (i % 3) + 1, name: `G${(i % 3) + 1}` },
				sshLatencyMs: i % 5 === 0 ? null : 10 + i * 25,
				status: i % 7 === 0 ? 'offline' : i % 4 === 0 ? 'warning' : 'online'
			})
		);
		const a = computeRadarLayout(mixed, { ringMode: 'latency', sweepDurationSec: 8 });
		const b = computeRadarLayout(shuffle(mixed), { ringMode: 'latency', sweepDurationSec: 8 });

		expect(b.sectors).toEqual(a.sectors);
		expect(b.nodes).toEqual(a.nodes);
	});

	it('separates 20 crowded nodes in the same ring and sector while keeping all inside bounds', () => {
		const crowded = Array.from({ length: 20 }, (_, i) =>
			makeNode({
				id: i + 1,
				primaryGroup: { id: 1, name: 'Core' },
				sshLatencyMs: 50
			})
		);
		const layout = computeRadarLayout(crowded, { ringMode: 'latency' });
		const ring1 = layout.rings[1];
		expect(layout.nodes).toHaveLength(20);

		for (const n of layout.nodes) {
			expect(n.ringIndex).toBe(1);
			expect(n.radius).toBeGreaterThanOrEqual(ring1.innerRadius);
			expect(n.radius).toBeLessThanOrEqual(ring1.outerRadius);
		}

		// Verify pairwise separation improved (not collapsed on top of each other)
		let minDist = Infinity;
		for (let i = 0; i < layout.nodes.length; i++) {
			for (let j = i + 1; j < layout.nodes.length; j++) {
				const d = Math.hypot(
					layout.nodes[j].x - layout.nodes[i].x,
					layout.nodes[j].y - layout.nodes[i].y
				);
				if (d < minDist) minDist = d;
			}
		}
		expect(minDist).toBeGreaterThan(8);
	});
});

describe('clusterRadarNodes and computeVisibleLabels', () => {
	it('clusters dense 150-node fleets at zoom=1.0 while keeping selectedId standalone, and unclusters at zoom=2.0', () => {
		const dense = Array.from({ length: 150 }, (_, i) =>
			makeNode({
				id: i + 1,
				primaryGroup: { id: (i % 3) + 1, name: `Zone-${(i % 3) + 1}` },
				sshLatencyMs: 15 + (i % 4) * 40,
				status: i === 50 ? 'offline' : 'online',
				maxAlertSeverity: i === 25 ? 'critical' : null
			})
		);
		const layout = computeRadarLayout(dense, { ringMode: 'latency' });
		const clustered = clusterRadarNodes(layout, { zoom: 1.0, selectedId: 12 });
		const clusters = clustered.filter((it) => it.kind === 'cluster');
		expect(clusters.length).toBeGreaterThan(0);
		expect(clustered.length).toBeLessThan(150);

		const selectedItem = clustered.find((it) => it.kind === 'node' && it.node.node.id === 12);
		expect(selectedItem).toBeDefined();

		const expanded = clusterRadarNodes(layout, { zoom: 2.0, selectedId: 12 });
		expect(expanded).toHaveLength(150);
		expect(expanded.every((it) => it.kind === 'node')).toBe(true);

		// Auto labels cap at 12 and prioritize offline > critical > warning
		const autoLabels = computeVisibleLabels(expanded, { mode: 'auto', selectedId: 12 });
		expect(autoLabels.length).toBeLessThanOrEqual(RADAR_GEOMETRY.maxAutoLabels);
		expect(autoLabels.some((l) => l.itemId === 'node:12')).toBe(true);
		expect(autoLabels.some((l) => l.itemId === 'node:51')).toBe(true); // offline

		// Off mode shows only selected/hovered
		const offLabels = computeVisibleLabels(expanded, {
			mode: 'off',
			selectedId: 12,
			hoveredId: 13
		});
		expect(offLabels).toHaveLength(2);
	});
});

describe('computeSweepDelaySec', () => {
	it('aligns clockwise sweep starting at 12 o’clock (-90°)', () => {
		const dur = 8;
		expect(computeSweepDelaySec(-90, dur)).toBeCloseTo(0, 5); // 12 o'clock (0%)
		expect(computeSweepDelaySec(0, dur)).toBeCloseTo(-2, 5); // 3 o'clock (25%)
		expect(computeSweepDelaySec(90, dur)).toBeCloseTo(-4, 5); // 6 o'clock (50%)
		expect(computeSweepDelaySec(180, dur)).toBeCloseTo(-6, 5); // 9 o'clock (75%)
	});
});
