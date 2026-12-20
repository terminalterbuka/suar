import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { RadarNode, RadarPollerStatus } from '$lib/api/radar';
import RadarCanvas from './RadarCanvas.svelte';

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

const activePoller: RadarPollerStatus = {
	enabled: true,
	status: 'running',
	intervalSeconds: 30,
	staleAfterSeconds: 120,
	inflight: 0
};

describe('RadarCanvas', () => {
	it('renders empty state with 4 concentric rings and Suar Hub', () => {
		render(RadarCanvas, {
			props: {
				nodes: [],
				ringMode: 'latency',
				labelMode: 'auto',
				poller: activePoller
			}
		});

		expect(screen.getByTestId('radar-hub')).toHaveTextContent('SUAR HUB');
		expect(screen.getByTestId('radar-hub')).toHaveTextContent('Active • Polling');
		expect(screen.getByTestId('radar-empty-state')).toHaveTextContent('No servers in radar scope');
		for (let i = 0; i < 4; i++) {
			expect(screen.getByTestId(`radar-ring-${i}`)).toBeInTheDocument();
		}
		expect(screen.getByTestId('radar-ring-label-0')).toHaveTextContent('< 30 ms');
		expect(screen.getByTestId('radar-ring-label-3')).toHaveTextContent('Offline');
	});

	it('switches ring axis labels for pressure mode and renders mixed visual states', () => {
		const mixed: RadarNode[] = [
			makeNode({ id: 1, name: 'ok-1', status: 'online' }),
			makeNode({ id: 2, name: 'warn-1', status: 'warning' }),
			makeNode({ id: 3, name: 'crit-1', status: 'online', maxAlertSeverity: 'critical' }),
			makeNode({ id: 4, name: 'off-1', status: 'offline' }),
			makeNode({ id: 5, name: 'unk-1', status: 'unknown', sshLatencyMs: null }),
			makeNode({ id: 6, name: 'pause-1', status: 'paused', sshLatencyMs: null })
		];

		render(RadarCanvas, {
			props: { nodes: mixed, ringMode: 'pressure', labelMode: 'auto' }
		});

		expect(screen.getByTestId('radar-ring-label-0')).toHaveTextContent('< 50%');
		expect(screen.getByTestId('radar-ring-label-1')).toHaveTextContent('50–80%');
		expect(screen.getByTestId('radar-ring-label-2')).toHaveTextContent('> 80%');

		expect(screen.getByTestId('radar-node-1')).toHaveAttribute('data-visual-state', 'healthy');
		expect(screen.getByTestId('radar-node-2')).toHaveAttribute('data-visual-state', 'warning');
		expect(screen.getByTestId('radar-node-3')).toHaveAttribute('data-visual-state', 'critical');
		expect(screen.getByTestId('radar-node-4')).toHaveAttribute('data-visual-state', 'offline');
		expect(screen.getByTestId('radar-node-5')).toHaveAttribute('data-visual-state', 'unknown');
		expect(screen.getByTestId('radar-node-6')).toHaveAttribute('data-visual-state', 'paused');
	});

	it('renders bearing hairline and target-lock brackets only for selected or hovered node', async () => {
		const nodes = [makeNode({ id: 1, name: 'alpha' }), makeNode({ id: 2, name: 'beta' })];
		const { rerender } = render(RadarCanvas, {
			props: { nodes, ringMode: 'latency', labelMode: 'auto', selectedId: null }
		});

		expect(screen.queryByTestId('radar-bearing-hairline')).not.toBeInTheDocument();
		expect(screen.queryByTestId('radar-target-lock')).not.toBeInTheDocument();

		await fireEvent.mouseEnter(screen.getByTestId('radar-node-1'));
		expect(screen.getByTestId('radar-bearing-hairline')).toBeInTheDocument();
		expect(screen.queryByTestId('radar-target-lock')).not.toBeInTheDocument();

		await rerender({ nodes, ringMode: 'latency', labelMode: 'auto', selectedId: 2 });
		expect(screen.getByTestId('radar-bearing-hairline')).toBeInTheDocument();
		expect(screen.getByTestId('radar-target-lock')).toBeInTheDocument();
	});

	it('supports click, keyboard Enter/Space selection, blank canvas deselect, and Escape', async () => {
		const onSelect = vi.fn();
		const nodes = [makeNode({ id: 7, name: 'db-primary', sshLatencyMs: 14 })];

		render(RadarCanvas, {
			props: { nodes, ringMode: 'latency', labelMode: 'auto', selectedId: 7, onSelect }
		});

		const blip = screen.getByTestId('radar-node-7');
		expect(blip).toHaveAttribute('role', 'button');
		expect(blip.getAttribute('aria-label')).toContain('db-primary');
		expect(blip.getAttribute('aria-label')).toContain('healthy');
		expect(blip.getAttribute('aria-label')).toContain('14 ms');

		await fireEvent.click(blip);
		expect(onSelect).toHaveBeenCalledWith(7);

		await fireEvent.keyDown(blip, { key: 'Enter' });
		expect(onSelect).toHaveBeenCalledWith(7);

		await fireEvent.keyDown(blip, { key: ' ' });
		expect(onSelect).toHaveBeenCalledWith(7);

		await fireEvent.click(screen.getByTestId('radar-canvas'));
		expect(onSelect).toHaveBeenCalledWith(null);

		await fireEvent.keyDown(screen.getByTestId('radar-canvas'), { key: 'Escape' });
		expect(onSelect).toHaveBeenCalledWith(null);
	});

	it('controls label visibility according to labelMode (off, auto, all)', async () => {
		const nodes = [
			makeNode({ id: 1, name: 'healthy-one', status: 'online' }),
			makeNode({ id: 2, name: 'warn-one', status: 'warning' })
		];

		const { rerender } = render(RadarCanvas, {
			props: { nodes, ringMode: 'latency', labelMode: 'off' }
		});
		expect(screen.queryByTestId('radar-label-1')).not.toBeInTheDocument();
		expect(screen.queryByTestId('radar-label-2')).not.toBeInTheDocument();

		await rerender({ nodes, ringMode: 'latency', labelMode: 'auto' });
		expect(screen.queryByTestId('radar-label-1')).not.toBeInTheDocument();
		expect(screen.getByTestId('radar-label-2')).toBeInTheDocument();

		await rerender({ nodes, ringMode: 'latency', labelMode: 'all' });
		expect(screen.getByTestId('radar-label-1')).toBeInTheDocument();
		expect(screen.getByTestId('radar-label-2')).toBeInTheDocument();
	});

	it('clusters dense 120-node fleet at zoom=1.0 and triggers zoom-in on cluster click', async () => {
		const dense = Array.from({ length: 120 }, (_, i) =>
			makeNode({
				id: i + 1,
				primaryGroup: { id: (i % 3) + 1, name: `Zone-${(i % 3) + 1}` },
				sshLatencyMs: 20 + (i % 3) * 40
			})
		);
		const onZoomChange = vi.fn();

		render(RadarCanvas, {
			props: {
				nodes: dense,
				ringMode: 'latency',
				labelMode: 'auto',
				zoom: 1,
				onZoomChange
			}
		});

		const clusters = screen.getAllByTestId('radar-cluster');
		expect(clusters.length).toBeGreaterThan(0);

		await fireEvent.click(clusters[0]);
		expect(onZoomChange).toHaveBeenCalled();
		const nextZoom = onZoomChange.mock.calls[0][0] as number;
		expect(nextZoom).toBeGreaterThanOrEqual(1.6);
	});

	it('pauses animations when paused=true or document is hidden via visibilitychange', async () => {
		const nodes = [makeNode({ id: 1 })];
		const { rerender } = render(RadarCanvas, {
			props: { nodes, ringMode: 'latency', labelMode: 'auto', paused: false }
		});
		const canvas = screen.getByTestId('radar-canvas');
		expect(canvas).toHaveAttribute('data-animations-paused', 'false');

		await rerender({ nodes, ringMode: 'latency', labelMode: 'auto', paused: true });
		expect(canvas).toHaveAttribute('data-animations-paused', 'true');
		expect(screen.getByTestId('radar-hub')).toHaveTextContent('Paused');

		await rerender({ nodes, ringMode: 'latency', labelMode: 'auto', paused: false });
		expect(canvas).toHaveAttribute('data-animations-paused', 'false');

		const originalHidden = Object.getOwnPropertyDescriptor(Document.prototype, 'hidden');
		Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
		document.dispatchEvent(new Event('visibilitychange'));
		await Promise.resolve();
		expect(canvas).toHaveAttribute('data-animations-paused', 'true');

		if (originalHidden) {
			Object.defineProperty(document, 'hidden', originalHidden);
		} else {
			Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
		}
		document.dispatchEvent(new Event('visibilitychange'));
	});
});
