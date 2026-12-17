import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/svelte';
import type { FleetHeartbeat } from '$lib/fleet/types';
import { formatLocalTime, formatUtcTime } from '$lib/utils/datetime';
import HeartbeatStrip from './HeartbeatStrip.svelte';

function expectedSlotTitle(recordedAt: string, status: string): string {
	const local = formatLocalTime(recordedAt) ?? recordedAt;
	const utc = formatUtcTime(recordedAt);
	const timePart = utc && utc !== local ? `${local} (${utc})` : local;
	return `${timePart} — ${status}`;
}

describe('HeartbeatStrip', () => {
	it('renders 24 empty muted slots and dash when there are no samples', () => {
		render(HeartbeatStrip, { props: { heartbeats: [], uptimePercent: null } });

		const strip = screen.getByTestId('heartbeat-strip');
		expect(strip).toHaveAttribute('aria-label', 'Uptime unavailable, no monitoring samples');

		const slots = screen.getAllByTestId('heartbeat-slot');
		expect(slots).toHaveLength(24);
		for (const slot of slots) {
			expect(slot.getAttribute('data-status')).toBe('empty');
			expect(slot.getAttribute('title')).toBe('No sample data');
			expect(slot.className).toContain('bg-muted-foreground/20');
		}

		const uptime = screen.getByTestId('heartbeat-uptime');
		expect(uptime).toHaveTextContent('—');
		expect(uptime.className).toContain('tabular-nums');
	});

	it('left-pads partial history, preserves chronological order, and exposes accessible tooltips', () => {
		const heartbeats: FleetHeartbeat[] = [
			{ recordedAt: '2026-11-20T11:57:00Z', status: 'online' },
			{ recordedAt: '2026-11-20T11:58:00Z', status: 'degraded' },
			{ recordedAt: '2026-11-20T11:59:00Z', status: 'offline' }
		];
		render(HeartbeatStrip, { props: { heartbeats, uptimePercent: 66.7 } });

		const slots = screen.getAllByTestId('heartbeat-slot');
		expect(slots).toHaveLength(24);

		for (let i = 0; i < 21; i++) {
			expect(slots[i].getAttribute('data-status')).toBe('empty');
		}

		expect(slots[21].getAttribute('data-status')).toBe('online');
		expect(slots[21].className).toContain('bg-emerald-500');
		expect(slots[21].className).toContain('w-1');
		expect(slots[21].className).toContain('h-5');
		expect(slots[21].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:57:00Z', 'Online'));

		expect(slots[22].getAttribute('data-status')).toBe('degraded');
		expect(slots[22].className).toContain('bg-amber-500');
		expect(slots[22].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:58:00Z', 'Degraded'));

		expect(slots[23].getAttribute('data-status')).toBe('offline');
		expect(slots[23].className).toContain('bg-destructive');
		expect(slots[23].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:59:00Z', 'Offline'));

		const uptime = screen.getByTestId('heartbeat-uptime');
		expect(uptime).toHaveTextContent('66.7%');
		expect(uptime.className).toContain('tabular-nums');
		expect(uptime.className).toContain('text-destructive');
		expect(screen.getByTestId('heartbeat-strip')).toHaveAttribute(
			'aria-label',
			'Uptime 66.7% across last 3 checks'
		);
	});

	it('caps rendered bars to the most recent 24 samples and formats high uptime', () => {
		const heartbeats: FleetHeartbeat[] = Array.from({ length: 30 }, (_, idx) => ({
			recordedAt: `2026-11-20T11:${String(idx).padStart(2, '0')}:00Z`,
			status: idx < 6 ? 'offline' : 'online'
		}));
		render(HeartbeatStrip, { props: { heartbeats, uptimePercent: 100 } });

		const slots = screen.getAllByTestId('heartbeat-slot');
		expect(slots).toHaveLength(24);
		expect(slots[0].getAttribute('data-status')).toBe('online');
		expect(slots[0].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:06:00Z', 'Online'));
		expect(slots[23].getAttribute('title')).toBe(expectedSlotTitle('2026-11-20T11:29:00Z', 'Online'));

		const uptime = screen.getByTestId('heartbeat-uptime');
		expect(uptime).toHaveTextContent('100%');
		expect(uptime.className).toContain('text-emerald-700');
	});

	it('applies emerald (>=99), amber (80-98.9), destructive (<80), and muted (null) color thresholds', () => {
		const r1 = render(HeartbeatStrip, { props: { heartbeats: [], uptimePercent: 99 } });
		expect(screen.getByTestId('heartbeat-uptime').className).toContain('text-emerald-700');
		r1.unmount();

		const r2 = render(HeartbeatStrip, { props: { heartbeats: [], uptimePercent: 80 } });
		expect(screen.getByTestId('heartbeat-uptime').className).toContain('text-orange-600');
		r2.unmount();

		const r3 = render(HeartbeatStrip, { props: { heartbeats: [], uptimePercent: 79.9 } });
		expect(screen.getByTestId('heartbeat-uptime').className).toContain('text-destructive');
		r3.unmount();

		render(HeartbeatStrip, { props: { heartbeats: [], uptimePercent: null } });
		expect(screen.getByTestId('heartbeat-uptime').className).toContain('text-muted-foreground');
	});
});
