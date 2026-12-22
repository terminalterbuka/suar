import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import type { AlertSnooze } from '$lib/api/snooze';
import ActiveSnoozesPanel from './ActiveSnoozesPanel.svelte';

const snoozes: AlertSnooze[] = [
	{
		id: 10,
		scopeType: 'server',
		targetId: 1,
		targetName: 'web-01',
		reason: 'kernel update',
		startsAt: '2026-12-23T00:00:00Z',
		expiresAt: null,
		createdAt: '2026-12-23T00:00:00Z'
	},
	{
		id: 11,
		scopeType: 'group',
		targetId: 3,
		targetName: 'prod',
		reason: 'scheduled window',
		startsAt: '2026-12-23T00:00:00Z',
		expiresAt: '2026-12-23T02:00:00Z',
		createdAt: '2026-12-23T00:00:00Z'
	}
];

describe('ActiveSnoozesPanel', () => {
	it('renders active snoozes with scope badges, Until cleared label, and fires Unsnooze', async () => {
		const onUnsnooze = vi.fn();
		const onOpenSnooze = vi.fn();

		render(ActiveSnoozesPanel, {
			props: {
				snoozes,
				canManage: true,
				onUnsnooze,
				onOpenSnooze
			}
		});

		expect(screen.getByText('web-01')).toBeInTheDocument();
		expect(screen.getByText('prod')).toBeInTheDocument();
		expect(screen.getByText('Until cleared')).toBeInTheDocument();
		expect(screen.getByText('kernel update')).toBeInTheDocument();

		await fireEvent.click(screen.getByTestId('active-snooze-unsnooze-10'));
		expect(onUnsnooze).toHaveBeenCalledWith(10);

		await fireEvent.click(screen.getByTestId('alerts-open-snooze-btn'));
		expect(onOpenSnooze).toHaveBeenCalledTimes(1);
	});
});
