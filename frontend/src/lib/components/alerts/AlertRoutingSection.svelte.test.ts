import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import AlertRoutingSection from './AlertRoutingSection.svelte';
import {
	deleteAlertRoutingRule,
	listAlertRoutingRules,
	updateAlertRoutingRule,
	type AlertRoutingRule
} from '$lib/api/alertRouting';
import { ApiError, listGroups } from '$lib/api/client';
import type { AlertChannel } from '$lib/alerts/types';

vi.mock('$lib/api/alertRouting', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/alertRouting')>();
	return {
		...actual,
		listAlertRoutingRules: vi.fn(),
		updateAlertRoutingRule: vi.fn(),
		deleteAlertRoutingRule: vi.fn(),
		createAlertRoutingRule: vi.fn()
	};
});

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn()
	};
});

const channels: AlertChannel[] = [
	{
		id: 3,
		name: 'Ops ntfy',
		kind: 'ntfy',
		enabled: true,
		targetHint: 'https://ntfy.sh/ops',
		hasSecret: true,
		customHeaderName: '',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-01T00:00:00Z'
	}
];

const enabledRule: AlertRoutingRule = {
	id: 101,
	name: 'Prod Critical -> ntfy',
	enabled: true,
	priority: 10,
	channel_id: 3,
	channel_name: 'Ops ntfy',
	channel_kind: 'ntfy',
	severities: ['critical'],
	group_id: 7,
	group_name: 'Production',
	stop_on_match: true,
	created_by: 1,
	created_at: '2026-12-01T00:00:00Z',
	updated_at: '2026-12-01T00:00:00Z'
};

const disabledRule: AlertRoutingRule = {
	id: 102,
	name: 'Catch-All Fallback',
	enabled: false,
	priority: 200,
	channel_id: 3,
	channel_name: 'Ops ntfy',
	channel_kind: 'ntfy',
	severities: [],
	group_id: null,
	stop_on_match: false,
	created_by: 1,
	created_at: '2026-12-01T00:00:00Z',
	updated_at: '2026-12-01T00:00:00Z'
};

beforeEach(() => {
	vi.mocked(listAlertRoutingRules).mockReset();
	vi.mocked(updateAlertRoutingRule).mockReset();
	vi.mocked(deleteAlertRoutingRule).mockReset();
	vi.mocked(listGroups).mockReset().mockResolvedValue([
		{ id: 7, name: 'Production', description: null, createdAt: '', updatedAt: '' }
	]);
});

describe('AlertRoutingSection', () => {
	it('renders legacy fallback banner when zero enabled rules exist', async () => {
		vi.mocked(listAlertRoutingRules).mockResolvedValueOnce([disabledRule]);

		render(AlertRoutingSection, {
			props: { channels, canManageAlerts: true, allowAllScope: true }
		});

		await waitFor(() => {
			expect(screen.getByTestId('routing-fallback-banner')).toBeTruthy();
		});
		expect(screen.queryByTestId('routing-active-banner')).toBeNull();
		expect(screen.getByTestId('routing-row-102')).toHaveTextContent('All severities');
		expect(screen.getByTestId('routing-row-102')).toHaveTextContent('All groups');
	});

	it('renders active routing banner, supports toggle, edit modal, and delete confirmation', async () => {
		vi.mocked(listAlertRoutingRules).mockResolvedValue([enabledRule, disabledRule]);
		vi.mocked(updateAlertRoutingRule).mockResolvedValueOnce({ ...enabledRule, enabled: false });
		vi.mocked(deleteAlertRoutingRule).mockResolvedValueOnce(undefined);
		const onNotice = vi.fn();

		render(AlertRoutingSection, {
			props: { channels, canManageAlerts: true, allowAllScope: true, onNotice }
		});

		await waitFor(() => {
			expect(screen.getByTestId('routing-active-banner')).toBeTruthy();
		});
		expect(screen.getByTestId('routing-row-101')).toHaveTextContent('Stop on match');
		expect(screen.getByTestId('routing-row-101')).toHaveTextContent('Production');
		expect(screen.getByTestId('routing-row-101')).toHaveTextContent('Ops ntfy');

		// Toggle enabled -> disabled
		await fireEvent.click(screen.getByTestId('routing-toggle-101'));
		await waitFor(() => {
			expect(vi.mocked(updateAlertRoutingRule)).toHaveBeenCalledWith(
				101,
				expect.objectContaining({ enabled: false })
			);
		});
		expect(onNotice).toHaveBeenCalledWith('Disabled routing rule "Prod Critical -> ntfy".');

		// Open Edit modal
		await fireEvent.click(screen.getByTestId('routing-edit-101'));
		expect(screen.getByTestId('routing-rule-modal')).toBeTruthy();
		await fireEvent.click(
			within(screen.getByTestId('routing-rule-modal')).getByRole('button', { name: 'Cancel' })
		);

		// Delete via ModalShell confirmation
		await fireEvent.click(screen.getByTestId('routing-delete-101'));
		const deleteDialog = screen.getByTestId('routing-delete-modal');
		await fireEvent.click(within(deleteDialog).getByTestId('routing-delete-confirm'));
		await waitFor(() => {
			expect(vi.mocked(deleteAlertRoutingRule)).toHaveBeenCalledWith(101);
		});
		expect(onNotice).toHaveBeenCalledWith('Deleted routing rule "Prod Critical -> ntfy".');
	});

	it('hides create, toggle, edit, and delete controls for read-only users', async () => {
		vi.mocked(listAlertRoutingRules).mockResolvedValueOnce([enabledRule]);

		render(AlertRoutingSection, {
			props: { channels, canManageAlerts: false, allowAllScope: false }
		});

		await waitFor(() => {
			expect(screen.getByTestId('routing-row-101')).toBeTruthy();
		});
		expect(screen.queryByTestId('routing-new-button')).toBeNull();
		expect(screen.queryByTestId('routing-toggle-101')).toBeNull();
		expect(screen.queryByTestId('routing-edit-101')).toBeNull();
		expect(screen.queryByTestId('routing-delete-101')).toBeNull();
	});

	it('surfaces load error with retry and invokes onUnauthorized on 401', async () => {
		vi.mocked(listAlertRoutingRules)
			.mockRejectedValueOnce(new Error('Network down'))
			.mockRejectedValueOnce(new ApiError(401, 'unauthorized', 'Session expired'));
		const onUnauthorized = vi.fn();

		render(AlertRoutingSection, {
			props: { channels, canManageAlerts: true, onUnauthorized }
		});

		await waitFor(() => {
			expect(screen.getByTestId('routing-section-error')).toHaveTextContent(
				'Failed to load alert routing rules.'
			);
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(onUnauthorized).toHaveBeenCalledTimes(1);
		});

		const docsLink = screen.getByTestId('routing-docs-link');
		expect(docsLink).toHaveAttribute(
			'href',
			'https://suar.terminalterbuka.com/docs/alerts-routing/'
		);
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
	});
});
