import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import AlertRoutingRuleModal from './AlertRoutingRuleModal.svelte';
import { listGroups } from '$lib/api/client';
import {
	createAlertRoutingRule,
	updateAlertRoutingRule,
	type AlertRoutingRule
} from '$lib/api/alertRouting';
import type { AlertChannel } from '$lib/alerts/types';
import { ApiError } from '$lib/api/client';

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn()
	};
});

vi.mock('$lib/api/alertRouting', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/alertRouting')>();
	return {
		...actual,
		createAlertRoutingRule: vi.fn(),
		updateAlertRoutingRule: vi.fn()
	};
});

const sampleChannels: AlertChannel[] = [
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
	},
	{
		id: 4,
		name: 'Ops SMTP',
		kind: 'smtp',
		enabled: true,
		targetHint: 'smtp.example.com:587',
		hasSecret: false,
		customHeaderName: '',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-01T00:00:00Z'
	}
];

beforeEach(() => {
	vi.mocked(listGroups).mockReset().mockResolvedValue([
		{ id: 7, name: 'Production', description: null, createdAt: '', updatedAt: '' },
		{ id: 8, name: 'Staging', description: null, createdAt: '', updatedAt: '' }
	]);
	vi.mocked(createAlertRoutingRule).mockReset();
	vi.mocked(updateAlertRoutingRule).mockReset();
});

describe('AlertRoutingRuleModal', () => {
	it('creates a routing rule with priority, severities, group, channel, and stop_on_match', async () => {
		vi.mocked(createAlertRoutingRule).mockResolvedValueOnce({
			id: 50,
			name: 'Prod Critical -> SMTP',
			enabled: true,
			priority: 25,
			channel_id: 4,
			severities: ['critical', 'warning'],
			group_id: 7,
			stop_on_match: true,
			created_by: 1,
			created_at: '2026-12-01T00:00:00Z',
			updated_at: '2026-12-01T00:00:00Z'
		});
		const onSuccess = vi.fn();

		render(AlertRoutingRuleModal, {
			props: {
				modal: { kind: 'create' },
				channels: sampleChannels,
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess
			}
		});

		const dialog = screen.getByTestId('routing-rule-modal');
		await waitFor(() => expect(vi.mocked(listGroups)).toHaveBeenCalled());

		// Empty name validation
		await fireEvent.click(within(dialog).getByTestId('routing-modal-submit'));
		expect(within(dialog).getByTestId('routing-modal-error')).toHaveTextContent(
			'Rule name is required.'
		);

		await fireEvent.input(within(dialog).getByLabelText('Rule name'), {
			target: { value: 'Prod Critical -> SMTP' }
		});
		// Out of range priority validation
		await fireEvent.input(within(dialog).getByLabelText('Priority'), {
			target: { value: '99999' }
		});
		await fireEvent.click(within(dialog).getByTestId('routing-modal-submit'));
		expect(within(dialog).getByTestId('routing-modal-error')).toHaveTextContent(
			'Priority must be a whole number between 0 and 10000.'
		);

		await fireEvent.input(within(dialog).getByLabelText('Priority'), {
			target: { value: '25' }
		});

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Target Channel' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Ops SMTP (SMTP)' }));

		await fireEvent.click(within(dialog).getByTestId('rr-sev-critical'));
		await fireEvent.click(within(dialog).getByTestId('rr-sev-warning'));
		// Toggle info on and off to verify removal branch
		await fireEvent.click(within(dialog).getByTestId('rr-sev-info'));
		await fireEvent.click(within(dialog).getByTestId('rr-sev-info'));

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Server Group' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Production' }));

		await fireEvent.click(within(dialog).getByTestId('rr-stop-on-match'));
		await fireEvent.click(within(dialog).getByTestId('routing-modal-submit'));

		await waitFor(() => {
			expect(vi.mocked(createAlertRoutingRule)).toHaveBeenCalledWith({
				name: 'Prod Critical -> SMTP',
				enabled: true,
				priority: 25,
				channel_id: 4,
				severities: ['critical', 'warning'],
				group_id: 7,
				stop_on_match: true
			});
		});
		expect(onSuccess).toHaveBeenCalledWith('Created routing rule "Prod Critical -> SMTP".');
	});

	it('hides All server groups when allowAllScope is false and pre-selects first allowed group', async () => {
		vi.mocked(createAlertRoutingRule).mockResolvedValueOnce({
			id: 51,
			name: 'Scoped Rule',
			enabled: true,
			priority: 100,
			channel_id: 3,
			severities: [],
			group_id: 7,
			stop_on_match: false,
			created_by: 2,
			created_at: '2026-12-01T00:00:00Z',
			updated_at: '2026-12-01T00:00:00Z'
		});

		render(AlertRoutingRuleModal, {
			props: {
				modal: { kind: 'create' },
				channels: sampleChannels,
				allowAllScope: false,
				onClose: vi.fn(),
				onSuccess: vi.fn()
			}
		});

		const dialog = screen.getByTestId('routing-rule-modal');
		await waitFor(() => expect(vi.mocked(listGroups)).toHaveBeenCalled());

		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Server Group' }));
		expect(screen.queryByRole('option', { name: 'All server groups' })).toBeNull();
		await fireEvent.click(screen.getByRole('option', { name: 'Production' }));

		await fireEvent.input(within(dialog).getByLabelText('Rule name'), {
			target: { value: 'Scoped Rule' }
		});
		await fireEvent.click(within(dialog).getByTestId('routing-modal-submit'));

		await waitFor(() => {
			expect(vi.mocked(createAlertRoutingRule)).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'Scoped Rule',
					group_id: 7
				})
			);
		});
	});

	it('edits an existing routing rule and surfaces API errors', async () => {
		const existing: AlertRoutingRule = {
			id: 60,
			name: 'Existing Rule',
			enabled: true,
			priority: 15,
			channel_id: 3,
			severities: ['critical'],
			group_id: null,
			stop_on_match: false,
			created_by: 1,
			created_at: '2026-12-01T00:00:00Z',
			updated_at: '2026-12-01T00:00:00Z'
		};
		vi.mocked(updateAlertRoutingRule)
			.mockRejectedValueOnce(new ApiError(403, 'forbidden', 'Denied'))
			.mockResolvedValueOnce({ ...existing, name: 'Updated Rule' });
		const onSuccess = vi.fn();

		render(AlertRoutingRuleModal, {
			props: {
				modal: { kind: 'edit', rule: existing },
				channels: sampleChannels,
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess
			}
		});

		const dialog = screen.getByTestId('routing-rule-modal');
		await fireEvent.input(within(dialog).getByLabelText('Rule name'), {
			target: { value: 'Updated Rule' }
		});
		await fireEvent.click(within(dialog).getByTestId('routing-modal-submit'));

		await waitFor(() => {
			expect(within(dialog).getByTestId('routing-modal-error')).toBeTruthy();
		});

		await fireEvent.click(within(dialog).getByTestId('routing-modal-submit'));
		await waitFor(() => {
			expect(onSuccess).toHaveBeenCalledWith('Updated routing rule "Updated Rule".');
		});
	});

	it('shows warning and disables submit when no channels exist', () => {
		render(AlertRoutingRuleModal, {
			props: {
				modal: { kind: 'create' },
				channels: [],
				allowAllScope: true,
				onClose: vi.fn(),
				onSuccess: vi.fn()
			}
		});

		const dialog = screen.getByTestId('routing-rule-modal');
		expect(within(dialog).getByTestId('routing-no-channels-warning')).toBeTruthy();
		expect(within(dialog).getByTestId('routing-modal-submit')).toBeDisabled();
	});
});
