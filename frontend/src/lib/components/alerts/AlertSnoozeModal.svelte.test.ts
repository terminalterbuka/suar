import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import AlertSnoozeModal from './AlertSnoozeModal.svelte';

describe('AlertSnoozeModal', () => {
	it('renders padded Card.Content and Card.Footer inside ModalShell and submits single-server snooze', async () => {
		const onSubmit = vi.fn();
		const onClose = vi.fn();
		const { container } = render(AlertSnoozeModal, {
			props: {
				open: true,
				scopeType: 'server',
				targetId: 7,
				targetName: 'web-01',
				onClose,
				onSubmit
			}
		});

		const content = container.querySelector('[data-slot="card-content"]');
		const footer = container.querySelector('[data-slot="card-footer"]');
		expect(content?.className).toContain('px-5');
		expect(footer?.className).toContain('px-5');
		expect(footer?.className).toContain('border-t');

		await fireEvent.click(screen.getByTestId('snooze-preset-until-cleared'));
		await fireEvent.input(screen.getByTestId('snooze-reason-input'), {
			target: { value: '  kernel upgrade  ' }
		});
		await fireEvent.click(screen.getByTestId('snooze-submit-button'));

		expect(onSubmit).toHaveBeenCalledWith({
			scopeType: 'server',
			targetId: 7,
			durationMinutes: null,
			reason: 'kernel upgrade'
		});
	});

	it('supports custom bulk description override', () => {
		render(AlertSnoozeModal, {
			props: {
				open: true,
				scopeType: 'server',
				targetId: 0,
				targetName: '3 servers',
				descriptionOverride: 'Suppress alert notifications for 3 selected servers.',
				onClose: vi.fn(),
				onSubmit: vi.fn()
			}
		});
		expect(
			screen.getByText('Suppress alert notifications for 3 selected servers.')
		).toBeTruthy();
	});
});
