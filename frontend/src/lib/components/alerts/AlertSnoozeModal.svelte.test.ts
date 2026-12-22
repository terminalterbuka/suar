import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import AlertSnoozeModal from './AlertSnoozeModal.svelte';

describe('AlertSnoozeModal', () => {
	it('submits selected duration preset and reason', async () => {
		const onSubmit = vi.fn();
		const onClose = vi.fn();

		render(AlertSnoozeModal, {
			props: {
				open: true,
				scopeType: 'server',
				targetId: 9,
				targetName: 'db-01',
				onClose,
				onSubmit
			}
		});

		await fireEvent.click(screen.getByTestId('snooze-preset-until-cleared'));
		await fireEvent.input(screen.getByTestId('snooze-reason-input'), {
			target: { value: 'kernel upgrade' }
		});
		await fireEvent.click(screen.getByTestId('snooze-submit-button'));

		expect(onSubmit).toHaveBeenCalledWith({
			scopeType: 'server',
			targetId: 9,
			durationMinutes: null,
			reason: 'kernel upgrade'
		});
	});
});
