import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import ModalShell from './ModalShell.svelte';

function textSnippet(text: string) {
	return createRawSnippet(() => ({
		render: () => `<p>${text}</p>`
	}));
}

describe('ModalShell', () => {
	it('does not render when closed', () => {
		render(ModalShell, {
			open: false,
			title: 'Hidden Modal',
			onClose: vi.fn(),
			children: textSnippet('Body')
		});
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('renders dialog attributes, closes on Escape when idle, and blocks Escape when busy', async () => {
		const onClose = vi.fn();
		const { rerender } = render(ModalShell, {
			open: true,
			title: 'Test Dialog',
			descriptionText: 'Dialog description',
			size: 'xl',
			busy: false,
			onClose,
			children: textSnippet('Dialog body')
		});

		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(screen.getByText('Test Dialog')).toBeInTheDocument();
		expect(screen.getByText('Dialog description')).toBeInTheDocument();
		expect(screen.getByText('Dialog body')).toBeInTheDocument();

		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);

		await rerender({ busy: true });
		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
	});
});
