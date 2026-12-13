import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import ActionMenu from './ActionMenu.svelte';

describe('ActionMenu', () => {
	it('renders nothing when items list is empty', () => {
		const { container } = render(ActionMenu, { props: { items: [] } });
		expect(container.querySelector('button')).toBeNull();
	});

	it('opens menu, invokes enabled action, supports destructive styling and disabled items, and closes on Escape or outside click', async () => {
		const onEdit = vi.fn();
		const onDelete = vi.fn();
		const onDisabled = vi.fn();

		render(ActionMenu, {
			props: {
				label: 'Row actions',
				triggerTestId: 'row-menu-btn',
				menuTestId: 'row-menu-popover',
				items: [
					{ id: 'edit', label: 'Edit', onclick: onEdit },
					{ id: 'locked', label: 'Locked', disabled: true, onclick: onDisabled },
					{ id: 'delete', label: 'Delete', variant: 'destructive', separatorBefore: true, onclick: onDelete }
				]
			}
		});

		const trigger = screen.getByTestId('row-menu-btn');
		expect(trigger).toHaveAttribute('aria-haspopup', 'menu');
		expect(trigger).toHaveAttribute('aria-expanded', 'false');

		await fireEvent.click(trigger);
		expect(trigger).toHaveAttribute('aria-expanded', 'true');

		const menu = screen.getByTestId('row-menu-popover');
		expect(menu).toBeTruthy();

		const lockedItem = screen.getByRole('menuitem', { name: 'Locked' });
		expect(lockedItem).toBeDisabled();
		await fireEvent.click(lockedItem);
		expect(onDisabled).not.toHaveBeenCalled();

		const deleteItem = screen.getByRole('menuitem', { name: 'Delete' });
		expect(deleteItem.className).toContain('text-destructive');

		// Escape closes menu and keeps trigger accessible
		await fireEvent.keyDown(menu, { key: 'Escape' });
		expect(screen.queryByTestId('row-menu-popover')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');

		// Open again and close via outside pointerdown
		await fireEvent.click(trigger);
		expect(screen.getByTestId('row-menu-popover')).toBeTruthy();
		await fireEvent.pointerDown(document.body);
		expect(screen.queryByTestId('row-menu-popover')).toBeNull();

		// Open again and trigger callback
		await fireEvent.click(trigger);
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Edit' }));
		expect(onEdit).toHaveBeenCalledTimes(1);
		expect(screen.queryByTestId('row-menu-popover')).toBeNull();
	});
});
