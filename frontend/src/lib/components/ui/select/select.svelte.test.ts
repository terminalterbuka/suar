import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import Select from './select.svelte';

const OPTIONS = [
	{ value: 'ssh_key', label: 'SSH Private Key' },
	{ value: 'password', label: 'Password' },
	{ value: 'disabled_opt', label: 'Disabled Option', disabled: true }
];

describe('ui/select custom accessible combobox', () => {
	it('opens listbox on click, reflects aria-expanded/aria-selected, and selects option', async () => {
		const onchange = vi.fn();
		render(Select, {
			id: 'auth-method',
			'aria-label': 'Authentication Method',
			options: OPTIONS,
			value: 'ssh_key',
			onchange
		});

		const trigger = screen.getByRole('combobox', { name: 'Authentication Method' });
		expect(trigger.getAttribute('aria-expanded')).toBe('false');
		expect(trigger.textContent?.trim()).toBe('SSH Private Key');

		await fireEvent.click(trigger);
		expect(trigger.getAttribute('aria-expanded')).toBe('true');

		const listbox = screen.getByRole('listbox');
		expect(listbox).toBeTruthy();
		expect(screen.getByRole('option', { name: 'SSH Private Key' }).getAttribute('aria-selected')).toBe('true');
		expect(screen.getByRole('option', { name: 'Password' }).getAttribute('aria-selected')).toBe('false');

		await fireEvent.click(screen.getByRole('option', { name: 'Password' }));
		expect(onchange).toHaveBeenCalledWith('password');
		expect(trigger.getAttribute('aria-expanded')).toBe('false');
		expect(trigger.textContent?.trim()).toBe('Password');
		expect(screen.queryByRole('listbox')).toBeNull();
	});

	it('supports keyboard ArrowDown, Enter, and Escape with focus restoration', async () => {
		const onchange = vi.fn();
		render(Select, {
			'aria-label': 'Filter',
			options: OPTIONS,
			value: 'ssh_key',
			onchange
		});

		const trigger = screen.getByRole('combobox', { name: 'Filter' });
		trigger.focus();

		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		expect(trigger.getAttribute('aria-expanded')).toBe('true');

		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		await fireEvent.keyDown(trigger, { key: 'Enter' });
		expect(onchange).toHaveBeenCalledWith('password');
		expect(trigger.getAttribute('aria-expanded')).toBe('false');
		expect(trigger.textContent?.trim()).toBe('Password');

		await fireEvent.keyDown(trigger, { key: 'ArrowUp' });
		expect(trigger.getAttribute('aria-expanded')).toBe('true');
		await fireEvent.keyDown(trigger, { key: 'Escape' });
		expect(trigger.getAttribute('aria-expanded')).toBe('false');
		expect(document.activeElement).toBe(trigger);
	});

	it('closes when clicking outside and ignores disabled options', async () => {
		const onchange = vi.fn();
		render(Select, {
			'aria-label': 'Outside test',
			options: OPTIONS,
			value: 'ssh_key',
			onchange
		});

		const trigger = screen.getByRole('combobox', { name: 'Outside test' });
		await fireEvent.click(trigger);
		expect(screen.getByRole('listbox')).toBeTruthy();

		const disabledOpt = screen.getByRole('option', { name: 'Disabled Option' }) as HTMLButtonElement;
		expect(disabledOpt.disabled).toBe(true);
		await fireEvent.click(disabledOpt);
		expect(onchange).not.toHaveBeenCalled();

		await fireEvent.pointerDown(document.body);
		expect(screen.queryByRole('listbox')).toBeNull();
		expect(trigger.getAttribute('aria-expanded')).toBe('false');
	});
});
