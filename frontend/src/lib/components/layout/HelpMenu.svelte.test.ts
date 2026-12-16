import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import HelpMenu from './HelpMenu.svelte';

const EXPECTED_LINKS = [
	{
		name: /Documentation/i,
		href: 'https://github.com/terminalterbuka/suar/tree/main/docs'
	},
	{
		name: /Security Model/i,
		href: 'https://github.com/terminalterbuka/suar/blob/main/docs/SECURITY_MODEL.md'
	},
	{
		name: /MCP Guide/i,
		href: 'https://github.com/terminalterbuka/suar/blob/main/docs/MCP.md'
	},
	{
		name: /Report Issue \/ Feedback/i,
		href: 'https://github.com/terminalterbuka/suar/issues'
	},
	{
		name: /Support Suar/i,
		href: 'https://saweria.co/terminalterbuka'
	}
];

describe('HelpMenu', () => {
	it('toggles open and closed on trigger click', async () => {
		render(HelpMenu);

		const trigger = screen.getByRole('button', { name: 'Help and support' });
		expect(trigger).toHaveAttribute('aria-haspopup', 'menu');
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('menu')).toBeNull();

		await fireEvent.click(trigger);
		expect(trigger).toHaveAttribute('aria-expanded', 'true');
		expect(screen.getByRole('menu')).toBeTruthy();
		expect(screen.getByText('Help and Support')).toBeTruthy();

		await fireEvent.click(trigger);
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('menu')).toBeNull();
	});

	it('renders all external links with target="_blank", rel="noopener noreferrer", and expected hrefs', async () => {
		render(HelpMenu);

		await fireEvent.click(screen.getByRole('button', { name: 'Help and support' }));
		const items = screen.getAllByRole('menuitem');
		expect(items).toHaveLength(EXPECTED_LINKS.length);

		for (const expected of EXPECTED_LINKS) {
			const link = screen.getByRole('menuitem', { name: expected.name });
			expect(link).toHaveAttribute('href', expected.href);
			expect(link).toHaveAttribute('target', '_blank');
			expect(link).toHaveAttribute('rel', 'noopener noreferrer');
		}
	});

	it('closes on Escape key', async () => {
		render(HelpMenu);

		const trigger = screen.getByRole('button', { name: 'Help and support' });
		await fireEvent.click(trigger);
		expect(screen.getByRole('menu')).toBeTruthy();

		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
	});

	it('closes on click outside', async () => {
		render(HelpMenu);

		const trigger = screen.getByRole('button', { name: 'Help and support' });
		await fireEvent.click(trigger);
		expect(screen.getByRole('menu')).toBeTruthy();

		await fireEvent.click(document.body);
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
	});

	it('closes when a menu link is clicked', async () => {
		render(HelpMenu);

		const trigger = screen.getByRole('button', { name: 'Help and support' });
		await fireEvent.click(trigger);
		const docLink = screen.getByRole('menuitem', { name: /Documentation/i });

		await fireEvent.click(docLink);
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
	});
});
