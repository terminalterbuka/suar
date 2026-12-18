import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte';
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

const OPERATOR_GUIDE_URL = EXPECTED_LINKS[0].href.replace(
	'/tree/main/docs',
	'/blob/main/docs/OPERATOR_GUIDE.md'
);

const ALL_EXPECTED_LINKS = [
	EXPECTED_LINKS[0],
	{
		name: /Operator Guide/i,
		href: OPERATOR_GUIDE_URL
	},
	...EXPECTED_LINKS.slice(1)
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
		expect(items).toHaveLength(ALL_EXPECTED_LINKS.length);

		for (const expected of ALL_EXPECTED_LINKS) {
			const link = screen.getByRole('menuitem', { name: expected.name });
			expect(link).toHaveAttribute('href', expected.href);
			expect(link).toHaveAttribute('target', '_blank');
			expect(link).toHaveAttribute('rel', 'noopener noreferrer');
		}
	});

	it('switches to the offline-friendly Operator Reference tab with core topics and full guide link', async () => {
		render(HelpMenu);

		await fireEvent.click(screen.getByRole('button', { name: 'Help and support' }));

		const linksTab = screen.getByRole('tab', { name: /Links/i });
		const refTab = screen.getByRole('tab', { name: /Operator Reference/i });
		expect(linksTab).toHaveAttribute('aria-selected', 'true');
		expect(refTab).toHaveAttribute('aria-selected', 'false');

		await fireEvent.click(refTab);
		expect(linksTab).toHaveAttribute('aria-selected', 'false');
		expect(refTab).toHaveAttribute('aria-selected', 'true');

		const panel = screen.getByTestId('operator-reference-panel');
		const text = panel.textContent ?? '';
		expect(text).toContain('Online:');
		expect(text).toContain('Degraded:');
		expect(text).toContain('Offline:');
		expect(text).toContain('Unknown:');
		expect(text).toContain('Stale:');
		expect(text).toContain('security updates');
		expect(text).toContain('Restricted');
		expect(text).toContain('systemd-journal');
		expect(text).toContain('adm');
		expect(text).toContain('RAPL');
		expect(text).toContain('Power settings');
		expect(text).toContain('rx_errs + tx_errs');
		expect(text).toContain('dropped');
		expect(text).toContain('0.0 kB');
		expect(text).toContain('chrome://net-internals/#sockets');

		const fullGuideLink = within(screen.getByRole('menu')).getByRole('link', {
			name: /Full Operator Guide/i
		});
		expect(fullGuideLink).toHaveAttribute('href', OPERATOR_GUIDE_URL);
		expect(fullGuideLink).toHaveAttribute('target', '_blank');
		expect(fullGuideLink).toHaveAttribute('rel', 'noopener noreferrer');

		await fireEvent.click(linksTab);
		expect(linksTab).toHaveAttribute('aria-selected', 'true');
		expect(screen.getAllByRole('menuitem')).toHaveLength(ALL_EXPECTED_LINKS.length);
	});

	it('resets active tab back to Links when closed and reopened', async () => {
		render(HelpMenu);

		const trigger = screen.getByRole('button', { name: 'Help and support' });
		await fireEvent.click(trigger);
		await fireEvent.click(screen.getByRole('tab', { name: /Operator Reference/i }));
		expect(screen.getByTestId('operator-reference-panel')).toBeTruthy();

		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();

		await fireEvent.click(trigger);
		expect(screen.getByRole('tab', { name: /Links/i })).toHaveAttribute('aria-selected', 'true');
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
