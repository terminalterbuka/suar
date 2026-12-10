import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import TerminalTabs from './TerminalTabs.svelte';

vi.mock('$lib/terminal/TerminalView.svelte', async () => ({
	default: (await import('../../routes/(app)/servers/[id]/terminal/terminal-view-stub.svelte'))
		.default
}));

let uuid = 0;

beforeEach(() => {
	uuid = 0;
	vi.stubGlobal('crypto', {
		randomUUID: () => `tab-${++uuid}`
	});
});

function stubs(): HTMLElement[] {
	return screen.queryAllByTestId('terminal-stub');
}

function visiblePanels(): HTMLElement[] {
	return Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]')).filter(
		(panel) => !panel.hasAttribute('hidden')
	);
}

function tabButton(label: RegExp) {
	return screen.getByRole('tab', { name: label });
}

async function addTabs(count: number): Promise<void> {
	const button = screen.getByRole('button', { name: 'New tab' });
	for (let i = 0; i < count; i += 1) {
		await fireEvent.click(button);
	}
}

describe('terminal tabs', () => {
	it('creates the first tab automatically and renders accessible tab controls', async () => {
		render(TerminalTabs, { serverId: 1 });

		await waitFor(() => expect(stubs()).toHaveLength(1));
		expect(tabButton(/Session 1/)).toHaveAttribute('aria-selected', 'true');
		expect(tabButton(/Session 1/)).toHaveAttribute('tabindex', '0');
		expect(screen.getByRole('tablist')).toBeTruthy();

		const tablist = screen.getByRole('tablist');
		const tabEl = tablist.querySelector('button[role="tab"]');
		expect(tabEl).toBeTruthy();
		const closeEl = screen.getByRole('button', { name: 'Close Session 1' });
		expect(closeEl).toBeTruthy();
		const container = tabEl?.closest('[data-tab-container]');
		expect(container).toBeTruthy();
		expect(container?.contains(closeEl)).toBe(true);
		expect(tabEl?.contains(closeEl)).toBe(false);
	});

	it('supports four independent sessions and keeps only the active panel visible', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(3);

		expect(stubs()).toHaveLength(4);
		expect(visiblePanels()).toHaveLength(1);
		for (const stub of stubs()) expect(stub).toHaveAttribute('data-server-id', '1');
	});

	it('switches tabs without remounting their terminal instances', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(1);

		const first = stubs()[0];
		const second = stubs()[1];
		await fireEvent.click(tabButton(/Session 2/));

		expect(stubs()[0]).toBe(first);
		expect(stubs()[1]).toBe(second);
		expect(first).toHaveAttribute('data-active', 'false');
		expect(second).toHaveAttribute('data-active', 'true');
		expect(visiblePanels()).toHaveLength(1);
	});

	it('keeps output and scrollback intact when switching during active output', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(1);

		const first = stubs()[0];
		const output = first.querySelector('[data-testid="stub-output"]')!;
		for (let i = 0; i < 3; i += 1) await fireEvent.click(output);
		expect(output.textContent).toContain('3');

		await fireEvent.click(tabButton(/Session 2/));
		expect(visiblePanels()).toHaveLength(1);
		expect(stubs()[0].querySelector('[data-testid="stub-output"]')?.textContent).toContain('3');

		await fireEvent.click(tabButton(/Session 1/));
		expect(stubs()[0]).toBe(first);
		expect(stubs()[0].querySelector('[data-testid="stub-output"]')?.textContent).toContain('3');
	});

	it('supports roving tabindex with Arrow/Home/End navigation', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(2);

		const first = tabButton(/Session 1/);
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowRight' });
		expect(tabButton(/Session 2/)).toHaveAttribute('aria-selected', 'true');
		expect(document.activeElement).toBe(tabButton(/Session 2/));

		await fireEvent.keyDown(tabButton(/Session 2/), { key: 'ArrowLeft' });
		expect(tabButton(/Session 1/)).toHaveAttribute('aria-selected', 'true');

		await fireEvent.keyDown(tabButton(/Session 1/), { key: 'End' });
		expect(tabButton(/Session 3/)).toHaveAttribute('aria-selected', 'true');

		await fireEvent.keyDown(tabButton(/Session 3/), { key: 'Home' });
		expect(tabButton(/Session 1/)).toHaveAttribute('aria-selected', 'true');
	});

	it('closes a connecting tab immediately and restores focus', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(1);

		const close = screen.getByRole('button', { name: 'Close Session 1' });
		await fireEvent.click(close);

		expect(stubs()).toHaveLength(1);
		expect(screen.getByRole('tab', { name: /Session 2/ })).toBeTruthy();
		expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close Session 2' }));
	});

	it('confirms closing an active session and returns focus to the tab bar', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(1);
		await fireEvent.click(tabButton(/Session 2/));
		await fireEvent.click(stubs()[1].querySelector('[data-testid="stub-open"]')!);

		await fireEvent.click(screen.getByRole('button', { name: 'Close Session 2' }));
		const dialog = screen.getByRole('alertdialog');
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }));

		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(screen.queryByRole('alertdialog')).toBeNull();
		expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close Session 2' }));

		await fireEvent.click(screen.getByRole('button', { name: 'Close Session 2' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Close session' }));
		expect(stubs()).toHaveLength(1);
		expect(document.activeElement).toBe(tabButton(/Session 1/));
	});

	it('reconnects one tab with a fresh instance without touching the others', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(1);

		const other = stubs()[1];
		await fireEvent.click(stubs()[0].querySelector('[data-testid="stub-close-session"]')!);
		await fireEvent.click(tabButton(/Session 1/));
		expect(screen.getByText(/Session ended/)).toBeTruthy();

		await fireEvent.click(screen.getByRole('button', { name: 'Reconnect' }));
		expect(stubs()).toHaveLength(2);
		expect(stubs()[0]).not.toBe(other);
		expect(stubs()[1]).toBe(other);
		expect(screen.queryByRole('button', { name: 'Reconnect' })).toBeNull();
	});

	it('keeps sibling tabs healthy when one handshake fails', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await addTabs(1);
		await fireEvent.click(stubs()[0].querySelector('[data-testid="stub-open"]')!);
		await fireEvent.click(tabButton(/Session 2/));
		await fireEvent.click(stubs()[1].querySelector('[data-testid="stub-error"]')!);

		expect(stubs()[1]).toHaveAttribute('data-active', 'true');
		expect(screen.getByText(/Unable to open the session/)).toBeTruthy();
	});

	it('marks a BFCache-restored tab stale and requires reconnect', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await fireEvent.click(screen.getByTestId('stub-stale'));

		expect(screen.getByText(/connection to Suar was lost/)).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Reconnect' })).toBeTruthy();
	});

	it('leaves the terminal for the active tab button on Ctrl+Shift+E', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));
		await fireEvent.click(screen.getByTestId('stub-escape'));

		expect(document.activeElement).toBe(tabButton(/Session 1/));
	});

	it('shows an empty state after the last tab is closed', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));

		await fireEvent.click(screen.getByRole('button', { name: 'Close Session 1' }));
		expect(stubs()).toHaveLength(0);
		expect(screen.getByText('No terminal sessions are open.')).toBeTruthy();
		expect(document.activeElement).toBe(screen.getByRole('button', { name: 'New tab' }));
	});

	it('displays ErrorFrame details when a session fails with an ErrorFrame and clears on reconnect', async () => {
		render(TerminalTabs, { serverId: 1 });
		await waitFor(() => expect(stubs()).toHaveLength(1));

		await fireEvent.click(screen.getByTestId('stub-error-frame'));
		await fireEvent.click(screen.getByTestId('stub-error'));
		expect(screen.getByText(/SSH connection failed/)).toBeTruthy();
		expect(screen.getByText(/Verify host reachability, host key trust, and credentials/)).toBeTruthy();

		await fireEvent.click(screen.getByRole('button', { name: 'Reconnect' }));
		expect(screen.queryByText(/SSH connection failed/)).toBeNull();
	});
});
