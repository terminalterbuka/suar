import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import TerminalView from './TerminalView.svelte';

// xterm needs a real canvas/PTY; the accessibility wiring under test only
// depends on the options passed to the Terminal constructor and on the
// custom key handler registered after open().
const { instances } = vi.hoisted(() => ({
	instances: [] as Array<{
		options: Record<string, unknown>;
		handlers: Array<(event: KeyboardEvent) => boolean>;
	}>
}));

vi.mock('@xterm/xterm', () => {
	class Terminal {
		options: Record<string, unknown>;
		cols = 80;
		rows = 24;
		handlers: Array<(event: KeyboardEvent) => boolean> = [];

		constructor(options: Record<string, unknown>) {
			this.options = options;
			instances.push(this);
		}
		loadAddon() {}
		open() {}
		onData() {
			return { dispose() {} };
		}
		attachCustomKeyEventHandler(handler: (event: KeyboardEvent) => boolean) {
			this.handlers.push(handler);
		}
		focus() {}
		reset() {}
		write() {}
	}
	return { Terminal };
});

vi.mock('@xterm/addon-fit', () => ({
	FitAddon: class {
		fit() {}
	}
}));

vi.mock('$lib/terminal/client', () => ({
	TerminalClient: class {
		connect() {
			return this;
		}
		close() {}
		resize() {}
	},
	terminalUrl: () => 'ws://suar.test/api/v1/servers/1/terminal'
}));

class ResizeObserverStub {
	observe() {}
	unobserve() {}
	disconnect() {}
}

beforeEach(() => {
	instances.length = 0;
	vi.stubGlobal('ResizeObserver', ResizeObserverStub);
});

describe('terminal view accessibility', () => {
	it('keeps a screen reader buffer and describes how to leave the terminal', async () => {
		render(TerminalView, { serverId: 1 });

		await waitFor(() => expect(instances).toHaveLength(1));
		expect(instances[0].options.screenReaderMode).toBe(true);

		const host = document.querySelector('[role="application"]');
		expect(host).toBeTruthy();
		expect(host).toHaveAttribute('aria-label', 'Interactive terminal');

		const hintId = host?.getAttribute('aria-describedby');
		expect(hintId).toBeTruthy();
		const hint = hintId ? document.getElementById(hintId) : null;
		expect(hint).toBeTruthy();
		expect(hint?.textContent).toContain('Control Shift E');
	});

	it('handles Control+Shift+E as an escape without sending it to the shell', async () => {
		const onEscape = vi.fn();
		render(TerminalView, { serverId: 1, onEscape });

		await waitFor(() => expect(instances).toHaveLength(1));
		const handler = instances[0].handlers[0];
		expect(handler).toBeTruthy();

		const escape = new KeyboardEvent('keydown', {
			key: 'e',
			ctrlKey: true,
			shiftKey: true,
			bubbles: true,
			cancelable: true
		});
		expect(handler(escape)).toBe(false);
		expect(onEscape).toHaveBeenCalledTimes(1);

		// Tab must stay terminal input: the remote shell needs it.
		const tab = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true });
		expect(handler(tab)).toBe(true);
		expect(onEscape).toHaveBeenCalledTimes(1);
	});
});
