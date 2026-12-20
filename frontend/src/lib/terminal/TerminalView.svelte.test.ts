import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, waitFor } from '@testing-library/svelte';
import TerminalView from './TerminalView.svelte';

const state = vi.hoisted(() => ({
	terms: [] as any[],
	fitAddons: [] as any[],
	clients: [] as any[],
	observers: [] as any[]
}));

vi.mock('@xterm/xterm', () => {
	class Terminal {
		options: Record<string, unknown>;
		cols = 80;
		rows = 24;
		handlers: Array<(event: KeyboardEvent) => boolean> = [];
		focusCount = 0;
		disposeCount = 0;
		dataDisposeCount = 0;

		constructor(options: Record<string, unknown>) {
			this.options = options;
			state.terms.push(this);
		}
		loadAddon() {}
		open() {}
		onData() {
			return {
				dispose: () => {
					this.dataDisposeCount += 1;
				}
			};
		}
		attachCustomKeyEventHandler(handler: (event: KeyboardEvent) => boolean) {
			this.handlers.push(handler);
		}
		focus() {
			this.focusCount += 1;
		}
		reset() {}
		write() {}
		dispose() {
			this.disposeCount += 1;
		}
	}
	return { Terminal };
});

vi.mock('@xterm/addon-fit', () => {
	class FitAddon {
		fitCount = 0;
		disposeCount = 0;
		constructor() {
			state.fitAddons.push(this);
		}
		fit() {
			this.fitCount += 1;
		}
		dispose() {
			this.disposeCount += 1;
		}
	}
	return { FitAddon };
});

vi.mock('$lib/terminal/client', () => {
	class TerminalClient {
		connectCount = 0;
		closeCount = 0;
		disposeCount = 0;
		resizeCalls: Array<[number, number]> = [];
		hooks: any;

		constructor(_url: string, hooks: any) {
			this.hooks = hooks;
			state.clients.push(this);
		}
		connect() {
			this.connectCount += 1;
			return this;
		}
		close() {
			this.closeCount += 1;
		}
		dispose() {
			if (this.disposeCount === 0) this.disposeCount += 1;
		}
		resize(cols: number, rows: number) {
			this.resizeCalls.push([cols, rows]);
		}
	}
	return {
		TerminalClient,
		terminalUrl: () => 'ws://suar.test/api/v1/servers/1/terminal'
	};
});

class ResizeObserverStub {
	observeCount = 0;
	disconnectCount = 0;
	observe() {
		this.observeCount += 1;
	}
	unobserve() {}
	disconnect() {
		this.disconnectCount += 1;
	}
}

function transitionEvent(type: 'pagehide' | 'pageshow', persisted: boolean): Event {
	const event = new Event(type);
	Object.defineProperty(event, 'persisted', { value: persisted });
	return event;
}

beforeEach(() => {
	state.terms.length = 0;
	state.fitAddons.length = 0;
	state.clients.length = 0;
	state.observers.length = 0;
	vi.stubGlobal('ResizeObserver', class extends ResizeObserverStub {
		constructor() {
			super();
			state.observers.push(this);
		}
	});
	vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
		cb(0);
		return 1;
	});
	vi.stubGlobal('cancelAnimationFrame', () => {});
});

describe('terminal view accessibility', () => {
	it('keeps a screen reader buffer and a unique keyboard hint per instance', async () => {
		const { unmount } = render(TerminalView, { serverId: 1 });

		await waitFor(() => expect(state.terms).toHaveLength(1));
		expect(state.terms[0].options.screenReaderMode).toBe(true);

		const host = document.querySelector('[role="application"]');
		expect(host).toHaveAttribute('aria-label', 'Interactive terminal');
		const hintId = host?.getAttribute('aria-describedby');
		expect(hintId).toMatch(/^terminal-keyboard-hint-/);
		expect(document.getElementById(hintId!)).toBeTruthy();
		expect(document.getElementById(hintId!)?.textContent).toContain('Control Shift E');

		unmount();
	});

	it('handles Control+Shift+E as an escape without sending it to the shell', async () => {
		const onEscape = vi.fn();
		render(TerminalView, { serverId: 1, onEscape });

		await waitFor(() => expect(state.terms).toHaveLength(1));
		const handler = state.terms[0].handlers[0];
		expect(
			handler(
				new KeyboardEvent('keydown', {
					key: 'e',
					ctrlKey: true,
					shiftKey: true,
					bubbles: true,
					cancelable: true
				})
			)
		).toBe(false);
		expect(onEscape).toHaveBeenCalledTimes(1);

		const tab = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true });
		expect(handler(tab)).toBe(true);
		expect(onEscape).toHaveBeenCalledTimes(1);
	});
});

describe('terminal view lifecycle', () => {
	it('does not fit, resize or focus a hidden tab until it is activated', async () => {
		const { rerender, unmount } = render(TerminalView, { serverId: 1, active: false });

		await waitFor(() => expect(state.terms).toHaveLength(1));
		const container = document.querySelector('[role="application"]') as HTMLDivElement;
		Object.defineProperty(container, 'clientWidth', { value: 600, configurable: true });
		Object.defineProperty(container, 'clientHeight', { value: 400, configurable: true });

		expect(state.fitAddons[0].fitCount).toBe(0);
		expect(state.clients[0].resizeCalls).toEqual([]);
		expect(state.terms[0].focusCount).toBe(0);

		await rerender({ active: true, focusNonce: 1 });
		expect(state.fitAddons[0].fitCount).toBe(1);
		expect(state.clients[0].resizeCalls).toEqual([[80, 24]]);
		expect(state.terms[0].focusCount).toBe(1);
		unmount();
	});

	it('releases every resource exactly once on unmount and blocks late callbacks', async () => {
		const onStatusChange = vi.fn();
		const onClose = vi.fn();
		const onErrorFrame = vi.fn();
		const removeSpy = vi.spyOn(window, 'removeEventListener');
		const { unmount } = render(TerminalView, {
			serverId: 1,
			onStatusChange,
			onClose,
			onErrorFrame
		});

		await waitFor(() => expect(state.terms).toHaveLength(1));
		const hooks = state.clients[0].hooks;
		hooks.onErrorFrame({ type: 'error', message: 'pty_failed' });
		expect(onErrorFrame).toHaveBeenCalledWith('pty_failed');
		onErrorFrame.mockClear();
		unmount();

		expect(state.terms[0].disposeCount).toBe(1);
		expect(state.terms[0].dataDisposeCount).toBe(1);
		expect(state.fitAddons[0].disposeCount).toBe(1);
		expect(state.observers[0].disconnectCount).toBe(1);
		expect(state.clients[0].disposeCount).toBe(1);
		expect(removeSpy).toHaveBeenCalledWith('pagehide', expect.any(Function));
		expect(removeSpy).toHaveBeenCalledWith('pageshow', expect.any(Function));

		// A listener that survived disposal must not publish stale state.
		hooks.onOutput('late');
		hooks.onStatusChange('open');
		hooks.onClose({ code: 4000, reason: 'exit' });
		hooks.onErrorFrame({ type: 'error', message: 'ssh_connect_failed' });
		expect(onStatusChange).not.toHaveBeenCalled();
		expect(onClose).not.toHaveBeenCalled();
		expect(onErrorFrame).not.toHaveBeenCalled();
		removeSpy.mockRestore();
	});

	it('invalidates the session after a BFCache restore but not while cached', async () => {
		const onStale = vi.fn();
		render(TerminalView, { serverId: 1, onStale });

		await waitFor(() => expect(state.clients).toHaveLength(1));
		window.dispatchEvent(transitionEvent('pagehide', true));
		expect(state.clients[0].disposeCount).toBe(0);

		window.dispatchEvent(transitionEvent('pageshow', true));
		expect(onStale).toHaveBeenCalledTimes(1);
		expect(state.clients[0].disposeCount).toBe(1);

		window.dispatchEvent(transitionEvent('pageshow', true));
		expect(onStale).toHaveBeenCalledTimes(1);
	});

	it('refits and resizes when the client transitions to open', async () => {
		render(TerminalView, { serverId: 1 });
		await waitFor(() => expect(state.clients).toHaveLength(1));

		const host = document.querySelector('[role="application"]') as HTMLDivElement;
		Object.defineProperty(host, 'clientWidth', { value: 960, configurable: true });
		Object.defineProperty(host, 'clientHeight', { value: 480, configurable: true });
		const before = state.fitAddons[0].fitCount;
		state.terms[0].cols = 120;
		state.terms[0].rows = 36;

		state.clients[0].hooks.onStatusChange('open');
		expect(state.fitAddons[0].fitCount).toBeGreaterThan(before);
		expect(state.clients[0].resizeCalls).toContainEqual([120, 36]);
	});

	it('disposes an in-flight handshake on a normal pagehide', async () => {
		const { unmount } = render(TerminalView, { serverId: 1 });

		await waitFor(() => expect(state.clients).toHaveLength(1));
		window.dispatchEvent(transitionEvent('pagehide', false));
		expect(state.clients[0].disposeCount).toBe(1);
		unmount();
		expect(state.clients[0].disposeCount).toBe(1);
	});
});
