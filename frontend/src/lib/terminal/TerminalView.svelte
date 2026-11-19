<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { Terminal } from '@xterm/xterm';
	import { FitAddon } from '@xterm/addon-fit';
	import '@xterm/xterm/css/xterm.css';
	import { Button } from '$lib/components/ui/button';
	import { TerminalClient, terminalUrl } from '$lib/terminal/client';
	import type { TerminalCloseInfo, TerminalStatus } from '$lib/terminal/client';

	interface Props {
		serverId: number;
		/** Open immediately when mounted (default true). */
		autostart?: boolean;
		onStatusChange?: (status: TerminalStatus) => void;
		onClose?: (info: TerminalCloseInfo) => void;
		/**
		 * Called when the operator presses Ctrl+Shift+E. The terminal
		 * consumes Tab as input (a PTY needs it), so without an
		 * explicit escape the focus could never leave the terminal
		 * area by keyboard (WCAG 2.1.2).
		 */
		onEscape?: () => void;
	}

	const { serverId, autostart = true, onStatusChange, onClose, onEscape }: Props = $props();

	let container: HTMLDivElement | null = $state(null);
	let client = $state<TerminalClient | null>(null);
	let status = $state<TerminalStatus>('connecting');
	let closeInfo = $state<TerminalCloseInfo | null>(null);

	let term: Terminal | null = null;
	let fitAddon: FitAddon | null = null;
	let resizeObserver: ResizeObserver | null = null;
	let resizeTimer: ReturnType<typeof setTimeout> | null = null;

	function start(): void {
		// One WebSocket = one SSH session: a restart always builds a new
		// client and a fresh terminal buffer.
		stop();
		term?.reset();
		closeInfo = null;
		status = 'connecting';
		client = new TerminalClient(terminalUrl(serverId), {
			onOutput: (data) => term?.write(data),
			onStatusChange: (next) => {
				status = next;
				onStatusChange?.(next);
			},
			onClose: (info) => {
				closeInfo = info;
				onClose?.(info);
			}
		});
		client.connect();
		// The very first fit once the container has layout.
		queueMicrotask(() => fitTerminal());
	}

	function stop(): void {
		if (resizeTimer !== null) {
			clearTimeout(resizeTimer);
			resizeTimer = null;
		}
		client?.close();
		client = null;
	}

	function destroy(): void {
		stop();
		// The observer outlives restarts so a restart keeps following
		// container resizes; it only goes away when the view unmounts.
		resizeObserver?.disconnect();
		resizeObserver = null;
	}

	function fitTerminal(): void {
		if (!fitAddon || !container) return;
		try {
			fitAddon.fit();
		} catch {
			// Container not measurable (hidden/zero size); retry on the
			// next resize event.
			return;
		}
		if (term && term.cols > 0 && term.rows > 0) {
			client?.resize(term.cols, term.rows);
		}
	}

	onMount(() => {
		if (!container) return;
		term = new Terminal({
			fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, "Cascadia Mono", monospace',
			fontSize: 13,
			cursorBlink: true,
			scrollback: 5000,
			// Terminal output comes from a real PTY (LF handling is done
			// remotely); keyboard input is forwarded verbatim.
			convertEol: false,
			// Keep an accessibility buffer so screen readers can read
			// terminal output; without it the canvas renders pixels only
			// and a screen reader has nothing to announce.
			screenReaderMode: true
		});
		fitAddon = new FitAddon();
		term.loadAddon(fitAddon);
		term.open(container);
		term.onData((data) => client?.sendInput(data));
		// Escape hatch for the keyboard trap: xterm forwards Tab (and
		// Shift+Tab) to the remote shell, so keyboard users could never
		// leave the terminal area. Ctrl+Shift+E is intercepted and never
		// reaches the shell; it moves focus to the page's escape target.
		term.attachCustomKeyEventHandler((event) => {
			if (
				event.type === 'keydown' &&
				event.ctrlKey &&
				event.shiftKey &&
				!event.altKey &&
				!event.metaKey &&
				event.key.toLowerCase() === 'e'
			) {
				onEscape?.();
				return false;
			}
			return true;
		});
		term.focus();

		// Resize: debounce to avoid a burst of WindowChange frames while
		// the window is dragged.
		resizeObserver = new ResizeObserver(() => {
			if (resizeTimer !== null) clearTimeout(resizeTimer);
			resizeTimer = setTimeout(() => {
				resizeTimer = null;
				fitTerminal();
			}, 150);
		});
		resizeObserver.observe(container);

		if (autostart) start();
	});

	onDestroy(destroy);
</script>

<div class="flex h-full min-h-0 flex-col">
	<p id="terminal-keyboard-hint" class="sr-only">
		Interactive terminal. Tab and Shift+Tab are sent to the remote shell. Press Control Shift E
		to leave the terminal and move focus to the page controls.
	</p>
	<div
		bind:this={container}
		class="min-h-0 flex-1 overflow-hidden rounded-md border bg-[#101418] p-2"
		aria-label="Interactive terminal"
		aria-describedby="terminal-keyboard-hint"
		role="application"
	></div>
</div>

{#if status === 'closed' && closeInfo}
	<div class="mt-2 flex items-center justify-between gap-2 text-sm">
		<span class="text-muted-foreground">Session closed.</span>
		<Button size="sm" variant="outline" onclick={start}>Open new session</Button>
	</div>
{/if}
