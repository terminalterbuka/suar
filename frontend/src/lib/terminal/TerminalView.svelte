<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { Terminal } from '@xterm/xterm';
	import { FitAddon } from '@xterm/addon-fit';
	import '@xterm/xterm/css/xterm.css';
	import { TerminalClient, terminalUrl } from '$lib/terminal/client';
	import type { TerminalCloseInfo, TerminalStatus } from '$lib/terminal/client';

	interface Props {
		serverId: number;
		/** Open immediately when mounted (default true). */
		autostart?: boolean;
		/** False for hidden tabs: skip fit, resize and focus. */
		active?: boolean;
		/** Increment to request terminal focus from the parent tab bar. */
		focusNonce?: number;
		onStatusChange?: (status: TerminalStatus) => void;
		onClose?: (info: TerminalCloseInfo) => void;
		onErrorFrame?: (message: string) => void;
		/**
		 * Ctrl+Shift+E leaves the terminal (Tab is shell input). The parent
		 * moves focus to the active tab button; WCAG 2.1.2.
		 */
		onEscape?: () => void;
		/** BFCache restore: the old session can no longer be trusted. */
		onStale?: () => void;
	}

	const {
		serverId,
		autostart = true,
		active = true,
		focusNonce = 0,
		onStatusChange,
		onClose,
		onErrorFrame,
		onEscape,
		onStale
	}: Props = $props();

	const instanceId = $props.id();
	const hintId = `terminal-keyboard-hint-${instanceId}`;

	let container: HTMLDivElement | null = $state(null);
	let client = $state<TerminalClient | null>(null);
	let status = $state<TerminalStatus>('connecting');
	let closeInfo = $state<TerminalCloseInfo | null>(null);

	let term: Terminal | null = null;
	let fitAddon: FitAddon | null = null;
	let dataSub: { dispose(): void } | null = null;
	let resizeObserver: ResizeObserver | null = null;
	let resizeTimer: ReturnType<typeof setTimeout> | null = null;
	let layoutTimer: ReturnType<typeof setTimeout> | null = null;
	let rafId: number | null = null;

	let disposed = false;
	let suspended = false;
	let staleNotified = false;
	let lastActive = false;
	// focusNonce 0 means "no explicit focus request"; a newly mounted
	// inactive tab must not focus when it first becomes visible.
	let lastNonce = 0;

	function start(): void {
		if (disposed) return;
		// One WebSocket = one SSH session: a restart always builds a new
		// client and a fresh terminal buffer.
		stop();
		term?.reset();
		closeInfo = null;
		status = 'connecting';
		let initialSize: { cols: number; rows: number } | null = null;
		if (active && fitAddon && container && container.clientWidth > 0 && container.clientHeight > 0) {
			try {
				fitAddon.fit();
				if (term && term.cols > 0 && term.rows > 0) {
					initialSize = { cols: term.cols, rows: term.rows };
				}
			} catch {
				// Container not measurable yet; fitTerminal will send size once open.
			}
		}
		client = new TerminalClient(terminalUrl(serverId, initialSize), {
			onOutput: (data) => {
				if (!disposed) term?.write(data);
			},
			onStatusChange: (next) => {
				if (disposed) return;
				status = next;
				onStatusChange?.(next);
				if (next === 'open') {
					afterLayout(() => fitTerminal());
				}
			},
			onClose: (info) => {
				if (disposed) return;
				closeInfo = info;
				onClose?.(info);
			},
			onErrorFrame: (frame) => {
				if (disposed) return;
				onErrorFrame?.(frame.message);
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
	}

	function afterLayout(action: () => void): void {
		if (rafId !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(rafId);
		if (typeof requestAnimationFrame === 'function') {
			rafId = requestAnimationFrame(() => {
				rafId = null;
				action();
			});
		} else {
			layoutTimer = setTimeout(() => {
				layoutTimer = null;
				action();
			}, 0);
		}
	}

	function syncActivation(): void {
		if (disposed || !term || !fitAddon || !container) return;
		if (!active) {
			lastActive = false;
			lastNonce = focusNonce;
			return;
		}
		const becomingActive = !lastActive;
		const focusRequested = focusNonce !== lastNonce;
		lastActive = true;
		lastNonce = focusNonce;
		if (!becomingActive && !focusRequested) return;
		afterLayout(() => {
			if (disposed || !active) return;
			fitTerminal();
			if (focusRequested) term?.focus();
		});
	}

	function fitTerminal(): void {
		// Hidden panels have zero-sized containers; fitting them would
		// produce invalid dimensions and resize frames for a session the
		// operator cannot see.
		if (disposed || !active || !fitAddon || !container) return;
		if (container.clientWidth === 0 || container.clientHeight === 0) return;
		try {
			fitAddon.fit();
		} catch {
			// Container not measurable yet; retry on the next resize.
			return;
		}
		if (term && term.cols > 0 && term.rows > 0) {
			client?.resize(term.cols, term.rows);
		}
	}

	function handlePageHide(event: PageTransitionEvent): void {
		if (event.persisted) {
			// BFCache: keep the instance mounted and usable on restore,
			// but mark it so pageshow can invalidate the old session.
			suspended = true;
			return;
		}
		// Normal unload: listeners are detached before the socket closes.
		client?.dispose();
	}

	function handlePageShow(event: PageTransitionEvent): void {
		if (!event.persisted || !suspended) return;
		suspended = false;
		if (staleNotified) return;
		staleNotified = true;
		// Notify once, then make sure no late WS event can overwrite it.
		onStale?.();
		client?.dispose();
		status = 'closed';
	}

	$effect(() => {
		// React to visibility/focus requests from TerminalTabs.
		void active;
		void focusNonce;
		syncActivation();
	});

	onMount(() => {
		if (!container) return;
		term = new Terminal({
			fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, "Cascadia Mono", monospace',
			fontSize: 13,
			cursorBlink: true,
			scrollback: 5000,
			theme: {
				background: '#0d1117',
				foreground: '#e6edf3',
				cursor: '#93c5fd',
				selectionBackground: 'rgba(147, 197, 253, 0.25)'
			},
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
		dataSub = term.onData((data) => {
			if (!disposed) client?.sendInput(data);
		});
		// Escape hatch for the keyboard trap: xterm forwards Tab (and
		// Shift+Tab) to the remote shell, so keyboard users could never
		// leave the terminal area. Ctrl+Shift+E is intercepted and never
		// reaches the shell; it moves focus to the active tab button.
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

		window.addEventListener('pagehide', handlePageHide);
		window.addEventListener('pageshow', handlePageShow);

		if (typeof document !== 'undefined' && document.fonts?.ready) {
			void document.fonts.ready.then(() => {
				if (!disposed) afterLayout(() => fitTerminal());
			});
		}

		if (autostart) start();
		syncActivation();
	});

	function destroy(): void {
		if (disposed) return;
		disposed = true;
		if (resizeTimer !== null) clearTimeout(resizeTimer);
		if (layoutTimer !== null) clearTimeout(layoutTimer);
		if (rafId !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(rafId);
		resizeTimer = null;
		layoutTimer = null;
		rafId = null;
		resizeObserver?.disconnect();
		resizeObserver = null;
		window.removeEventListener('pagehide', handlePageHide);
		window.removeEventListener('pageshow', handlePageShow);
		dataSub?.dispose();
		dataSub = null;
		client?.dispose();
		client = null;
		fitAddon?.dispose();
		fitAddon = null;
		term?.dispose();
		term = null;
	}

	onDestroy(destroy);
</script>

<div class="flex h-full min-h-0 flex-col">
	<p id={hintId} class="sr-only">
		Interactive terminal. Tab and Shift+Tab are sent to the remote shell. Press Control Shift E
		to move focus to the terminal tab bar.
	</p>
	<div class="min-h-0 flex-1 overflow-hidden rounded-lg border border-border bg-[#0d1117] p-2.5">
		<div
			bind:this={container}
			class="h-full w-full"
			aria-label="Interactive terminal"
			aria-describedby={hintId}
			role="application"
		></div>
	</div>
</div>
