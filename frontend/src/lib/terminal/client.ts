// Browser-side client for one interactive terminal session.
//
// One WebSocket = one SSH session (ADR-011): there is no reconnection
// that resumes state — a new WebSocket always opens a new SSH
// session with a fresh reservation, audit record and lifecycle.
// The state machine here only transports frames and reports status.

import { decodeServerFrame, encodeInput, encodeResize, type ErrorFrame } from './protocol';

export type TerminalStatus = 'connecting' | 'open' | 'closed';

export interface TerminalCloseInfo {
	code: number;
	reason: string;
}

export interface TerminalClientHooks {
	onOutput: (data: string) => void;
	onStatusChange: (status: TerminalStatus) => void;
	onClose: (info: TerminalCloseInfo) => void;
	onErrorFrame?: (frame: ErrorFrame) => void;
}

export type WebSocketLike = Pick<WebSocket, 'send' | 'close'> & {
	binaryType: string;
	readyState: number;
};

export interface TerminalClientOptions extends TerminalClientHooks {
	/** WebSocket constructor; injectable for tests. */
	webSocketFactory?: (url: string) => WebSocket;
}

/**
 * Lifecycle of one terminal session:
 *
 *   connecting → open → closed
 *        └──────────────┘ (server rejects: no upgrade happened)
 *
 * A closed client is final; the UI starts a new TerminalClient for a
 * new session. dispose() is the explicit teardown used by TerminalView
 * when its tab is removed or the page lifecycle ends.
 */
export class TerminalClient {
	readonly url: string;

	private ws: WebSocket | null = null;
	private status: TerminalStatus = 'connecting';
	private closedByUser = false;
	private disposed = false;
	private lastSize: { cols: number; rows: number } | null = null;
	private hooks: TerminalClientOptions;

	// Named handlers so dispose() can detach every listener before the
	// socket is closed. Anonymous listeners would keep the hooks alive
	// and could publish a late close after the UI has moved on.
	private readonly onOpen = (): void => {
		if (this.disposed) return;
		this.setStatus('open');
		if (this.lastSize && this.ws && !this.closedByUser) {
			this.ws.send(encodeResize(this.lastSize.cols, this.lastSize.rows));
		}
	};

	private readonly onMessage = (event: Event): void => {
		if (this.disposed) return;
		this.handleMessage(event as MessageEvent);
	};

	private readonly onCloseEvent = (event: Event): void => {
		if (this.disposed) return;
		const close = event as CloseEvent;
		this.handleClose(close.code, close.reason);
	};

	private readonly onError = (): void => {
		// The close event always follows an error; nothing extra to
		// report here, and no error detail is available (nor safe)
		// to display.
	};

	constructor(url: string, hooks: TerminalClientOptions) {
		this.url = url;
		this.hooks = hooks;
	}

	/** Opens the WebSocket. Returns the client for chaining. */
	connect(): this {
		if (this.disposed || this.ws) return this;
		// Report the initial state explicitly: construction implies the
		// intent to connect, and consumers key their UI off callbacks.
		this.hooks.onStatusChange('connecting');
		this.setStatus('connecting');
		const factory = this.hooks.webSocketFactory ?? ((u: string) => new WebSocket(u));
		const ws = factory(this.url);
		ws.binaryType = 'arraybuffer';
		this.ws = ws;

		ws.addEventListener('open', this.onOpen);
		ws.addEventListener('message', this.onMessage);
		ws.addEventListener('close', this.onCloseEvent);
		ws.addEventListener('error', this.onError);
		return this;
	}

	get currentStatus(): TerminalStatus {
		return this.status;
	}

	/** Sends one keystroke/paste to the PTY. Only meaningful input is transported. */
	sendInput(data: string): void {
		if (this.disposed || this.status !== 'open' || !this.ws || this.closedByUser) return;
		if (data.length === 0) return;
		this.ws.send(encodeInput(data));
	}

	/** Reports the terminal size. Queues until open and never resets the server idle timer. */
	resize(cols: number, rows: number): void {
		if (this.disposed || this.closedByUser) return;
		if (!Number.isInteger(cols) || !Number.isInteger(rows)) return;
		if (cols < 2 || rows < 2 || cols > 500 || rows > 300) return;
		this.lastSize = { cols, rows };
		if (this.status !== 'open' || !this.ws) return;
		this.ws.send(encodeResize(cols, rows));
	}

	/** Closes the session from the client side (navigation, unmount). */
	close(): void {
		if (this.closedByUser) return;
		this.closedByUser = true;
		this.ws?.close(1000, 'client_disconnect');
	}

	/**
	 * Final teardown: detach listeners first, then close the socket.
	 * Safe on a handshake that is still CONNECTING and idempotent on
	 * repeated calls. No hook is invoked after disposal.
	 */
	dispose(): void {
		if (this.disposed) return;
		this.disposed = true;
		const ws = this.ws;
		if (ws) {
			ws.removeEventListener('open', this.onOpen);
			ws.removeEventListener('message', this.onMessage);
			ws.removeEventListener('close', this.onCloseEvent);
			ws.removeEventListener('error', this.onError);
		}
		// Set local state without notifying the UI: the owning view is
		// being torn down and must not react to a stale status.
		this.status = 'closed';
		this.close();
	}

	private handleMessage(event: MessageEvent): void {
		if (typeof event.data === 'string') {
			const frame = decodeServerFrame(event.data);
			if (frame?.type === 'error') {
				this.hooks.onErrorFrame?.(frame);
			}
			return;
		}
		// Binary frame: raw PTY output toward the terminal renderer.
		const data = new TextDecoder().decode(event.data as ArrayBuffer);
		if (data.length > 0) {
			this.hooks.onOutput(data);
		}
	}

	private handleClose(code: number, reason: string): void {
		this.setStatus('closed');
		// Only server-initiated (or abnormal) closes are reported: a
		// client-initiated close is the UI's own action, and the
		// component is typically being torn down.
		if (!this.closedByUser) {
			this.hooks.onClose({ code, reason });
		}
	}

	private setStatus(status: TerminalStatus): void {
		if (this.status === status) return;
		this.status = status;
		this.hooks.onStatusChange(status);
	}
}

/** Builds the terminal WebSocket URL for the current origin, optionally carrying initial PTY dimensions. */
export function terminalUrl(
	serverId: number,
	initialSize?: { cols: number; rows: number } | null
): string {
	const secure = globalThis.location?.protocol === 'https:';
	const scheme = secure ? 'wss' : 'ws';
	const base = `${scheme}://${globalThis.location.host}/api/v1/servers/${serverId}/terminal`;
	if (
		initialSize &&
		Number.isInteger(initialSize.cols) &&
		Number.isInteger(initialSize.rows) &&
		initialSize.cols >= 2 &&
		initialSize.cols <= 500 &&
		initialSize.rows >= 2 &&
		initialSize.rows <= 300
	) {
		return `${base}?cols=${initialSize.cols}&rows=${initialSize.rows}`;
	}
	return base;
}
