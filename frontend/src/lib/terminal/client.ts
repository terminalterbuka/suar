// Browser-side client for one interactive terminal session.
//
// One WebSocket = one SSH session (ADR-011): there is no reconnection
// that resumes a session — a new WebSocket always opens a new SSH
// session with a fresh reservation, audit record and lifecycle.
// The state machine here only transports frames and reports status.

import { decodeServerFrame, encodeInput, encodeResize } from './protocol';

export type TerminalStatus = 'connecting' | 'open' | 'closed';

export interface TerminalCloseInfo {
	code: number;
	reason: string;
}

export interface TerminalClientHooks {
	onOutput: (data: string) => void;
	onStatusChange: (status: TerminalStatus) => void;
	onClose: (info: TerminalCloseInfo) => void;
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
 * new session.
 */
export class TerminalClient {
	readonly url: string;

	private ws: WebSocket | null = null;
	private status: TerminalStatus = 'connecting';
	private closedByUser = false;
	private hooks: TerminalClientOptions;

	constructor(url: string, hooks: TerminalClientOptions) {
		this.url = url;
		this.hooks = hooks;
	}

	/** Opens the WebSocket. Returns the client for chaining. */
	connect(): this {
		// Report the initial state explicitly: construction implies the
		// intent to connect, and consumers key their UI off callbacks.
		this.hooks.onStatusChange('connecting');
		this.setStatus('connecting');
		const factory = this.hooks.webSocketFactory ?? ((u: string) => new WebSocket(u));
		const ws = factory(this.url);
		ws.binaryType = 'arraybuffer';
		this.ws = ws;

		ws.addEventListener('open', () => {
			this.setStatus('open');
		});

		ws.addEventListener('message', (event) => {
			this.handleMessage(event);
		});

		ws.addEventListener('close', (event) => {
			this.handleClose(event.code, event.reason);
		});

		ws.addEventListener('error', () => {
			// The close event always follows an error; nothing extra to
			// report here, and no error detail is available (nor safe)
			// to display.
		});
		return this;
	}

	get currentStatus(): TerminalStatus {
		return this.status;
	}

	/** Sends one keystroke/paste to the PTY. Only meaningful input is transported. */
	sendInput(data: string): void {
		if (this.status !== 'open' || !this.ws || this.closedByUser) return;
		if (data.length === 0) return;
		this.ws.send(encodeInput(data));
	}

	/** Reports the terminal size. Never resets the server idle timer. */
	resize(cols: number, rows: number): void {
		if (this.status !== 'open' || !this.ws || this.closedByUser) return;
		if (!Number.isInteger(cols) || !Number.isInteger(rows)) return;
		if (cols < 2 || rows < 2 || cols > 500 || rows > 300) return;
		this.ws.send(encodeResize(cols, rows));
	}

	/** Closes the session from the client side (navigation, unmount). */
	close(): void {
		if (this.closedByUser) return;
		this.closedByUser = true;
		this.ws?.close(1000, 'client_disconnect');
	}

	private handleMessage(event: MessageEvent): void {
		if (typeof event.data === 'string') {
			// Validate/decode the control frame (exit/closed/error/pong);
			// the close handshake itself is driven by the WebSocket
			// close event, so nothing else is done with it here.
			decodeServerFrame(event.data);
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

/** Builds the terminal WebSocket URL for the current origin. */
export function terminalUrl(serverId: number): string {
	const secure = globalThis.location?.protocol === 'https:';
	const scheme = secure ? 'wss' : 'ws';
	return `${scheme}://${globalThis.location.host}/api/v1/servers/${serverId}/terminal`;
}
