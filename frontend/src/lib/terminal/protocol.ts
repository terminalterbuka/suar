// Wire protocol for the Suar interactive terminal WebSocket
// (/api/v1/servers/{id}/terminal, ADR-011).
//
// Binary frames carry raw terminal output toward the client only.
// Text frames carry JSON control messages in both directions. Unknown
// message types are ignored for forward compatibility; no terminal
// input/output ever leaves the session except through these frames.

export interface InputMessage {
	type: 'input';
	data: string;
}

export interface ResizeMessage {
	type: 'resize';
	cols: number;
	rows: number;
}

export interface PingMessage {
	type: 'ping';
}

export type ClientMessage = InputMessage | ResizeMessage | PingMessage;

/** The remote shell exited; the session closes with 4000 right after. */
export interface ExitFrame {
	type: 'exit';
	status: number;
}

/** The WebSocket close handshake is starting; no more frames follow. */
export interface ClosedFrame {
	type: 'closed';
}

/** A structured failure message (constant strings, never raw errors). */
export interface ErrorFrame {
	type: 'error';
	message: string;
}

/** Reply to a client ping. */
export interface PongFrame {
	type: 'pong';
}

export type ServerFrame = ExitFrame | ClosedFrame | ErrorFrame | PongFrame;

export function encodeMessage(message: ClientMessage): string {
	return JSON.stringify(message);
}

export function encodeInput(data: string): string {
	return encodeMessage({ type: 'input', data } satisfies InputMessage);
}

export function encodeResize(cols: number, rows: number): string {
	return encodeMessage({ type: 'resize', cols, rows } satisfies ResizeMessage);
}

/**
 * Decodes one server control frame. Returns null for anything that is
 * not a recognised JSON object with a known type: binary payloads are
 * never passed here and unknown types keep the session usable when the
 * protocol grows.
 */
export function decodeServerFrame(text: string): ServerFrame | null {
	if (text.length > 4096) return null;
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return null;
	}
	if (parsed === null || typeof parsed !== 'object') return null;
	const type = (parsed as { type?: unknown }).type;
	switch (type) {
		case 'exit':
			return { type: 'exit', status: numberOrZero((parsed as { status?: unknown }).status) };
		case 'closed':
			return { type: 'closed' };
		case 'error': {
			const message = (parsed as { message?: unknown }).message;
			if (typeof message !== 'string') return null;
			return { type: 'error', message };
		}
		case 'pong':
			return { type: 'pong' };
		default:
			return null;
	}
}

function numberOrZero(value: unknown): number {
	return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

/**
 * The WebSocket close codes the backend carries after the upgrade
 * (4000–4009). Short, user-facing phrasing only: no internals, no raw
 * error detail.
 */
export const TERMINAL_CLOSE_CODES: Record<number, { title: string; detail: string }> = {
	4000: { title: 'Session ended', detail: 'The remote shell exited.' },
	4001: {
		title: 'Session limit reached',
		detail: 'Too many concurrent terminal sessions are open. Close another session and try again.'
	},
	4002: {
		title: 'Credential unavailable',
		detail: 'The server credential could not be used. Ask an administrator to check the stored credential.'
	},
	4003: {
		title: 'Host key not trusted',
		detail: 'The server host key has not been approved yet. Run a scan and approve it first.'
	},
	4004: {
		title: 'Host key changed',
		detail:
			'The server host key no longer matches the approved key. A terminal session is refused until an administrator reviews the change.'
	},
	4005: {
		title: 'Session revoked',
		detail: 'Your account session was revoked, for example by logging out in another tab.'
	},
	4006: { title: 'Session idle timeout', detail: 'The terminal was closed after a period of inactivity.' },
	4007: { title: 'Session expired', detail: 'The terminal reached its maximum session duration.' },
	4008: { title: 'Connection failed', detail: 'The SSH connection to the server failed.' },
	4009: { title: 'Server maintenance', detail: 'Suar is shutting down. All terminals were closed.' }
};

/** Human text for a close event; unknown codes still get safe wording. */
export function describeClose(code: number, reason: string): { title: string; detail: string } {
	// 4000 is also used for client_disconnect, protocol violations and
	// unresponsive writers. Only the `exit` reason is a normal shell exit.
	if (code === 4000 && reason !== 'exit') {
		return { title: 'Session closed', detail: 'The terminal connection ended.' };
	}
	const known = TERMINAL_CLOSE_CODES[code];
	if (known) return known;
	if (code >= 4000 && code <= 4999) {
		// Never echo the raw close reason: it is backend vocabulary.
		return { title: 'Session closed', detail: 'The terminal was closed by the server.' };
	}
	return { title: 'Disconnected', detail: 'The connection to Suar was lost.' };
}

/** Human text for a structured pre-shell ErrorFrame; unknown codes never echo raw text. */
export function describeErrorFrame(message: string): { title: string; detail: string } {
	switch (message) {
		case 'ssh_connect_failed':
			return {
				title: 'SSH connection failed',
				detail:
					'Suar could not establish an SSH connection to the server. Verify host reachability, host key trust, and credentials.'
			};
		case 'pty_failed':
			return {
				title: 'Shell allocation failed',
				detail:
					'The SSH connection succeeded, but the remote server could not allocate an interactive PTY shell.'
			};
		default:
			return {
				title: 'Session error',
				detail: 'The terminal session failed before starting.'
			};
	}
}
