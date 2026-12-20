import { describe, expect, it, vi } from 'vitest';
import { TerminalClient, terminalUrl, type WebSocketLike } from './client';

/**
 * Minimal scripted WebSocket: records sends, lets tests emit open,
 * message and close events in a deterministic order.
 */
class FakeWebSocket extends EventTarget implements WebSocketLike {
	static all: FakeWebSocket[] = [];

	binaryType = 'blob';
	readyState = 0;
	sent: string[] = [];
	closeCalls: { code?: number; reason?: string }[] = [];

	constructor(readonly url: string) {
		super();
		FakeWebSocket.all.push(this);
	}

	send(data: string): void {
		this.sent.push(data);
	}

	close(code?: number, reason?: string): void {
		this.closeCalls.push({ code, reason });
		this.readyState = 3;
	}

	open(): void {
		this.readyState = 1;
		this.dispatchEvent(new Event('open'));
	}

	message(data: string | ArrayBuffer): void {
		this.dispatchEvent(new MessageEvent('message', { data }));
	}

	emitClose(code: number, reason = ''): void {
		this.readyState = 3;
		this.dispatchEvent(new CloseEvent('close', { code, reason }));
	}
}

function lastSocket(): FakeWebSocket {
	return FakeWebSocket.all[FakeWebSocket.all.length - 1];
}

function makeClient(overrides: Partial<ConstructorParameters<typeof TerminalClient>[1]> = {}) {
	const hooks = {
		onOutput: vi.fn(),
		onStatusChange: vi.fn(),
		onClose: vi.fn(),
		onErrorFrame: vi.fn(),
		...overrides
	};
	const client = new TerminalClient('ws://host/api/v1/servers/1/terminal', {
		...hooks,
		// The fake only implements the surface the client uses.
		webSocketFactory: (u) => new FakeWebSocket(u) as unknown as WebSocket
	});
	return { client, hooks };
}

describe('terminal client state machine', () => {
	it('starts connecting, opens on the WS open event', () => {
		const { client, hooks } = makeClient();
		client.connect();
		expect(hooks.onStatusChange).toHaveBeenCalledWith('connecting');
		lastSocket().open();
		expect(hooks.onStatusChange).toHaveBeenCalledWith('open');
		expect(client.currentStatus).toBe('open');
	});

	it('forwards error control frames and ignores non-error control frames', () => {
		const { client, hooks } = makeClient();
		client.connect();
		lastSocket().open();
		lastSocket().message(JSON.stringify({ type: 'pong' }));
		expect(hooks.onErrorFrame).not.toHaveBeenCalled();

		lastSocket().message(JSON.stringify({ type: 'error', message: 'ssh_connect_failed' }));
		expect(hooks.onErrorFrame).toHaveBeenCalledTimes(1);
		expect(hooks.onErrorFrame).toHaveBeenCalledWith({
			type: 'error',
			message: 'ssh_connect_failed'
		});
	});

	it('forwards binary frames as decoded output', () => {
		const { client, hooks } = makeClient();
		client.connect();
		lastSocket().open();
		lastSocket().message(new TextEncoder().encode('hello\n').buffer as ArrayBuffer);
		expect(hooks.onOutput).toHaveBeenCalledWith('hello\n');
	});

	it('ignores empty binary frames', () => {
		const { client, hooks } = makeClient();
		client.connect();
		lastSocket().open();
		lastSocket().message(new TextEncoder().encode('').buffer as ArrayBuffer);
		expect(hooks.onOutput).not.toHaveBeenCalled();
	});

	it('sends input and resize as JSON text frames while open', () => {
		const { client } = makeClient();
		client.connect();
		lastSocket().open();
		client.sendInput('ls\n');
		client.resize(100, 30);
		expect(lastSocket().sent).toEqual([
			JSON.stringify({ type: 'input', data: 'ls\n' }),
			JSON.stringify({ type: 'resize', cols: 100, rows: 30 })
		]);
	});

	it('queues resize before open and flushes it automatically on open', () => {
		const { client } = makeClient();
		client.connect();
		client.resize(120, 40);
		client.resize(140, 45);
		expect(lastSocket().sent).toEqual([]);

		lastSocket().open();
		expect(lastSocket().sent).toEqual([
			JSON.stringify({ type: 'resize', cols: 140, rows: 45 })
		]);
	});

	it('drops input before the session is open and after it closed', () => {
		const { client } = makeClient();
		client.connect();
		client.sendInput('early');
		expect(lastSocket().sent).toEqual([]);

		lastSocket().open();
		lastSocket().emitClose(4000, 'exit');
		client.sendInput('late');
		client.resize(80, 24);
		expect(lastSocket().sent).toEqual([]);
	});

	it('ignores empty input without touching the socket', () => {
		const { client } = makeClient();
		client.connect();
		lastSocket().open();
		client.sendInput('');
		expect(lastSocket().sent).toEqual([]);
	});

	it('rejects out-of-range resize values', () => {
		const { client } = makeClient();
		client.connect();
		lastSocket().open();
		client.resize(0, 0);
		client.resize(1.5, 30);
		client.resize(999, 999);
		expect(lastSocket().sent).toEqual([]);
	});

	it('reports a server close with its code and reason once', () => {
		const { client, hooks } = makeClient();
		client.connect();
		lastSocket().open();
		lastSocket().emitClose(4005, 'logout');
		expect(client.currentStatus).toBe('closed');
		expect(hooks.onClose).toHaveBeenCalledTimes(1);
		expect(hooks.onClose).toHaveBeenCalledWith({ code: 4005, reason: 'logout' });
	});

	it('client close is final and does not report onClose', () => {
		const { client, hooks } = makeClient();
		client.connect();
		lastSocket().open();
		client.close();
		expect(lastSocket().closeCalls).toEqual([{ code: 1000, reason: 'client_disconnect' }]);

		// The browser still fires the close event after close().
		lastSocket().emitClose(1000, 'client_disconnect');
		expect(hooks.onClose).not.toHaveBeenCalled();
	});

	it('reports a close that happened before the session opened', () => {
		const { client, hooks } = makeClient();
		client.connect();
		lastSocket().emitClose(4001, 'session_limit');
		expect(hooks.onClose).toHaveBeenCalledWith({ code: 4001, reason: 'session_limit' });
	});

	it('creates a new session on a fresh client instead of reconnecting', () => {
		FakeWebSocket.all.length = 0;
		const first = makeClient();
		first.client.connect();
		const firstSocket = lastSocket();
		firstSocket.open();
		first.client.close();

		const second = makeClient();
		second.client.connect();
		expect(lastSocket()).not.toBe(firstSocket);
		expect(lastSocket().url).toBe(firstSocket.url);
	});

	it('sets binaryType to arraybuffer for output decoding', () => {
		const { client } = makeClient();
		client.connect();
		expect(lastSocket().binaryType).toBe('arraybuffer');
	});

	it('dispose() aborts a pending handshake without leaking callbacks', () => {
		const { client, hooks } = makeClient();
		client.connect();
		const ws = lastSocket();
		expect(ws.readyState).toBe(0); // CONNECTING

		const remove = vi.spyOn(ws, 'removeEventListener');
		client.dispose();

		expect(remove).toHaveBeenCalledWith('open', expect.any(Function));
		expect(remove).toHaveBeenCalledWith('message', expect.any(Function));
		expect(remove).toHaveBeenCalledWith('close', expect.any(Function));
		expect(remove).toHaveBeenCalledWith('error', expect.any(Function));
		expect(ws.closeCalls).toEqual([{ code: 1000, reason: 'client_disconnect' }]);

		// Events that were already queued must not reach the hooks.
		ws.open();
		ws.message(new TextEncoder().encode('late\n').buffer as ArrayBuffer);
		ws.emitClose(1006, '');

		expect(hooks.onOutput).not.toHaveBeenCalled();
		expect(hooks.onStatusChange).toHaveBeenCalledTimes(1); // initial 'connecting'
		expect(hooks.onStatusChange).not.toHaveBeenCalledWith('open');
		expect(hooks.onClose).not.toHaveBeenCalled();
		expect(client.currentStatus).toBe('closed');

		client.dispose(); // idempotent
		expect(ws.closeCalls).toHaveLength(1);
	});
});

describe('terminal url', () => {
	it('builds the terminal endpoint for the current origin', () => {
		const original = globalThis.location;
		try {
			Object.defineProperty(globalThis, 'location', {
				value: { protocol: 'http:', host: 'suar.local:5173' },
				configurable: true
			});
			expect(terminalUrl(7)).toBe('ws://suar.local:5173/api/v1/servers/7/terminal');
			Object.defineProperty(globalThis, 'location', {
				value: { protocol: 'https:', host: 'suar.example.com' },
				configurable: true
			});
			expect(terminalUrl(7)).toBe('wss://suar.example.com/api/v1/servers/7/terminal');
			expect(terminalUrl(7, { cols: 132, rows: 42 })).toBe(
				'wss://suar.example.com/api/v1/servers/7/terminal?cols=132&rows=42'
			);
			expect(terminalUrl(7, { cols: 1, rows: 999 })).toBe(
				'wss://suar.example.com/api/v1/servers/7/terminal'
			);
		} finally {
			Object.defineProperty(globalThis, 'location', { value: original, configurable: true });
		}
	});
});
