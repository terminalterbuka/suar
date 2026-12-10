import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	appendBoundedLines,
	createLogStream,
	decodeLogStreamFrame,
	logStreamUrl
} from './stream';
import type { LogLine } from './types';

class FakeWebSocket extends EventTarget {
	static instances: FakeWebSocket[] = [];

	readyState = 0;
	sent: string[] = [];
	closeCalls: Array<{ code?: number; reason?: string }> = [];

	constructor(readonly url: string) {
		super();
		FakeWebSocket.instances.push(this);
	}

	send(data: string): void {
		this.sent.push(data);
	}

	close(code?: number, reason?: string): void {
		this.closeCalls.push({ code, reason });
		this.readyState = 3;
	}

	emitOpen(): void {
		this.readyState = 1;
		this.dispatchEvent(new Event('open'));
	}

	emitMessage(data: unknown): void {
		this.dispatchEvent(new MessageEvent('message', { data }));
	}

	emitClose(code: number, reason = ''): void {
		this.readyState = 3;
		this.dispatchEvent(new CloseEvent('close', { code, reason }));
	}
}

afterEach(() => {
	FakeWebSocket.instances = [];
	vi.unstubAllGlobals();
});

describe('decodeLogStreamFrame', () => {
	it('decodes ready, lines, line, error, and end frames', () => {
		expect(
			decodeLogStreamFrame(
				JSON.stringify({
					type: 'ready',
					source: 'journald',
					target: 'nginx.service',
					correlationId: 'req-1'
				})
			)
		).toEqual({
			type: 'ready',
			source: 'journald',
			target: 'nginx.service',
			correlationId: 'req-1'
		});

		expect(
			decodeLogStreamFrame(
				JSON.stringify({
					type: 'lines',
					lines: [
						{ timestamp: '2026-12-10T01:00:00Z', stream: 'stdout', text: 'started' },
						{ text: 'default stream' }
					]
				})
			)
		).toEqual({
			type: 'lines',
			lines: [
				{ timestamp: '2026-12-10T01:00:00Z', stream: 'stdout', text: 'started' },
				{ stream: 'stdout', text: 'default stream' }
			]
		});

		expect(
			decodeLogStreamFrame(
				JSON.stringify({
					type: 'line',
					line: { stream: 'stderr', text: 'oops' }
				})
			)
		).toEqual({
			type: 'line',
			line: { stream: 'stderr', text: 'oops' }
		});

		expect(
			decodeLogStreamFrame(
				JSON.stringify({
					type: 'error',
					code: 'stream_failed',
					message: 'SSH channel closed'
				})
			)
		).toEqual({
			type: 'error',
			code: 'stream_failed',
			message: 'SSH channel closed'
		});

		expect(
			decodeLogStreamFrame(JSON.stringify({ type: 'end', reason: 'eof' }))
		).toEqual({
			type: 'end',
			reason: 'eof'
		});
	});

	it('ignores malformed JSON, unknown types, and invalid payloads', () => {
		expect(decodeLogStreamFrame('')).toBeNull();
		expect(decodeLogStreamFrame('not-json')).toBeNull();
		expect(decodeLogStreamFrame('null')).toBeNull();
		expect(decodeLogStreamFrame('123')).toBeNull();
		expect(decodeLogStreamFrame(JSON.stringify({ type: 'unknown' }))).toBeNull();
		expect(decodeLogStreamFrame(JSON.stringify({ type: 'ready', source: 123 }))).toBeNull();
		expect(decodeLogStreamFrame(JSON.stringify({ type: 'lines', lines: 'nope' }))).toBeNull();
		expect(decodeLogStreamFrame(JSON.stringify({ type: 'line', line: { stream: 'stdout' } }))).toBeNull();
		expect(decodeLogStreamFrame(JSON.stringify({ type: 'error', message: 'missing code' }))).toBeNull();
		expect(decodeLogStreamFrame(JSON.stringify({ type: 'end' }))).toBeNull();
	});
});

describe('appendBoundedLines', () => {
	const mkLines = (start: number, count: number): LogLine[] =>
		Array.from({ length: count }, (_, i) => ({
			stream: 'stdout',
			text: `line-${start + i}`
		}));

	it('appends without trimming while under the 2000-line cap', () => {
		const res = appendBoundedLines(mkLines(0, 10), mkLines(10, 5), 0);
		expect(res.lines).toHaveLength(15);
		expect(res.droppedCount).toBe(0);
		expect(res.lines[0].text).toBe('line-0');
		expect(res.lines[14].text).toBe('line-14');
	});

	it('caps lines at 2000 by default and accumulates droppedCount', () => {
		const first = appendBoundedLines(mkLines(0, 1990), mkLines(1990, 25), 0);
		expect(first.lines).toHaveLength(2000);
		expect(first.droppedCount).toBe(15);
		expect(first.lines[0].text).toBe('line-15');
		expect(first.lines[1999].text).toBe('line-2014');

		const second = appendBoundedLines(first.lines, mkLines(2015, 10), first.droppedCount);
		expect(second.lines).toHaveLength(2000);
		expect(second.droppedCount).toBe(25);
		expect(second.lines[0].text).toBe('line-25');
		expect(second.lines[1999].text).toBe('line-2024');
	});
});

describe('logStreamUrl and createLogStream', () => {
	it('builds ws/wss URLs with query parameters', () => {
		vi.stubGlobal('location', { protocol: 'https:', host: 'suar.example:8443' });
		expect(
			logStreamUrl(42, {
				source: 'journald',
				target: 'nginx.service',
				lines: 200,
				since: '1h',
				priority: 'err'
			})
		).toBe(
			'wss://suar.example:8443/api/v1/servers/42/logs/stream?source=journald&target=nginx.service&lines=200&since=1h&priority=err'
		);

		vi.stubGlobal('location', { protocol: 'http:', host: 'localhost:5173' });
		expect(
			logStreamUrl(7, {
				source: 'docker',
				target: 'web-1',
				lines: 100,
				priority: 'err'
			})
		).toBe(
			'ws://localhost:5173/api/v1/servers/7/logs/stream?source=docker&target=web-1&lines=100'
		);
	});

	it('dispatches stream frames and sends stop on cleanup', () => {
		vi.stubGlobal('location', { protocol: 'http:', host: 'suar.test' });
		const onReady = vi.fn();
		const onLines = vi.fn();
		const onError = vi.fn();
		const onEnd = vi.fn();
		const onClose = vi.fn();

		const handle = createLogStream(
			42,
			{ source: 'journald', lines: 200 },
			{
				webSocketFactory: (url) => new FakeWebSocket(url) as unknown as WebSocket,
				onReady,
				onLines,
				onError,
				onEnd,
				onClose
			}
		);

		expect(handle.url).toBe('ws://suar.test/api/v1/servers/42/logs/stream?source=journald&lines=200');
		const ws = FakeWebSocket.instances[0];
		ws.emitOpen();
		ws.emitMessage(JSON.stringify({ type: 'ready', source: 'journald', target: '' }));
		ws.emitMessage(JSON.stringify({ type: 'lines', lines: [{ stream: 'stdout', text: 'a' }] }));
		ws.emitMessage(JSON.stringify({ type: 'line', line: { stream: 'stderr', text: 'b' } }));
		ws.emitMessage('invalid-json');
		ws.emitMessage(JSON.stringify({ type: 'error', code: 'boom', message: 'failed' }));
		ws.emitMessage(JSON.stringify({ type: 'end', reason: 'done' }));

		expect(onReady).toHaveBeenCalledWith({ type: 'ready', source: 'journald', target: '' });
		expect(onLines).toHaveBeenNthCalledWith(1, [{ stream: 'stdout', text: 'a' }]);
		expect(onLines).toHaveBeenNthCalledWith(2, [{ stream: 'stderr', text: 'b' }]);
		expect(onError).toHaveBeenCalledWith({ type: 'error', code: 'boom', message: 'failed' });
		expect(onEnd).toHaveBeenCalledWith({ type: 'end', reason: 'done' });

		handle.stop();
		expect(ws.sent).toEqual([JSON.stringify({ type: 'stop' })]);
		expect(ws.closeCalls).toEqual([{ code: 1000, reason: 'client_stop' }]);

		// Late close/message events after stop must not invoke callbacks; stop() is idempotent.
		ws.emitMessage(JSON.stringify({ type: 'line', line: { stream: 'stdout', text: 'late' } }));
		ws.emitClose(1006, '');
		handle.stop();
		expect(onLines).toHaveBeenCalledTimes(2);
		expect(onClose).not.toHaveBeenCalled();
	});

	it('provides an actionable fallback message on 1006 close', () => {
		vi.stubGlobal('location', { protocol: 'http:', host: 'suar.test' });
		const onClose = vi.fn();

		createLogStream(
			42,
			{ source: 'journald' },
			{
				webSocketFactory: (url) => new FakeWebSocket(url) as unknown as WebSocket,
				onClose
			}
		);

		FakeWebSocket.instances[0].emitClose(1006, '');
		expect(onClose).toHaveBeenCalledWith(
			expect.objectContaining({
				code: 1006,
				wasConnecting: true,
				fallbackMessage: expect.stringMatching(/session limit|reverse-proxy|unreachable/i)
			})
		);
	});
});
