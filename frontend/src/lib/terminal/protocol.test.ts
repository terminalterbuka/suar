import { describe, expect, it } from 'vitest';
import {
	decodeServerFrame,
	describeClose,
	describeErrorFrame,
	encodeInput,
	encodeMessage,
	encodeResize,
	TERMINAL_CLOSE_CODES
} from './protocol';

describe('terminal protocol', () => {
	it('encodes input and resize control messages', () => {
		expect(encodeInput('ls\n')).toBe(JSON.stringify({ type: 'input', data: 'ls\n' }));
		expect(encodeResize(100, 30)).toBe(JSON.stringify({ type: 'resize', cols: 100, rows: 30 }));
	});

	it('encodes every client message through the shared encoder', () => {
		const encoded = encodeMessage({ type: 'ping' });
		expect(JSON.parse(encoded)).toEqual({ type: 'ping' });
	});

	it('decodes exit, closed, error and pong frames', () => {
		expect(decodeServerFrame('{"type":"exit","status":0}')).toEqual({ type: 'exit', status: 0 });
		expect(decodeServerFrame('{"type":"closed"}')).toEqual({ type: 'closed' });
		expect(decodeServerFrame('{"type":"error","message":"ssh_connect_failed"}')).toEqual({
			type: 'error',
			message: 'ssh_connect_failed'
		});
		expect(decodeServerFrame('{"type":"pong"}')).toEqual({ type: 'pong' });
	});

	it('rejects malformed frames instead of throwing', () => {
		expect(decodeServerFrame('not json')).toBeNull();
		expect(decodeServerFrame('42')).toBeNull();
		expect(decodeServerFrame('null')).toBeNull();
		expect(decodeServerFrame('[]')).toBeNull();
		expect(decodeServerFrame('{"type":42}')).toBeNull();
		expect(decodeServerFrame('{"type":"error"}')).toBeNull();
	});

	it('ignores unknown message types for forward compatibility', () => {
		expect(decodeServerFrame('{"type":"future-thing"}')).toBeNull();
	});

	it('defaults a missing exit status to 0', () => {
		expect(decodeServerFrame('{"type":"exit"}')).toEqual({ type: 'exit', status: 0 });
	});

	it('describes every documented close code', () => {
		for (const code of Object.keys(TERMINAL_CLOSE_CODES)) {
			const info = describeClose(Number(code), '');
			expect(info.title).toBeTruthy();
			expect(info.detail).toBeTruthy();
		}
	});

	it('gives safe wording for unknown and plain codes', () => {
		expect(describeClose(4512, 'weird')).toMatchObject({ title: 'Session closed' });
		expect(describeClose(4512, 'weird').detail).not.toContain('weird');
		expect(describeClose(1006, '')).toMatchObject({ title: 'Disconnected' });
	});

	it('distinguishes a normal shell exit from other 4000 reasons', () => {
		expect(describeClose(4000, 'exit')).toEqual({
			title: 'Session ended',
			detail: 'The remote shell exited.'
		});
		for (const reason of ['client_disconnect', 'client_unresponsive', 'protocol_violation']) {
			expect(describeClose(4000, reason)).toEqual({
				title: 'Session closed',
				detail: 'The terminal connection ended.'
			});
		}
	});

	it('describes known ErrorFrame codes and masks unknown codes', () => {
		expect(describeErrorFrame('ssh_connect_failed')).toEqual({
			title: 'SSH connection failed',
			detail:
				'Suar could not establish an SSH connection to the server. Verify host reachability, host key trust, and credentials.'
		});
		expect(describeErrorFrame('pty_failed')).toEqual({
			title: 'Shell allocation failed',
			detail:
				'The SSH connection succeeded, but the remote server could not allocate an interactive PTY shell.'
		});
		const unknown = describeErrorFrame('internal_panic_details');
		expect(unknown).toEqual({
			title: 'Session error',
			detail: 'The terminal session failed before starting.'
		});
		expect(unknown.detail).not.toContain('internal_panic_details');
	});
});
