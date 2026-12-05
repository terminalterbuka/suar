import { describe, expect, it } from 'vitest';
import {
	addTab,
	classifyClose,
	createTab,
	reconnectTab,
	removeTab,
	requestTerminalFocus,
	statusText,
	tabMessage,
	TabErrorReason,
	updateTab,
	type TerminalTab
} from './tabs';

function tab(label: string, overrides: Partial<TerminalTab> = {}): TerminalTab {
	return {
		id: label.toLowerCase().replace(/\s+/g, '-'),
		label,
		status: 'connecting',
		closeInfo: null,
		sessionKey: 0,
		focusNonce: 0,
		createdAt: 0,
		...overrides
	};
}

describe('terminal tab state', () => {
	it('creates tabs with unique client ids and initial connecting state', () => {
		const first = createTab(1, 100);
		const second = createTab(2, 200);
		expect(first.id).not.toBe(second.id);
		expect(first.label).toBe('Session 1');
		expect(first.status).toBe('connecting');
		expect(first.closeInfo).toBeNull();
		expect(first.errorFrameMessage).toBeNull();
		expect(first.sessionKey).toBe(0);
		expect(first.focusNonce).toBe(0);
		expect(first.createdAt).toBe(100);
	});

	it('adds and updates tabs without mutating the input array', () => {
		const original = [tab('Session 1')];
		const added = addTab(original, tab('Session 2'));
		expect(original).toHaveLength(1);
		const updated = updateTab(added, 'session-2', { status: 'open' });
		expect(updated[1].status).toBe('open');
		expect(added[1].status).toBe('connecting');
	});

	it('removes a tab and chooses the next active tab deterministically', () => {
		const tabs = [tab('Session 1'), tab('Session 2'), tab('Session 3')];
		expect(removeTab(tabs, 'session-2').nextActiveId).toBe('session-3');
		expect(removeTab(tabs, 'session-3').nextActiveId).toBe('session-2');
		const last = removeTab([tab('Session 1')], 'session-1');
		expect(last.tabs).toEqual([]);
		expect(last.nextActiveId).toBeNull();
	});

	it('classifies semantic 4xxx closes separately from transport failures', () => {
		expect(classifyClose(4000, 'exit', false)).toEqual({
			status: 'closed',
			closeInfo: { code: 4000, reason: 'exit' }
		});
		expect(classifyClose(4005, 'permission_revoked', false)).toEqual({
			status: 'closed',
			closeInfo: { code: 4005, reason: 'permission_revoked' }
		});
		expect(classifyClose(1006, '', true)).toEqual({
			status: 'error',
			closeInfo: { code: 1006, reason: TabErrorReason.handshake }
		});
		expect(classifyClose(1006, '', false)).toEqual({
			status: 'error',
			closeInfo: { code: 1006, reason: TabErrorReason.transport }
		});
	});

	it('does not expose raw reasons in status text or error messages', () => {
		const handshake = tab('Session 1', {
			status: 'error',
			closeInfo: { code: 1006, reason: TabErrorReason.handshake }
		});
		expect(statusText(handshake)).toBe('Failed');
		expect(tabMessage(handshake)).toContain('session limit');
		expect(tabMessage(handshake)).toContain('reverse-proxy policy');
		expect(tabMessage(handshake)).not.toContain('1006');

		const transport = tab('Session 1', {
			status: 'error',
			closeInfo: { code: 1006, reason: TabErrorReason.transport }
		});
		expect(statusText(transport)).toBe('Disconnected');
		expect(tabMessage(transport)).toContain('lost');
	});

	it('reconnecting resets state and requests terminal focus', () => {
		const original = tab('Session 2', {
			status: 'closed',
			closeInfo: { code: 4006, reason: 'idle_timeout' },
			errorFrameMessage: 'ssh_connect_failed',
			sessionKey: 3,
			focusNonce: 5
		});
		const [reconnected] = reconnectTab([original], original.id);
		expect(reconnected.status).toBe('connecting');
		expect(reconnected.closeInfo).toBeNull();
		expect(reconnected.errorFrameMessage).toBeNull();
		expect(reconnected.sessionKey).toBe(4);
		expect(reconnected.focusNonce).toBe(6);
		expect(requestTerminalFocus([reconnected], original.id)[0].focusNonce).toBe(7);
	});
});
