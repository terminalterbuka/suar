// Client-only tab state for same-server terminal sessions.
//
// One tab owns exactly one TerminalView, which in turn owns one
// TerminalClient, WebSocket and backend session. This module deliberately
// stores metadata only: no sockets, no xterm instances, no credentials.

import type { TerminalCloseInfo } from './client';

export type TabStatus = 'connecting' | 'open' | 'closed' | 'error';

/** Synthetic reasons used for frontend transport errors (never backend data). */
export const TabErrorReason = {
	handshake: 'handshake_failed',
	transport: 'connection_lost'
} as const;

export interface TerminalTab {
	id: string;
	label: string;
	status: TabStatus;
	closeInfo: TerminalCloseInfo | null;
	errorFrameMessage?: string | null;
	sessionKey: number;
	focusNonce: number;
	createdAt: number;
}

export interface CloseClassification {
	status: 'closed' | 'error';
	closeInfo: TerminalCloseInfo;
}

export function createTab(sequence: number, now = Date.now()): TerminalTab {
	return {
		id: crypto.randomUUID(),
		label: `Session ${sequence}`,
		status: 'connecting',
		closeInfo: null,
		errorFrameMessage: null,
		sessionKey: 0,
		focusNonce: 0,
		createdAt: now
	};
}

export function addTab(tabs: TerminalTab[], tab: TerminalTab): TerminalTab[] {
	return [...tabs, tab];
}

export function updateTab(tabs: TerminalTab[], id: string, patch: Partial<TerminalTab>): TerminalTab[] {
	return tabs.map((tab) => (tab.id === id ? { ...tab, ...patch } : tab));
}

export function removeTab(
	tabs: TerminalTab[],
	id: string
): { tabs: TerminalTab[]; nextActiveId: string | null } {
	const index = tabs.findIndex((tab) => tab.id === id);
	if (index === -1) return { tabs, nextActiveId: null };
	const remaining = tabs.filter((tab) => tab.id !== id);
	const neighbor = remaining[Math.min(index, remaining.length - 1)];
	return { tabs: remaining, nextActiveId: neighbor ? neighbor.id : null };
}

/**
 * A semantic 4xxx close is a server-ended session; everything else is a
 * transport/handshake error. The raw reason is never shown for errors.
 */
export function classifyClose(
	code: number,
	reason: string,
	wasConnecting: boolean
): CloseClassification {
	if (code >= 4000 && code <= 4999) {
		return { status: 'closed', closeInfo: { code, reason } };
	}
	return {
		status: 'error',
		closeInfo: {
			code,
			reason: wasConnecting ? TabErrorReason.handshake : TabErrorReason.transport
		}
	};
}

export function statusText(tab: TerminalTab): string {
	switch (tab.status) {
		case 'connecting':
			return 'Connecting';
		case 'open':
			return 'Connected';
		case 'closed':
			return 'Closed';
		case 'error':
			return tab.closeInfo?.reason === TabErrorReason.transport ? 'Disconnected' : 'Failed';
	}
}

export function tabMessage(tab: TerminalTab): string {
	if (tab.status === 'error') {
		return tab.closeInfo?.reason === TabErrorReason.transport
			? 'The connection to Suar was lost. Close or retry this tab.'
			: 'Unable to open the session. Check server readiness, session limits, or origin and reverse-proxy policy. Close or retry this tab.';
	}
	return '';
}

export function requestTerminalFocus(tabs: TerminalTab[], id: string): TerminalTab[] {
	return updateTab(tabs, id, { focusNonce: nextFocusNonce(tabs, id) });
}

function nextFocusNonce(tabs: TerminalTab[], id: string): number {
	const tab = tabs.find((item) => item.id === id);
	return tab ? tab.focusNonce + 1 : 0;
}

export function reconnectTab(tabs: TerminalTab[], id: string): TerminalTab[] {
	return tabs.map((tab) =>
		tab.id === id
			? {
					...tab,
					status: 'connecting' as const,
					closeInfo: null,
					errorFrameMessage: null,
					sessionKey: tab.sessionKey + 1,
					focusNonce: tab.focusNonce + 1
				}
			: tab
	);
}
