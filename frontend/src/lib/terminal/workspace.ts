// Pure headless state engine for the Suar multi-server Terminal Workspace.
// Zero DOM/window dependencies; no Broadcast Input by design.

import { compareNatural } from '$lib/utils/naturalSort';

export const MAX_TERMINAL_TABS = 8;

export type TerminalConnectionStatus = 'connecting' | 'connected' | 'disconnected' | 'error';

export type WorkspaceLayoutMode = 'single' | 'split';

export type PaneId = 'primary' | 'secondary';

export interface WorkspaceServerSummary {
	id: number;
	name: string;
	hostname: string;
	groups?: Array<{ id: number; name: string }>;
	tags?: Array<{ id: number; name: string }>;
}

export interface TerminalTab {
	tabId: string;
	serverId: number;
	serverName: string;
	hostname: string;
	status: TerminalConnectionStatus;
	createdAt: number;
	sessionIndex: number;
}

export interface TerminalWorkspaceState {
	tabs: TerminalTab[];
	layoutMode: WorkspaceLayoutMode;
	activePane: PaneId;
	primaryTabId: string | null;
	secondaryTabId: string | null;
}

export type OpenTabResult =
	| { ok: true; state: TerminalWorkspaceState; tab: TerminalTab }
	| { ok: false; state: TerminalWorkspaceState; reason: 'max_tabs_reached' };

export function createInitialWorkspaceState(): TerminalWorkspaceState {
	return {
		tabs: [],
		layoutMode: 'single',
		activePane: 'primary',
		primaryTabId: null,
		secondaryTabId: null
	};
}

function nextSessionIndex(tabs: TerminalTab[], serverId: number): number {
	let max = 0;
	for (const tab of tabs) {
		if (tab.serverId === serverId && tab.sessionIndex > max) {
			max = tab.sessionIndex;
		}
	}
	return max + 1;
}

/**
 * Formats a tab label with deterministic session numbering when multiple tabs
 * target the same server (e.g. "app-01" vs "app-01 #2").
 */
export function formatTabLabel(tab: TerminalTab): string {
	return tab.sessionIndex > 1 ? `${tab.serverName} #${tab.sessionIndex}` : tab.serverName;
}

export function openServerTab(
	state: TerminalWorkspaceState,
	server: { id: number; name: string; hostname: string },
	targetPane?: PaneId,
	now: number = Date.now()
): OpenTabResult {
	if (state.tabs.length >= MAX_TERMINAL_TABS) {
		return { ok: false, state, reason: 'max_tabs_reached' };
	}

	const sessionIndex = nextSessionIndex(state.tabs, server.id);
	const tab: TerminalTab = {
		tabId: `tab-${server.id}-${sessionIndex}-${now}-${state.tabs.length}`,
		serverId: server.id,
		serverName: server.name,
		hostname: server.hostname,
		status: 'connecting',
		createdAt: now,
		sessionIndex
	};

	const tabs = [...state.tabs, tab];
	const pane: PaneId =
		state.layoutMode === 'split' ? (targetPane ?? state.activePane) : 'primary';

	if (pane === 'secondary') {
		return {
			ok: true,
			tab,
			state: {
				...state,
				tabs,
				activePane: 'secondary',
				secondaryTabId: tab.tabId
			}
		};
	}

	return {
		ok: true,
		tab,
		state: {
			...state,
			tabs,
			activePane: 'primary',
			primaryTabId: tab.tabId
		}
	};
}

export function activateTab(
	state: TerminalWorkspaceState,
	tabId: string,
	pane?: PaneId
): TerminalWorkspaceState {
	if (!state.tabs.some((t) => t.tabId === tabId)) {
		return state;
	}
	if (state.layoutMode === 'single') {
		return {
			...state,
			activePane: 'primary',
			primaryTabId: tabId
		};
	}

	// In split mode, never display the same tab session in both panes at once.
	const target: PaneId = pane ?? state.activePane;
	if (target === 'primary') {
		if (state.secondaryTabId === tabId) {
			return { ...state, activePane: 'secondary' };
		}
		return { ...state, activePane: 'primary', primaryTabId: tabId };
	}
	if (state.primaryTabId === tabId) {
		return { ...state, activePane: 'primary' };
	}
	return { ...state, activePane: 'secondary', secondaryTabId: tabId };
}

export function closeTab(state: TerminalWorkspaceState, tabId: string): TerminalWorkspaceState {
	const idx = state.tabs.findIndex((t) => t.tabId === tabId);
	if (idx === -1) return state;

	const tabs = state.tabs.filter((t) => t.tabId !== tabId);
	if (tabs.length === 0) {
		return createInitialWorkspaceState();
	}

	const fallbackId = tabs[Math.min(idx, tabs.length - 1)].tabId;
	let primaryTabId = state.primaryTabId === tabId ? fallbackId : state.primaryTabId;
	let secondaryTabId = state.secondaryTabId === tabId ? null : state.secondaryTabId;

	if (tabs.length < 2) {
		return {
			tabs,
			layoutMode: 'single',
			activePane: 'primary',
			primaryTabId: primaryTabId ?? tabs[0].tabId,
			secondaryTabId: null
		};
	}

	if (state.layoutMode === 'split') {
		if (!primaryTabId) {
			primaryTabId = tabs.find((t) => t.tabId !== secondaryTabId)?.tabId ?? tabs[0].tabId;
		}
		if (!secondaryTabId) {
			secondaryTabId = tabs.find((t) => t.tabId !== primaryTabId)?.tabId ?? null;
		}
		if (primaryTabId === secondaryTabId) {
			secondaryTabId = tabs.find((t) => t.tabId !== primaryTabId)?.tabId ?? null;
		}
		const activePane: PaneId =
			state.activePane === 'secondary' && secondaryTabId ? 'secondary' : 'primary';
		return {
			...state,
			tabs,
			primaryTabId,
			secondaryTabId,
			activePane
		};
	}

	return {
		...state,
		tabs,
		primaryTabId: primaryTabId ?? tabs[0].tabId,
		secondaryTabId: null,
		activePane: 'primary'
	};
}

export function toggleSplitMode(state: TerminalWorkspaceState): TerminalWorkspaceState {
	if (state.layoutMode === 'split') {
		const kept =
			state.activePane === 'secondary' && state.secondaryTabId
				? state.secondaryTabId
				: (state.primaryTabId ?? state.tabs[0]?.tabId ?? null);
		return {
			...state,
			layoutMode: 'single',
			activePane: 'primary',
			primaryTabId: kept,
			secondaryTabId: null
		};
	}

	const primary = state.primaryTabId ?? state.tabs[0]?.tabId ?? null;
	const secondary =
		state.tabs.find((t) => t.tabId !== primary)?.tabId ?? null;
	return {
		...state,
		layoutMode: 'split',
		activePane: primary ? state.activePane : 'primary',
		primaryTabId: primary,
		secondaryTabId: secondary
	};
}

export function updateTabStatus(
	state: TerminalWorkspaceState,
	tabId: string,
	status: TerminalConnectionStatus
): TerminalWorkspaceState {
	let changed = false;
	const tabs = state.tabs.map((tab) => {
		if (tab.tabId !== tabId || tab.status === status) return tab;
		changed = true;
		return { ...tab, status };
	});
	return changed ? { ...state, tabs } : state;
}

export function hasActiveSessions(state: TerminalWorkspaceState): boolean {
	return state.tabs.some((tab) => tab.status === 'connecting' || tab.status === 'connected');
}

export function filterAndSortWorkspaceServers<T extends WorkspaceServerSummary>(
	servers: T[],
	query: string
): T[] {
	const needle = query.trim().toLowerCase();
	const filtered = needle
		? servers.filter((s) => {
				if (s.name.toLowerCase().includes(needle)) return true;
				if (s.hostname.toLowerCase().includes(needle)) return true;
				if (s.groups?.some((g) => g.name.toLowerCase().includes(needle))) return true;
				if (s.tags?.some((t) => t.name.toLowerCase().includes(needle))) return true;
				return false;
			})
		: servers;
	return [...filtered].sort((a, b) => compareNatural(a.name, b.name) || a.id - b.id);
}
