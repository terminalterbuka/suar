import { describe, expect, it } from 'vitest';
import {
	MAX_TERMINAL_TABS,
	activateTab,
	closeTab,
	createInitialWorkspaceState,
	filterAndSortWorkspaceServers,
	formatTabLabel,
	hasActiveSessions,
	openServerTab,
	toggleSplitMode,
	updateTabStatus
} from './workspace';

describe('terminal workspace engine', () => {
	it('opens tabs with deterministic sessionIndex and enforces MAX_TERMINAL_TABS', () => {
		let state = createInitialWorkspaceState();
		const first = openServerTab(state, { id: 1, name: 'app-01', hostname: '10.0.0.1' }, undefined, 100);
		expect(first.ok).toBe(true);
		if (!first.ok) return;
		state = first.state;
		expect(formatTabLabel(first.tab)).toBe('app-01');

		const second = openServerTab(state, { id: 1, name: 'app-01', hostname: '10.0.0.1' }, undefined, 101);
		expect(second.ok).toBe(true);
		if (!second.ok) return;
		state = second.state;
		expect(second.tab.sessionIndex).toBe(2);
		expect(formatTabLabel(second.tab)).toBe('app-01 #2');

		for (let i = 2; i < MAX_TERMINAL_TABS; i++) {
			const res = openServerTab(state, { id: i + 10, name: `node-${i}`, hostname: `10.0.0.${i}` }, undefined, 200 + i);
			expect(res.ok).toBe(true);
			if (res.ok) state = res.state;
		}
		expect(state.tabs).toHaveLength(MAX_TERMINAL_TABS);

		const overflow = openServerTab(state, { id: 99, name: 'extra', hostname: '10.0.0.99' });
		expect(overflow.ok).toBe(false);
		if (!overflow.ok) {
			expect(overflow.reason).toBe('max_tabs_reached');
		}
	});

	it('manages split mode without duplicating a session across panes and collapses when tabs < 2', () => {
		let state = createInitialWorkspaceState();
		const a = openServerTab(state, { id: 1, name: 'a', hostname: '10.0.0.1' }, undefined, 1);
		if (!a.ok) throw new Error('expected ok');
		state = a.state;

		const b = openServerTab(state, { id: 2, name: 'b', hostname: '10.0.0.2' }, undefined, 2);
		if (!b.ok) throw new Error('expected ok');
		state = b.state;

		state = toggleSplitMode(state);
		expect(state.layoutMode).toBe('split');
		expect(state.primaryTabId).toBe(b.tab.tabId);
		expect(state.secondaryTabId).toBe(a.tab.tabId);

		// Activating a tab already shown in the other pane switches focus instead of duplicating.
		state = activateTab(state, a.tab.tabId, 'primary');
		expect(state.activePane).toBe('secondary');
		expect(state.primaryTabId).not.toBe(state.secondaryTabId);

		// Closing one tab leaves 1 tab and collapses back to single mode.
		state = closeTab(state, a.tab.tabId);
		expect(state.layoutMode).toBe('single');
		expect(state.primaryTabId).toBe(b.tab.tabId);
		expect(state.secondaryTabId).toBeNull();
	});

	it('tracks active sessions for beforeunload guard', () => {
		let state = createInitialWorkspaceState();
		expect(hasActiveSessions(state)).toBe(false);

		const res = openServerTab(state, { id: 1, name: 'a', hostname: '10.0.0.1' }, undefined, 1);
		if (!res.ok) throw new Error('expected ok');
		state = res.state;
		expect(hasActiveSessions(state)).toBe(true); // connecting

		state = updateTabStatus(state, res.tab.tabId, 'disconnected');
		expect(hasActiveSessions(state)).toBe(false);
	});

	it('filters by name/hostname/group/tag and applies natural sorting', () => {
		const list = [
			{ id: 1, name: '10.8.50.16', hostname: '10.8.50.16', groups: [{ id: 1, name: 'Core' }] },
			{ id: 2, name: '10.8.50.2', hostname: '10.8.50.2', tags: [{ id: 1, name: 'edge' }] },
			{ id: 3, name: '10.8.50.4', hostname: '10.8.50.4', groups: [{ id: 1, name: 'Core' }] }
		];

		expect(filterAndSortWorkspaceServers(list, '').map((s) => s.name)).toEqual([
			'10.8.50.2',
			'10.8.50.4',
			'10.8.50.16'
		]);
		expect(filterAndSortWorkspaceServers(list, 'core').map((s) => s.name)).toEqual([
			'10.8.50.4',
			'10.8.50.16'
		]);
		expect(filterAndSortWorkspaceServers(list, 'edge').map((s) => s.name)).toEqual([
			'10.8.50.2'
		]);
	});
});
