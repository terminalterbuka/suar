import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	THEME_STORAGE_KEY,
	initTheme,
	resetThemeForTesting,
	setThemeMode,
	theme
} from './theme.svelte';

function stubMatchMedia(initialMatches: boolean) {
	let matches = initialMatches;
	const listeners = new Set<(event: MediaQueryListEvent) => void>();

	const mql = {
		get matches() {
			return matches;
		},
		media: '(prefers-color-scheme: dark)',
		onchange: null,
		addEventListener: vi.fn((_type: string, cb: (event: MediaQueryListEvent) => void) => {
			listeners.add(cb);
		}),
		removeEventListener: vi.fn((_type: string, cb: (event: MediaQueryListEvent) => void) => {
			listeners.delete(cb);
		}),
		addListener: vi.fn(),
		removeListener: vi.fn(),
		dispatchEvent: vi.fn()
	};

	vi.stubGlobal('matchMedia', vi.fn(() => mql));

	return {
		mql,
		trigger(nextMatches: boolean) {
			matches = nextMatches;
			for (const cb of listeners) {
				cb({ matches: nextMatches } as MediaQueryListEvent);
			}
		}
	};
}

beforeEach(() => {
	localStorage.clear();
	resetThemeForTesting();
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('theme store', () => {
	it('defaults to system mode and follows OS dark preference', () => {
		const mm = stubMatchMedia(true);
		const cleanup = initTheme();

		expect(theme.mode).toBe('system');
		expect(theme.resolved).toBe('dark');
		expect(document.documentElement.classList.contains('dark')).toBe(true);
		expect(document.documentElement.style.colorScheme).toBe('dark');

		mm.trigger(false);
		expect(theme.resolved).toBe('light');
		expect(document.documentElement.classList.contains('dark')).toBe(false);
		expect(document.documentElement.style.colorScheme).toBe('light');

		cleanup();
	});

	it('persists explicit light and dark overrides and ignores OS changes when overridden', () => {
		const mm = stubMatchMedia(false);
		const cleanup = initTheme();

		setThemeMode('dark');
		expect(theme.mode).toBe('dark');
		expect(theme.resolved).toBe('dark');
		expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
		expect(document.documentElement.classList.contains('dark')).toBe(true);

		mm.trigger(false);
		expect(theme.resolved).toBe('dark');
		expect(document.documentElement.classList.contains('dark')).toBe(true);

		setThemeMode('light');
		expect(theme.mode).toBe('light');
		expect(theme.resolved).toBe('light');
		expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
		expect(document.documentElement.classList.contains('dark')).toBe(false);

		setThemeMode('system');
		mm.trigger(true);
		expect(theme.mode).toBe('system');
		expect(theme.resolved).toBe('dark');
		expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('system');
		expect(document.documentElement.classList.contains('dark')).toBe(true);

		cleanup();
	});

	it('restores stored theme on initTheme', () => {
		localStorage.setItem(THEME_STORAGE_KEY, 'dark');
		stubMatchMedia(false);
		const cleanup = initTheme();

		expect(theme.mode).toBe('dark');
		expect(theme.resolved).toBe('dark');
		expect(document.documentElement.classList.contains('dark')).toBe(true);

		cleanup();
	});
});
