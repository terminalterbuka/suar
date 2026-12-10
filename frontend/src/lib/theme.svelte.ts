export const THEME_STORAGE_KEY = 'suar-theme';

export type ThemeMode = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

let mode = $state<ThemeMode>('system');
let systemDark = $state(false);

const resolved = $derived<ResolvedTheme>(
	mode === 'system' ? (systemDark ? 'dark' : 'light') : mode
);

let initialized = false;
let cleanupMediaListener: (() => void) | null = null;

function isValidMode(value: unknown): value is ThemeMode {
	return value === 'system' || value === 'light' || value === 'dark';
}

function readStoredMode(): ThemeMode {
	if (typeof window === 'undefined') return 'system';
	try {
		const raw = window.localStorage?.getItem(THEME_STORAGE_KEY);
		return isValidMode(raw) ? raw : 'system';
	} catch {
		return 'system';
	}
}

function writeStoredMode(next: ThemeMode): void {
	if (typeof window === 'undefined') return;
	try {
		window.localStorage?.setItem(THEME_STORAGE_KEY, next);
	} catch {
		// Storage unavailable or blocked; keep in-memory state.
	}
}

function querySystemDark(): MediaQueryList | null {
	if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
		return null;
	}
	try {
		return window.matchMedia('(prefers-color-scheme: dark)');
	} catch {
		return null;
	}
}

function applyToDocument(nextResolved: ResolvedTheme): void {
	if (typeof document === 'undefined') return;
	const root = document.documentElement;
	if (!root) return;
	const isDark = nextResolved === 'dark';
	root.classList.toggle('dark', isDark);
	root.style.colorScheme = nextResolved;
}

export function initTheme(): () => void {
	if (typeof window === 'undefined') return () => {};

	mode = readStoredMode();
	const mql = querySystemDark();
	systemDark = Boolean(mql?.matches);
	applyToDocument(mode === 'system' ? (systemDark ? 'dark' : 'light') : mode);

	if (!initialized && mql) {
		initialized = true;
		const onChange = (event: MediaQueryListEvent) => {
			systemDark = event.matches;
			if (mode === 'system') {
				applyToDocument(systemDark ? 'dark' : 'light');
			}
		};
		if (typeof mql.addEventListener === 'function') {
			mql.addEventListener('change', onChange);
			cleanupMediaListener = () => mql.removeEventListener('change', onChange);
		} else if (typeof mql.addListener === 'function') {
			mql.addListener(onChange);
			cleanupMediaListener = () => mql.removeListener(onChange);
		}
	}

	return () => {
		cleanupMediaListener?.();
		cleanupMediaListener = null;
		initialized = false;
	};
}

export function setThemeMode(next: ThemeMode): void {
	mode = next;
	writeStoredMode(next);
	const mql = querySystemDark();
	if (mql) {
		systemDark = mql.matches;
	}
	applyToDocument(next === 'system' ? (systemDark ? 'dark' : 'light') : next);
}

export function resetThemeForTesting(): void {
	cleanupMediaListener?.();
	cleanupMediaListener = null;
	initialized = false;
	mode = 'system';
	systemDark = false;
	if (typeof document !== 'undefined' && document.documentElement) {
		document.documentElement.classList.remove('dark');
		document.documentElement.style.colorScheme = '';
	}
}

export const theme = {
	get mode(): ThemeMode {
		return mode;
	},
	get resolved(): ResolvedTheme {
		return resolved;
	},
	setMode: setThemeMode
};
