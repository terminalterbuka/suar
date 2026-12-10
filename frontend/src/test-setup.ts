// Client-side test setup: jest-dom matchers for vitest.
import '@testing-library/jest-dom/vitest';

// Node v25+ exposes a `localStorage` getter on globalThis that returns
// undefined (with ExperimentalWarning) when `--localstorage-file` is omitted,
// which shadows jsdom's Storage in some Vitest setups. Provide a compliant
// in-memory fallback only when missing.
function ensureLocalStorage(): void {
	try {
		if (typeof globalThis.localStorage !== 'undefined') return;
	} catch {
		// Fall through to define fallback.
	}

	const store = new Map<string, string>();
	const fallback: Storage = {
		get length() {
			return store.size;
		},
		clear() {
			store.clear();
		},
		getItem(key: string) {
			return store.has(key) ? (store.get(key) ?? null) : null;
		},
		key(index: number) {
			return Array.from(store.keys())[index] ?? null;
		},
		removeItem(key: string) {
			store.delete(key);
		},
		setItem(key: string, value: string) {
			store.set(key, String(value));
		}
	};

	Object.defineProperty(globalThis, 'localStorage', {
		configurable: true,
		enumerable: true,
		writable: true,
		value: fallback
	});

	if (typeof window !== 'undefined') {
		Object.defineProperty(window, 'localStorage', {
			configurable: true,
			enumerable: true,
			writable: true,
			value: fallback
		});
	}
}

ensureLocalStorage();
