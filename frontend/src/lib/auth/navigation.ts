// Testable top-level document navigation helpers used during session expiry
// and self-signed HTTPS / network recovery on the login page.

export interface NavigationAdapters {
	assign: (url: string) => void;
	reload: () => void;
}

const defaultAdapters: NavigationAdapters = {
	assign: (url: string) => {
		if (typeof window !== 'undefined') {
			window.location.assign(url);
		}
	},
	reload: () => {
		if (typeof window !== 'undefined') {
			window.location.reload();
		}
	}
};

let activeAdapters: NavigationAdapters = defaultAdapters;

export function setNavigationAdapters(adapters: Partial<NavigationAdapters>): void {
	activeAdapters = {
		assign: adapters.assign ?? defaultAdapters.assign,
		reload: adapters.reload ?? defaultAdapters.reload
	};
}

export function resetNavigationAdapters(): void {
	activeAdapters = defaultAdapters;
}

export function hardRedirect(url: string): void {
	activeAdapters.assign(url);
}

export function reloadPage(): void {
	activeAdapters.reload();
}
