// UX-only marker: remembers that this browser tab has successfully
// authenticated before. It is NOT an authorization signal and never holds a
// token, cookie value, or credential. The backend remains the sole authority.
//
// A fail-closed rule applies: when the marker is absent, a 401 from /auth/me
// is treated as an anonymous visitor, never as an expired session. This keeps
// first-time visitors from seeing a misleading "session ended" message.
const markerKey = 'suar:had-session';
let manualSignOutInProgress = false;

function storage(): Storage | null {
	try {
		return typeof sessionStorage === 'undefined' ? null : sessionStorage;
	} catch {
		return null;
	}
}

export function markAuthenticatedSession(): void {
	manualSignOutInProgress = false;
	try {
		storage()?.setItem(markerKey, '1');
	} catch {
		// Storage can be unavailable (privacy mode); fail closed on read.
	}
}

export function clearAuthenticatedSession(): void {
	try {
		storage()?.removeItem(markerKey);
	} catch {
		// Nothing to clear when storage is unavailable.
	}
}

export function beginManualSignOut(): void {
	manualSignOutInProgress = true;
	clearAuthenticatedSession();
}

export function resetManualSignOut(): void {
	manualSignOutInProgress = false;
}

export function isManualSignOutInProgress(): boolean {
	return manualSignOutInProgress;
}

export function getUnauthorizedRedirectPath(): '/login' | '/login?reason=expired' {
	return manualSignOutInProgress ? '/login' : '/login?reason=expired';
}

export function hadAuthenticatedSession(): boolean {
	try {
		return storage()?.getItem(markerKey) === '1';
	} catch {
		return false;
	}
}
