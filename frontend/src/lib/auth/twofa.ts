import { fetchApi, type CurrentUser, type RequestOptions } from '$lib/api/client';

type Fetch = typeof fetch;

export interface TwoFactorStatus {
	enabled: boolean;
	enrolledAt: string | null;
	recoveryCodesRemaining: number;
}

export interface TwoFactorSetupResponse {
	secret: string;
	otpauthUrl: string;
	qrSvg: string;
}

export interface TwoFactorConfirmResponse {
	enabled: true;
	enrolledAt: string;
	recoveryCodes: string[];
}

export interface TwoFactorRegenerateResponse {
	recoveryCodes: string[];
}

export interface TwoFactorDisableResponse {
	enabled: false;
}

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return options?.signal ? { signal: options.signal } : undefined;
}

/** Completes step-2 two-factor login and establishes the session cookie. */
export function loginTwoFactor(
	challengeToken: string,
	code: string,
	fetchFn: Fetch = fetch
): Promise<CurrentUser> {
	return fetchApi<CurrentUser>('/auth/login/2fa', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ challengeToken, code })
		}
	});
}

/** Returns the current user's two-factor authentication enrollment status. */
export function getTwoFactorStatus(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<TwoFactorStatus> {
	return fetchApi<TwoFactorStatus>('/auth/2fa/status', fetchFn, {
		init: signalInit(options)
	});
}

/** Initiates TOTP enrollment and returns the secret, otpauth URL, and QR SVG. */
export function setupTwoFactor(
	currentPassword: string,
	fetchFn: Fetch = fetch
): Promise<TwoFactorSetupResponse> {
	return fetchApi<TwoFactorSetupResponse>('/auth/2fa/setup', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ currentPassword })
		}
	});
}

/** Confirms TOTP enrollment with a verification code and returns one-time recovery codes. */
export function confirmTwoFactor(
	code: string,
	fetchFn: Fetch = fetch
): Promise<TwoFactorConfirmResponse> {
	return fetchApi<TwoFactorConfirmResponse>('/auth/2fa/confirm', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ code })
		}
	});
}

/** Disables two-factor authentication after verifying password and code. */
export function disableTwoFactor(
	currentPassword: string,
	code: string,
	fetchFn: Fetch = fetch
): Promise<TwoFactorDisableResponse> {
	return fetchApi<TwoFactorDisableResponse>('/auth/2fa/disable', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ currentPassword, code })
		}
	});
}

/** Regenerates one-time recovery codes after verifying password and TOTP code. */
export function regenerateRecoveryCodes(
	currentPassword: string,
	code: string,
	fetchFn: Fetch = fetch
): Promise<TwoFactorRegenerateResponse> {
	return fetchApi<TwoFactorRegenerateResponse>('/auth/2fa/recovery-codes/regenerate', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ currentPassword, code })
		}
	});
}
