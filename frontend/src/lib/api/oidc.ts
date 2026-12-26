import { ApiError, fetchApi } from '$lib/api/client';

export type OIDCRole = 'admin' | 'operator' | 'viewer';
export type OIDCScopeMode = 'unrestricted' | 'scoped';

export interface OIDCStatusResponse {
	enabled: boolean;
	provider_name: string;
	disable_local_login: boolean;
}

export interface OIDCConfig {
	enabled: boolean;
	provider_name: string;
	issuer_url: string;
	client_id: string;
	has_client_secret: boolean;
	scopes: string;
	groups_claim: string;
	username_claim: string;
	redirect_uri: string;
	disable_local_login: boolean;
	updated_by: number | null;
	updated_at: string | null;
}

export interface OIDCGroupMapping {
	id: number;
	group_name: string;
	priority: number;
	role: OIDCRole;
	scope_mode: OIDCScopeMode;
	target_group_ids: number[];
	target_tag_ids: number[];
	created_at: string;
	updated_at: string;
}

export interface OIDCGroupMappingInput {
	group_name: string;
	priority: number;
	role: OIDCRole;
	scope_mode: OIDCScopeMode;
	target_group_ids: number[];
	target_tag_ids: number[];
}

export interface OIDCSettingsResponse {
	config: OIDCConfig;
	mappings: OIDCGroupMapping[];
	callback_url: string;
}

export interface OIDCSettingsUpdateInput {
	enabled: boolean;
	provider_name: string;
	issuer_url: string;
	client_id: string;
	client_secret?: string;
	clear_client_secret?: boolean;
	scopes: string;
	groups_claim: string;
	username_claim: string;
	redirect_uri: string;
	disable_local_login: boolean;
	mappings: OIDCGroupMappingInput[];
}

export interface OIDCSettingsUpdateResponse {
	config: OIDCConfig;
	mappings: OIDCGroupMapping[];
}

export interface OIDCDiscoveryTestResponse {
	ok: boolean;
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	jwks_uri: string;
	error?: string;
}

const OIDC_ERROR_MESSAGES: Readonly<Record<string, string>> = {
	access_denied:
		'Access denied: your SSO account does not match any authorized Suar group mapping.',
	user_disabled: 'Your Suar account is disabled. Contact an administrator.',
	invalid_state: 'Your SSO sign-in session expired or was invalid. Please try again.',
	invalid_nonce: 'SSO identity token verification failed (nonce mismatch). Please try again.',
	token_error: 'Unable to verify the identity token returned by the SSO provider.',
	provider_error: 'The SSO identity provider declined or cancelled the sign-in request.',
	unavailable: 'SSO sign-in is currently unavailable. Please try again or contact an administrator.'
};

/**
 * Validates that a post-login redirect target is strictly a relative SPA path
 * starting with `/` and not `//`, blocking open redirects and script schemes.
 */
export function sanitizeReturnTo(raw?: string | null): string {
	const value = (raw ?? '').trim();
	if (!value || !value.startsWith('/')) {
		return '/';
	}
	if (value.startsWith('//') || value.includes('\\')) {
		return '/';
	}
	for (let i = 0; i < value.length; i += 1) {
		const code = value.charCodeAt(i);
		if (code < 0x20 || code === 0x7f) {
			return '/';
		}
	}
	return value;
}

export function buildOIDCLoginUrl(returnTo?: string | null): string {
	const safe = sanitizeReturnTo(returnTo);
	if (safe === '/') {
		return '/api/v1/auth/oidc/login';
	}
	return `/api/v1/auth/oidc/login?return_to=${encodeURIComponent(safe)}`;
}

export function formatOIDCErrorCode(code: string | null | undefined): string | null {
	const clean = (code ?? '').trim();
	if (!clean) {
		return null;
	}
	if (Object.prototype.hasOwnProperty.call(OIDC_ERROR_MESSAGES, clean)) {
		return OIDC_ERROR_MESSAGES[clean];
	}
	return 'SSO sign-in failed. Please try again or contact an administrator.';
}

export function formatOIDCApiError(err: unknown, fallback = 'OIDC request failed.'): string {
	if (err instanceof ApiError) {
		switch (err.code) {
			case 'audit_unavailable':
				return 'Audit logging is temporarily unavailable; the change was not saved.';
			case 'key_unavailable':
				return 'Credential encryption key is not configured on the server; secrets cannot be saved.';
			case 'forbidden':
				return 'Unrestricted administrator access is required to manage OIDC settings.';
			case 'local_login_disabled':
				return 'Local password login is disabled for standard accounts. Please sign in with SSO.';
			default:
				return err.message || fallback;
		}
	}
	if (err instanceof Error && err.message) {
		return err.message;
	}
	return fallback;
}

export async function getOIDCStatus(opts?: { signal?: AbortSignal }): Promise<OIDCStatusResponse> {
	return fetchApi<OIDCStatusResponse>('/auth/oidc/status', undefined, {
		init: { signal: opts?.signal }
	});
}

export async function getOIDCSettings(opts?: {
	signal?: AbortSignal;
}): Promise<OIDCSettingsResponse> {
	return fetchApi<OIDCSettingsResponse>('/settings/oidc', undefined, {
		init: { signal: opts?.signal }
	});
}

export async function updateOIDCSettings(
	input: OIDCSettingsUpdateInput
): Promise<OIDCSettingsUpdateResponse> {
	return fetchApi<OIDCSettingsUpdateResponse>('/settings/oidc', undefined, {
		init: {
			method: 'PUT',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

export async function testOIDCDiscovery(issuerUrl?: string): Promise<OIDCDiscoveryTestResponse> {
	return fetchApi<OIDCDiscoveryTestResponse>('/settings/oidc/test', undefined, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(issuerUrl ? { issuer_url: issuerUrl } : {})
		}
	});
}
