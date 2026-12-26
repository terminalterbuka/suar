import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import {
	buildOIDCLoginUrl,
	formatOIDCApiError,
	formatOIDCErrorCode,
	getOIDCSettings,
	getOIDCStatus,
	sanitizeReturnTo,
	testOIDCDiscovery,
	updateOIDCSettings,
	type OIDCSettingsResponse,
	type OIDCSettingsUpdateInput
} from './oidc';

describe('oidc API client & helpers', () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('sanitizes return_to paths and blocks open redirects', () => {
		expect(sanitizeReturnTo('/servers/1?tab=logs')).toBe('/servers/1?tab=logs');
		expect(sanitizeReturnTo('')).toBe('/');
		expect(sanitizeReturnTo(null)).toBe('/');
		expect(sanitizeReturnTo('https://evil.com/phish')).toBe('/');
		expect(sanitizeReturnTo('//evil.com')).toBe('/');
		expect(sanitizeReturnTo('/\\evil.com')).toBe('/');
		expect(sanitizeReturnTo('javascript:alert(1)')).toBe('/');
		expect(sanitizeReturnTo('/bad\r\nheader')).toBe('/');

		expect(buildOIDCLoginUrl('/')).toBe('/api/v1/auth/oidc/login');
		expect(buildOIDCLoginUrl('https://evil.com')).toBe('/api/v1/auth/oidc/login');
		expect(buildOIDCLoginUrl('/servers/1?tab=logs')).toBe(
			'/api/v1/auth/oidc/login?return_to=%2Fservers%2F1%3Ftab%3Dlogs'
		);
	});

	it('formats all 7 sanitized oidc_error codes plus fallback and empty', () => {
		expect(formatOIDCErrorCode(null)).toBeNull();
		expect(formatOIDCErrorCode('')).toBeNull();
		expect(formatOIDCErrorCode('access_denied')).toContain('does not match any authorized');
		expect(formatOIDCErrorCode('user_disabled')).toContain('disabled');
		expect(formatOIDCErrorCode('invalid_state')).toContain('expired or was invalid');
		expect(formatOIDCErrorCode('invalid_nonce')).toContain('nonce mismatch');
		expect(formatOIDCErrorCode('token_error')).toContain('identity token');
		expect(formatOIDCErrorCode('provider_error')).toContain('declined or cancelled');
		expect(formatOIDCErrorCode('unavailable')).toContain('currently unavailable');
		expect(formatOIDCErrorCode('unknown_code')).toContain('SSO sign-in failed');
	});

	it('formats OIDC API errors cleanly', () => {
		expect(formatOIDCApiError(new ApiError(503, 'audit_unavailable', 'x'))).toContain(
			'Audit logging is temporarily unavailable'
		);
		expect(formatOIDCApiError(new ApiError(503, 'key_unavailable', 'x'))).toContain(
			'Credential encryption key'
		);
		expect(formatOIDCApiError(new ApiError(403, 'forbidden', 'x'))).toContain(
			'Unrestricted administrator access'
		);
		expect(formatOIDCApiError(new ApiError(403, 'local_login_disabled', 'x'))).toContain(
			'Local password login is disabled'
		);
		expect(formatOIDCApiError(new ApiError(400, 'invalid_request', 'Bad issuer'))).toBe(
			'Bad issuer'
		);
		expect(formatOIDCApiError(new Error('Network error'))).toBe('Network error');
		expect(formatOIDCApiError('weird', 'Fallback')).toBe('Fallback');
	});

	it('calls status, settings get/put, and discovery test endpoints', async () => {
		const settingsResp: OIDCSettingsResponse = {
			config: {
				enabled: true,
				provider_name: 'Authentik',
				issuer_url: 'https://idp.example.com',
				client_id: 'suar',
				has_client_secret: true,
				scopes: 'openid profile email groups',
				groups_claim: 'groups',
				username_claim: 'preferred_username',
				redirect_uri: '',
				disable_local_login: false,
				updated_by: 1,
				updated_at: '2026-12-26T00:00:00Z'
			},
			mappings: [],
			callback_url: 'https://suar.example.com/api/v1/auth/oidc/callback'
		};

		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({ enabled: true, provider_name: 'Authentik', disable_local_login: false }),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				)
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify(settingsResp), {
					status: 200,
					headers: { 'Content-Type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ config: settingsResp.config, mappings: [] }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' }
				})
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						ok: true,
						issuer: 'https://idp.example.com',
						authorization_endpoint: 'https://idp.example.com/auth',
						token_endpoint: 'https://idp.example.com/token',
						jwks_uri: 'https://idp.example.com/jwks'
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				)
			);
		vi.stubGlobal('fetch', fetchMock);

		const st = await getOIDCStatus();
		expect(st.enabled).toBe(true);
		expect(st.provider_name).toBe('Authentik');

		const gs = await getOIDCSettings();
		expect(gs.callback_url).toBe('https://suar.example.com/api/v1/auth/oidc/callback');

		const updatePayload: OIDCSettingsUpdateInput = {
			enabled: true,
			provider_name: 'Authentik',
			issuer_url: 'https://idp.example.com',
			client_id: 'suar',
			scopes: 'openid profile email groups',
			groups_claim: 'groups',
			username_claim: 'preferred_username',
			redirect_uri: '',
			disable_local_login: false,
			mappings: []
		};
		const up = await updateOIDCSettings(updatePayload);
		expect(up.config.has_client_secret).toBe(true);
		expect(fetchMock).toHaveBeenNthCalledWith(
			3,
			'/api/v1/settings/oidc',
			expect.objectContaining({ method: 'PUT', body: JSON.stringify(updatePayload) })
		);

		const disc = await testOIDCDiscovery('https://idp.example.com');
		expect(disc.ok).toBe(true);
		expect(disc.jwks_uri).toBe('https://idp.example.com/jwks');
		expect(fetchMock).toHaveBeenNthCalledWith(
			4,
			'/api/v1/settings/oidc/test',
			expect.objectContaining({
				method: 'POST',
				body: JSON.stringify({ issuer_url: 'https://idp.example.com' })
			})
		);
	});
});
