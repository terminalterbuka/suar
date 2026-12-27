import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import OIDCSettingsPanel from './OIDCSettingsPanel.svelte';
import { ApiError, listGroups, listTags } from '$lib/api/client';
import {
	getOIDCSettings,
	testOIDCDiscovery,
	updateOIDCSettings,
	type OIDCSettingsResponse
} from '$lib/api/oidc';

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn(),
		listTags: vi.fn()
	};
});

vi.mock('$lib/api/oidc', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/oidc')>();
	return {
		...actual,
		getOIDCSettings: vi.fn(),
		updateOIDCSettings: vi.fn(),
		testOIDCDiscovery: vi.fn()
	};
});

const baseSettings: OIDCSettingsResponse = {
	config: {
		enabled: true,
		provider_name: 'Authentik',
		issuer_url: 'https://idp.example.com/application/o/suar',
		client_id: 'suar-client',
		has_client_secret: true,
		scopes: 'openid profile email groups',
		groups_claim: 'groups',
		username_claim: 'preferred_username',
		redirect_uri: '',
		disable_local_login: false,
		updated_by: 1,
		updated_at: '2026-12-26T00:00:00Z'
	},
	mappings: [
		{
			id: 1,
			group_name: 'suar-admins',
			priority: 10,
			role: 'admin',
			scope_mode: 'unrestricted',
			target_group_ids: [],
			target_tag_ids: [],
			created_at: '2026-12-26T00:00:00Z',
			updated_at: '2026-12-26T00:00:00Z'
		}
	],
	callback_url: 'https://suar.example.com/api/v1/auth/oidc/callback'
};

beforeEach(() => {
	vi.mocked(getOIDCSettings).mockReset().mockResolvedValue(baseSettings);
	vi.mocked(updateOIDCSettings).mockReset();
	vi.mocked(testOIDCDiscovery).mockReset();
	vi.mocked(listGroups).mockReset().mockResolvedValue([
		{ id: 7, name: 'Production', description: null, createdAt: '', updatedAt: '' }
	]);
	vi.mocked(listTags).mockReset().mockResolvedValue([
		{ id: 3, name: 'web', createdAt: '' }
	]);
});

describe('OIDCSettingsPanel', () => {
	it('loads settings, copies callback URL, shows Secret configured badge, and runs discovery test', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		Object.defineProperty(navigator, 'clipboard', {
			value: { writeText },
			configurable: true
		});

		vi.mocked(testOIDCDiscovery)
			.mockResolvedValueOnce({
				ok: true,
				issuer: 'https://idp.example.com/application/o/suar',
				authorization_endpoint: 'https://idp.example.com/authorize',
				token_endpoint: 'https://idp.example.com/token',
				jwks_uri: 'https://idp.example.com/jwks'
			})
			.mockResolvedValueOnce({
				ok: false,
				issuer: 'https://idp.example.com/application/o/suar',
				authorization_endpoint: '',
				token_endpoint: '',
				jwks_uri: '',
				error: 'issuer host is blocked by network safety policy'
			});

		render(OIDCSettingsPanel);
		const cbInput = (await screen.findByTestId('oidc-callback-url')) as HTMLInputElement;
		expect(cbInput.value).toBe('https://suar.example.com/api/v1/auth/oidc/callback');
		expect(screen.getByTestId('oidc-secret-configured')).toHaveTextContent('Secret configured');
		expect(screen.getByTestId('oidc-fail-closed-callout')).toBeTruthy();

		// Copy callback URL
		await fireEvent.click(screen.getByTestId('oidc-copy-callback'));
		await waitFor(() => {
			expect(writeText).toHaveBeenCalledWith('https://suar.example.com/api/v1/auth/oidc/callback');
			expect(screen.getByTestId('oidc-copy-callback')).toHaveTextContent('Copied');
		});

		// Discovery success
		await fireEvent.click(screen.getByTestId('oidc-test-discovery'));
		await waitFor(() => {
			expect(screen.getByTestId('oidc-discovery-success')).toHaveTextContent(
				'https://idp.example.com/jwks'
			);
		});

		// Discovery failure
		await fireEvent.click(screen.getByTestId('oidc-test-discovery'));
		await waitFor(() => {
			expect(screen.getByTestId('oidc-discovery-error')).toHaveTextContent(
				'issuer host is blocked by network safety policy'
			);
		});
	});

	it('adds/edits scoped mappings, validates disable_local_login guard, and submits PUT payload', async () => {
		vi.mocked(updateOIDCSettings).mockResolvedValueOnce({
			config: { ...baseSettings.config, has_client_secret: false, disable_local_login: true },
			mappings: [
				baseSettings.mappings[0],
				{
					id: 2,
					group_name: 'sre-ops',
					priority: 100,
					role: 'operator',
					scope_mode: 'scoped',
					target_group_ids: [7],
					target_tag_ids: [3],
					created_at: '2026-12-26T00:00:00Z',
					updated_at: '2026-12-26T00:00:00Z'
				}
			]
		});

		render(OIDCSettingsPanel);
		await screen.findByTestId('oidc-callback-url');

		// Add a second mapping row
		await fireEvent.click(screen.getByTestId('oidc-add-mapping'));
		const row1 = screen.getByTestId('oidc-mapping-row-1');
		await fireEvent.input(within(row1).getByLabelText('OIDC Group Name'), {
			target: { value: 'sre-ops' }
		});
		await fireEvent.click(within(row1).getByRole('combobox', { name: 'Mapping 2 Role' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Operator' }));

		// Select group 7 and tag 3 in scoped mode
		await fireEvent.click(within(row1).getByTestId('oidc-map-1-group-7'));
		await fireEvent.click(within(row1).getByTestId('oidc-map-1-tag-3'));

		// Toggle clear saved secret and disable local login
		await fireEvent.click(screen.getByTestId('oidc-clear-secret'));
		await fireEvent.click(screen.getByTestId('oidc-disable-local'));

		await fireEvent.click(screen.getByTestId('oidc-save-button'));

		await waitFor(() => {
			expect(vi.mocked(updateOIDCSettings)).toHaveBeenCalledWith(
				expect.objectContaining({
					enabled: true,
					clear_client_secret: true,
					client_secret: '',
					disable_local_login: true,
					mappings: [
						{
							group_name: 'suar-admins',
							priority: 10,
							role: 'admin',
							scope_mode: 'unrestricted',
							target_group_ids: [],
							target_tag_ids: []
						},
						{
							group_name: 'sre-ops',
							priority: 100,
							role: 'operator',
							scope_mode: 'scoped',
							target_group_ids: [7],
							target_tag_ids: [3]
						}
					]
				})
			);
		});
		expect(screen.getByTestId('oidc-save-notice')).toHaveTextContent('OIDC configuration saved.');
	});

	it('enforces client-side validation (disable_local_login without admin mapping) and surfaces API errors', async () => {
		render(OIDCSettingsPanel);
		await screen.findByTestId('oidc-callback-url');

		// Remove the only admin mapping, then try to enable disable_local_login
		await fireEvent.click(screen.getByTestId('oidc-remove-mapping-0'));
		await fireEvent.click(screen.getByTestId('oidc-disable-local'));
		await fireEvent.click(screen.getByTestId('oidc-save-button'));

		expect(screen.getByTestId('oidc-error')).toHaveTextContent(
			'Disabling local password login requires at least one Admin group mapping.'
		);
		expect(vi.mocked(updateOIDCSettings)).not.toHaveBeenCalled();

		// Uncheck disable_local_login and trigger API 503 audit_unavailable
		await fireEvent.click(screen.getByTestId('oidc-disable-local'));
		vi.mocked(updateOIDCSettings).mockRejectedValueOnce(
			new ApiError(503, 'audit_unavailable', 'Audit store offline')
		);
		await fireEvent.click(screen.getByTestId('oidc-save-button'));

		await waitFor(() => {
			expect(screen.getByTestId('oidc-error')).toHaveTextContent(
				'Audit logging is temporarily unavailable; the change was not saved.'
			);
		});

		const docsLink = screen.getByTestId('oidc-docs-link');
		expect(docsLink).toHaveAttribute('href', 'https://suar.terminalterbuka.com/docs/oidc/');
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
	});
});
