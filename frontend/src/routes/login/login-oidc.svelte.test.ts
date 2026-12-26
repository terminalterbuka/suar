import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { ApiError, login } from '$lib/api/client';
import { getOIDCStatus } from '$lib/api/oidc';
import LoginPage from './+page.svelte';

const testUrl = new URL('http://suar.test/login');
vi.mock('$app/state', () => ({
	page: {
		get url() {
			return testUrl;
		}
	}
}));
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, login: vi.fn() };
});
vi.mock('$lib/api/oidc', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/oidc')>();
	return { ...actual, getOIDCStatus: vi.fn() };
});

beforeEach(() => {
	testUrl.search = '';
	vi.mocked(login).mockReset();
	vi.mocked(getOIDCStatus).mockReset();
});

describe('login page — OIDC / SSO flows', () => {
	it('hides SSO button when OIDC is disabled', async () => {
		vi.mocked(getOIDCStatus).mockResolvedValueOnce({
			enabled: false,
			provider_name: 'SSO',
			disable_local_login: false
		});

		render(LoginPage);
		await waitFor(() => expect(vi.mocked(getOIDCStatus)).toHaveBeenCalled());
		expect(screen.queryByTestId('oidc-login-button')).toBeNull();
		expect(screen.getByLabelText('Username')).toBeTruthy();
	});

	it('renders Sign in with provider button with safe return_to when enabled alongside local login', async () => {
		testUrl.searchParams.set('return_to', '/servers/42');
		vi.mocked(getOIDCStatus).mockResolvedValueOnce({
			enabled: true,
			provider_name: 'Authentik',
			disable_local_login: false
		});

		render(LoginPage);
		const btn = await screen.findByTestId('oidc-login-button');
		expect(btn).toHaveTextContent('Sign in with Authentik');
		expect(btn).toHaveAttribute('href', '/api/v1/auth/oidc/login?return_to=%2Fservers%2F42');
		expect(screen.getByText('or sign in with local account')).toBeTruthy();
		expect(screen.getByLabelText('Username')).toBeTruthy();
	});

	it('collapses local form behind break-glass toggle when disable_local_login is true and expands on click', async () => {
		vi.mocked(getOIDCStatus).mockResolvedValueOnce({
			enabled: true,
			provider_name: 'Keycloak',
			disable_local_login: true
		});

		render(LoginPage);
		await screen.findByTestId('oidc-login-button');
		expect(screen.queryByLabelText('Username')).toBeNull();

		const toggle = screen.getByTestId('break-glass-toggle');
		expect(toggle).toHaveTextContent('Break-glass local admin sign-in');
		await fireEvent.click(toggle);

		expect(screen.getByLabelText('Username')).toBeTruthy();
		expect(screen.getByLabelText('Password')).toBeTruthy();
	});

	it('displays sanitized oidc_error banner and maps 403 local_login_disabled cleanly', async () => {
		testUrl.searchParams.set('oidc_error', 'access_denied');
		vi.mocked(getOIDCStatus).mockResolvedValueOnce({
			enabled: true,
			provider_name: 'Authentik',
			disable_local_login: false
		});
		vi.mocked(login).mockRejectedValueOnce(
			new ApiError(403, 'local_login_disabled', 'local login disabled')
		);

		render(LoginPage);
		expect(screen.getByTestId('oidc-login-error')).toHaveTextContent(
			'Access denied: your SSO account does not match any authorized Suar group mapping.'
		);

		await fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'op' } });
		await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'pass' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(screen.getByTestId('login-error')).toHaveTextContent(
				'Local password login is disabled for standard accounts. Please sign in with SSO.'
			);
		});
	});
});
