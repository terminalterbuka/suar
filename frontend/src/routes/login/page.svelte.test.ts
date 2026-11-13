import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { ApiError, login, type CurrentUser } from '$lib/api/client';
import LoginPage from './+page.svelte';
import { goto } from '$app/navigation';

// The component reads the current URL through $app/state; a getter-backed
// mock lets each test point it at a fresh URL.
const testUrl = new URL('http://suar.test/login');
vi.mock('$app/state', () => ({ page: { get url() { return testUrl; } } }));
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, login: vi.fn() };
});

const user: CurrentUser = { id: 1, username: 'admin', role: 'admin', createdAt: '2026-01-01T00:00:00Z' };

function fill(name: RegExp, value: string) {
	fireEvent.input(screen.getByLabelText(name), { target: { value } });
}

beforeEach(() => {
	testUrl.searchParams.delete('reason');
	vi.mocked(login).mockReset();
	vi.mocked(goto).mockReset();
});

describe('login page', () => {
	it('renders accessible username and password fields with a submit button', () => {
		render(LoginPage);
		expect(screen.getByLabelText('Username')).toBeTruthy();
		expect(screen.getByLabelText('Password')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Sign in' })).toBeTruthy();
	});

	it('shows field validation and does not call the API when fields are empty', async () => {
		render(LoginPage);
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(screen.getByText('Enter your username.')).toBeTruthy();
		});
		expect(screen.getByText('Enter your password.')).toBeTruthy();
		expect(vi.mocked(login)).not.toHaveBeenCalled();
	});

	it('submits credentials and navigates to the shell on success', async () => {
		vi.mocked(login).mockResolvedValue(user);
		render(LoginPage);
		fill(/username/i, 'admin');
		fill(/password/i, 'secret');
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(vi.mocked(login)).toHaveBeenCalledWith('admin', 'secret');
		});
		await waitFor(() => {
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/', { replaceState: true });
		});
	});

	it('shows a loading state while submitting', async () => {
		let resolveLogin: (u: CurrentUser) => void = () => {};
		vi.mocked(login).mockImplementation(
			() => new Promise<CurrentUser>((resolve) => (resolveLogin = resolve))
		);
		render(LoginPage);
		fill(/username/i, 'admin');
		fill(/password/i, 'secret');
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Signing in' })).toBeTruthy();
		});
		expect(screen.getByRole('button', { name: 'Signing in' })).toHaveProperty('disabled', true);
		expect(screen.getByLabelText('Username')).toHaveProperty('disabled', true);

		resolveLogin(user);
		await waitFor(() => {
			expect(vi.mocked(goto)).toHaveBeenCalled();
		});
	});

	it('shows the generic failure message on invalid credentials', async () => {
		vi.mocked(login).mockRejectedValue(
			new ApiError(401, 'invalid_credentials', 'invalid username or password')
		);
		render(LoginPage);
		fill(/username/i, 'admin');
		fill(/password/i, 'wrong');
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('invalid username or password');
		});
		expect(vi.mocked(goto)).not.toHaveBeenCalled();
	});

	it('maps rate limiting to a retry hint', async () => {
		vi.mocked(login).mockRejectedValue(new ApiError(429, 'rate_limited', 'too many login attempts'));
		render(LoginPage);
		fill(/username/i, 'admin');
		fill(/password/i, 'secret');
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Too many attempts');
		});
	});

	it('falls back to a generic message for unexpected errors', async () => {
		vi.mocked(login).mockRejectedValue(new TypeError('fetch failed'));
		render(LoginPage);
		fill(/username/i, 'admin');
		fill(/password/i, 'secret');
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

		await waitFor(() => {
			expect(screen.getByRole('alert')).toHaveTextContent('Sign-in failed. Try again.');
		});
	});

	it('announces an expired session when redirected back', () => {
		testUrl.searchParams.set('reason', 'expired');
		render(LoginPage);
		expect(screen.getByRole('status')).toHaveTextContent('Your session has ended.');
	});
});
