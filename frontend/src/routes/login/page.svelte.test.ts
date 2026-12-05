import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { ApiError, getCurrentUser, login, type CurrentUser } from '$lib/api/client';
import LoginPage from './+page.svelte';
import { load } from './+page';
import { goto } from '$app/navigation';

// The component reads the current URL through $app/state; a getter-backed
// mock lets each test point it at a fresh URL.
const testUrl = new URL('http://suar.test/login');
vi.mock('$app/state', () => ({ page: { get url() { return testUrl; } } }));
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, login: vi.fn(), getCurrentUser: vi.fn() };
});

const user: CurrentUser = { id: 1, username: 'admin', role: 'admin', createdAt: '2026-01-01T00:00:00Z' };

function fill(name: RegExp, value: string) {
	fireEvent.input(screen.getByLabelText(name), { target: { value } });
}

beforeEach(() => {
	testUrl.searchParams.delete('reason');
	sessionStorage.clear();
	vi.mocked(login).mockReset();
	vi.mocked(getCurrentUser).mockReset();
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
			expect(sessionStorage.getItem('suar:had-session')).toBe('1');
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

describe('login bootstrap error classification', () => {
	it('treats 401 as anonymous without a bootstrap error', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(new ApiError(401, 'unauthorized', 'authentication required'));
		await expect(load()).resolves.toEqual({ bootstrapIssue: null });
	});

	it('treats network errors as connection problems', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(new ApiError(0, 'network_error', 'Unable to reach the Suar API'));
		await expect(load()).resolves.toEqual({ bootstrapIssue: 'network' });
		const view = render(LoginPage, { data: { bootstrapIssue: 'network' } });
		expect(screen.getByTestId('bootstrap-error').textContent).toContain('Connection unavailable');
		expect(screen.queryByText(/session has ended/)).toBeNull();
		expect((screen.getByRole('button', { name: 'Sign in' }) as HTMLButtonElement).disabled).toBe(false);
		view.unmount();
	});

	it('treats 5xx as service unavailable', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(new ApiError(503, 'internal_error', 'HTTP 503'));
		await expect(load()).resolves.toEqual({ bootstrapIssue: 'service' });
		const view = render(LoginPage, { data: { bootstrapIssue: 'service' } });
		expect(screen.getByTestId('bootstrap-error').textContent).toContain('temporarily unavailable');
		view.unmount();
	});

	it('reports unexpected API errors without swallowing them as anonymous', async () => {
		vi.mocked(getCurrentUser).mockRejectedValue(new ApiError(400, 'invalid_request', 'bad request'));
		await expect(load()).resolves.toEqual({ bootstrapIssue: 'unexpected' });
	});

	it('does not expose raw error details in the rendered message', () => {
		const view = render(LoginPage, {
			data: { bootstrapIssue: 'service' }
		});
		const text = screen.getByTestId('bootstrap-error').textContent ?? '';
		expect(text).not.toContain('503');
		expect(text).not.toContain('/api/');
		view.unmount();
	});

	it('allows a valid login after a bootstrap failure and marks the session', async () => {
		const view = render(LoginPage, { data: { bootstrapIssue: 'network' } });
		vi.mocked(login).mockResolvedValue(user);
		fill(/username/i, 'admin');
		fill(/password/i, 'secret');
		fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
		await waitFor(() => expect(vi.mocked(goto)).toHaveBeenCalledWith('/', { replaceState: true }));
		expect(sessionStorage.getItem('suar:had-session')).toBe('1');
		expect(screen.queryByTestId('bootstrap-error')).toBeNull();
		view.unmount();
	});
});
