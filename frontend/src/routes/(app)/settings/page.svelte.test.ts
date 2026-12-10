import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { ApiError, getHealth, getVersion, type HealthReport, type VersionInfo } from '$lib/api/client';
import { changeOwnPassword } from '$lib/users/client';
import Settings from './+page.svelte';
import { goto } from '$app/navigation';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, getHealth: vi.fn(), getVersion: vi.fn() };
});
vi.mock('$lib/users/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/users/client')>();
	return { ...actual, changeOwnPassword: vi.fn() };
});

const version: VersionInfo = {
	name: 'Suar', version: '9.9.9', commit: 'abc123', buildDate: '2026-11-20', goVersion: 'go1.27'
};
const report: HealthReport = {
	status: 'ok',
	checks: { database: { status: 'ok' } },
	time: '2026-11-20T00:00:00Z'
};

beforeEach(() => {
	vi.mocked(goto).mockReset();
	vi.mocked(getHealth).mockReset();
	vi.mocked(getVersion).mockReset();
	vi.mocked(changeOwnPassword).mockReset();
	vi.mocked(getHealth).mockResolvedValue(report);
	vi.mocked(getVersion).mockResolvedValue(version);
});

describe('settings page', () => {
	it('shows service health and simplified application information', async () => {
		render(Settings);
		expect(screen.getByRole('heading', { name: 'Settings' })).toBeTruthy();
		await waitFor(() => expect(screen.getByText('database')).toBeTruthy());
		await waitFor(() => expect(screen.getByText('v9.9.9')).toBeTruthy());
		expect(screen.getByText('Suar')).toBeTruthy();
		expect(screen.queryByText('abc123')).toBeNull();
		expect(screen.queryByText('go1.27')).toBeNull();
	});

	it('shows an API error without losing the page heading', async () => {
		vi.mocked(getHealth).mockRejectedValue(new ApiError(503, 'unavailable', 'database down'));
		vi.mocked(getVersion).mockRejectedValue(new ApiError(0, 'network_error', 'offline'));
		render(Settings);
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('database down'));
		expect(screen.getByRole('heading', { name: 'Settings' })).toBeTruthy();
	});

	it('redirects to the login page when the session expired', async () => {
		const expired = new ApiError(401, 'unauthorized', 'authentication required');
		vi.mocked(getHealth).mockRejectedValue(expired);
		vi.mocked(getVersion).mockRejectedValue(expired);
		render(Settings);
		await waitFor(() =>
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/login?reason=expired')
		);
	});

	it('validates new password confirmation mismatch before calling API', async () => {
		render(Settings);
		await fireEvent.input(screen.getByLabelText('Current password'), {
			target: { value: 'old-secret-123' }
		});
		await fireEvent.input(screen.getByLabelText('New password'), {
			target: { value: 'new-secret-123' }
		});
		await fireEvent.input(screen.getByLabelText('Confirm new password'), {
			target: { value: 'different-secret' }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Update password' }));

		expect(screen.getByTestId('settings-password-error')).toHaveTextContent(
			'New password and confirmation do not match.'
		);
		expect(vi.mocked(changeOwnPassword)).not.toHaveBeenCalled();
	});

	it('updates password and shows confirmation notice on success', async () => {
		vi.mocked(changeOwnPassword).mockResolvedValue({ ok: true, revokedSessions: 2 });
		render(Settings);

		const currentInput = screen.getByLabelText('Current password') as HTMLInputElement;
		const newInput = screen.getByLabelText('New password') as HTMLInputElement;
		const confirmInput = screen.getByLabelText('Confirm new password') as HTMLInputElement;

		await fireEvent.input(currentInput, { target: { value: 'old-secret-123' } });
		await fireEvent.input(newInput, { target: { value: 'new-secret-123' } });
		await fireEvent.input(confirmInput, { target: { value: 'new-secret-123' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Update password' }));

		await waitFor(() => {
			expect(vi.mocked(changeOwnPassword)).toHaveBeenCalledWith('old-secret-123', 'new-secret-123');
		});
		expect(screen.getByTestId('settings-password-success')).toHaveTextContent(
			'Password updated. Other sessions have been signed out.'
		);
		expect(currentInput.value).toBe('');
		expect(newInput.value).toBe('');
		expect(confirmInput.value).toBe('');
	});

	it('shows 401 invalid_credentials error inline without overwriting health or redirecting', async () => {
		vi.mocked(changeOwnPassword).mockRejectedValue(
			new ApiError(401, 'invalid_credentials', 'Current password is incorrect.')
		);
		render(Settings);
		await waitFor(() => expect(screen.getByText('database')).toBeTruthy());

		await fireEvent.input(screen.getByLabelText('Current password'), {
			target: { value: 'wrong-password' }
		});
		await fireEvent.input(screen.getByLabelText('New password'), {
			target: { value: 'new-secret-123' }
		});
		await fireEvent.input(screen.getByLabelText('Confirm new password'), {
			target: { value: 'new-secret-123' }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Update password' }));

		await waitFor(() => {
			expect(screen.getByTestId('settings-password-error')).toHaveTextContent(
				'Current password is incorrect.'
			);
		});
		expect(vi.mocked(goto)).not.toHaveBeenCalled();
		expect(screen.getByText('database')).toBeTruthy();
		expect(screen.getByText('v9.9.9')).toBeTruthy();
	});
});
