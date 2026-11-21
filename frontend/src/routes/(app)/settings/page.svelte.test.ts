import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import { ApiError, getHealth, getVersion, type HealthReport, type VersionInfo } from '$lib/api/client';
import Settings from './+page.svelte';
import { goto } from '$app/navigation';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, getHealth: vi.fn(), getVersion: vi.fn() };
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
	vi.mocked(getHealth).mockResolvedValue(report);
	vi.mocked(getVersion).mockResolvedValue(version);
});

describe('settings page', () => {
	it('shows service health and build information', async () => {
		render(Settings);
		expect(screen.getByRole('heading', { name: 'Settings' })).toBeTruthy();
		await waitFor(() => expect(screen.getByText('database')).toBeTruthy());
		await waitFor(() => expect(screen.getByText('v9.9.9')).toBeTruthy());
		expect(screen.getByText('abc123')).toBeTruthy();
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
});
