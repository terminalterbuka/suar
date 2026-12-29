import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, waitFor } from '@testing-library/svelte';
import { goto } from '$app/navigation';
import { load } from './+page';
import CertificatesRedirectPage from './+page.svelte';

const mocks = vi.hoisted(() => ({
	search: ''
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get url() {
			return new URL(`https://suar.local/certificates${mocks.search}`);
		}
	}
}));

beforeEach(() => {
	mocks.search = '';
	vi.mocked(goto).mockReset();
});

describe('/certificates legacy redirect', () => {
	it('redirects /certificates to /probes via load preserving query string', () => {
		try {
			load({ url: new URL('https://suar.local/certificates') } as never);
			expect.unreachable('expected redirect');
		} catch (err) {
			expect(err).toMatchObject({ status: 302, location: '/probes' });
		}

		try {
			load({ url: new URL('https://suar.local/certificates?tab=tls&server_id=7') } as never);
			expect.unreachable('expected redirect');
		} catch (err) {
			expect(err).toMatchObject({ status: 302, location: '/probes?tab=tls&server_id=7' });
		}
	});

	it('redirects client fallback component preserving ?tab=tls', async () => {
		mocks.search = '?tab=tls';
		render(CertificatesRedirectPage);
		await waitFor(() =>
			expect(goto).toHaveBeenCalledWith('/probes?tab=tls', { replaceState: true })
		);
	});
});
