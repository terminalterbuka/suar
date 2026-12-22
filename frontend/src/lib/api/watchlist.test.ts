import { describe, expect, it, vi } from 'vitest';
import {
	getGroupWatchlist,
	getServerWatchlist,
	putGroupWatchlist,
	putServerWatchlist,
	validateWatchlistUnitName
} from './watchlist';

describe('validateWatchlistUnitName', () => {
	it('accepts valid unit and container names', () => {
		expect(validateWatchlistUnitName('nginx.service')).toBeNull();
		expect(validateWatchlistUnitName('php8.3-fpm')).toBeNull();
		expect(validateWatchlistUnitName('user@1000.service')).toBeNull();
		expect(validateWatchlistUnitName('suar-db_1')).toBeNull();
	});

	it('rejects invalid or unsafe names', () => {
		expect(validateWatchlistUnitName('')).not.toBeNull();
		expect(validateWatchlistUnitName('nginx;id')).not.toBeNull();
		expect(validateWatchlistUnitName('a b')).not.toBeNull();
		expect(validateWatchlistUnitName('../x')).not.toBeNull();
		expect(validateWatchlistUnitName('a'.repeat(129))).not.toBeNull();
	});
});

describe('watchlist API client', () => {
	it('calls GET and PUT endpoints for servers and groups', async () => {
		const fetchMock = vi.fn().mockImplementation(() =>
			Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }))
		);

		await getServerWatchlist(1, fetchMock as unknown as typeof fetch);
		expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/servers/1/watchlist', {
			credentials: 'include'
		});

		await putServerWatchlist(
			1,
			{
				watchlistMode: 'override',
				items: [{ runtime: 'systemd', unitName: 'nginx.service', displayName: 'Nginx', enabled: true }]
			},
			fetchMock as unknown as typeof fetch
		);
		expect(fetchMock).toHaveBeenLastCalledWith(
			'/api/v1/servers/1/watchlist',
			expect.objectContaining({ method: 'PUT' })
		);

		await getGroupWatchlist(2, fetchMock as unknown as typeof fetch);
		expect(fetchMock).toHaveBeenLastCalledWith('/api/v1/groups/2/watchlist', {
			credentials: 'include'
		});

		await putGroupWatchlist(
			2,
			{ items: [{ runtime: 'docker', unitName: 'redis', enabled: true }] },
			fetchMock as unknown as typeof fetch
		);
		expect(fetchMock).toHaveBeenLastCalledWith(
			'/api/v1/groups/2/watchlist',
			expect.objectContaining({ method: 'PUT' })
		);
	});
});
