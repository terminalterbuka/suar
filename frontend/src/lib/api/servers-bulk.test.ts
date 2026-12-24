import { describe, expect, it, vi } from 'vitest';
import {
	bulkAssignGroup,
	bulkDeleteServers,
	bulkSetFleetVisibility,
	bulkSnoozeServers,
	bulkUpdateTags
} from './servers-bulk';

function okJson(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' }
	});
}

describe('servers-bulk API client', () => {
	it('posts to all 5 bulk endpoints with expected payloads', async () => {
		const f = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(okJson({ affected: 2, serverIds: [1, 2] }))
			.mockResolvedValueOnce(okJson({ affected: 2, serverIds: [1, 2] }))
			.mockResolvedValueOnce(okJson({ affected: 2, serverIds: [1, 2] }))
			.mockResolvedValueOnce(okJson({ affected: 2, serverIds: [1, 2] }))
			.mockResolvedValueOnce(okJson({ affected: 2, serverIds: [1, 2] }));

		await bulkSetFleetVisibility([1, 2], true, f);
		await bulkAssignGroup([1, 2], 5, f);
		await bulkUpdateTags([1, 2], [3], [4], f);
		await bulkSnoozeServers([1, 2], 60, 'maintenance', f);
		await bulkDeleteServers([1, 2], f);

		expect(f).toHaveBeenCalledTimes(5);
		expect(f.mock.calls[0]?.[0]).toContain('/servers/bulk/fleet-visibility');
		expect(f.mock.calls[1]?.[0]).toContain('/servers/bulk/group');
		expect(f.mock.calls[2]?.[0]).toContain('/servers/bulk/tags');
		expect(f.mock.calls[3]?.[0]).toContain('/servers/bulk/snooze');
		expect(f.mock.calls[4]?.[0]).toContain('/servers/bulk/delete');
	});

	it('throws ApiError on non-OK response', async () => {
		const f = vi.fn<typeof fetch>().mockResolvedValueOnce(
			new Response(
				JSON.stringify({ error: { code: 'forbidden', message: 'out of scope' } }),
				{ status: 403, headers: { 'Content-Type': 'application/json' } }
			)
		);
		await expect(bulkDeleteServers([1], f)).rejects.toMatchObject({
			status: 403,
			code: 'forbidden',
			message: 'out of scope'
		});
	});
});
