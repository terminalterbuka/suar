import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	applyBackupRestore,
	BackupApiError,
	DEFAULT_BACKUP_FILENAME,
	exportBackupBundle,
	formatBackupError,
	previewBackupRestore,
	triggerBlobDownload,
	type EntityCounts,
	type PreviewResult,
	type RestoreResult
} from './backup';

const emptyCounts: EntityCounts = {
	serverGroups: 0,
	serverTags: 0,
	sshKeys: 0,
	servers: 0,
	watchlistItems: 0,
	alertChannels: 0,
	alertRules: 0,
	runbooks: 0,
	runbookSchedules: 0
};

const samplePreview: PreviewResult = {
	suarVersion: '2.5.0',
	exportedAt: '2026-12-23T03:00:00Z',
	selection: { servers: true, watchlists: true, alerts: true, runbooks: true },
	counts: { ...emptyCounts, servers: 2 },
	create: { ...emptyCounts, servers: 2 },
	update: emptyCounts,
	skip: emptyCounts,
	conflicts: [],
	warnings: []
};

const sampleRestore: RestoreResult = {
	mode: 'skip',
	created: { ...emptyCounts, servers: 2 },
	updated: emptyCounts,
	skipped: emptyCounts,
	warnings: []
};

afterEach(() => {
	vi.restoreAllMocks();
});

describe('backup API client', () => {
	it('exports a bundle and parses filename from Content-Disposition', async () => {
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(new Blob(['cipher']), {
				status: 200,
				headers: {
					'Content-Type': 'application/octet-stream',
					'Content-Disposition': 'attachment; filename="suar-backup-20261223-100000.suarbak"'
				}
			})
		);

		const result = await exportBackupBundle(
			{ servers: true, watchlists: false, alerts: false, runbooks: false },
			'strong-passphrase-123',
			{ currentPassword: 'admin-password', totpCode: '123456' },
			fetchMock
		);

		expect(result.filename).toBe('suar-backup-20261223-100000.suarbak');
		expect(result.blob.size).toBe(6);
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/system/backup/export',
			expect.objectContaining({
				method: 'POST',
				credentials: 'same-origin',
				body: JSON.stringify({
					selection: { servers: true, watchlists: false, alerts: false, runbooks: false },
					passphrase: 'strong-passphrase-123',
					currentPassword: 'admin-password',
					totpCode: '123456'
				})
			})
		);
	});

	it('falls back to default filename when Content-Disposition is missing or malformed', async () => {
		const fetchMock = vi.fn().mockResolvedValue(new Response(new Blob(['cipher']), { status: 200 }));
		const result = await exportBackupBundle(
			{ servers: true, watchlists: false, alerts: false, runbooks: false },
			'strong-passphrase-123',
			{ currentPassword: 'admin-password' },
			fetchMock
		);
		expect(result.filename).toBe(DEFAULT_BACKUP_FILENAME);
	});

	it('throws BackupApiError on export network and non-OK responses', async () => {
		const netFail = vi.fn().mockRejectedValue(new TypeError('offline'));
		await expect(
			exportBackupBundle(
				{ servers: true, watchlists: false, alerts: false, runbooks: false },
				'strong-passphrase-123',
				{ currentPassword: 'admin-password' },
				netFail
			)
		).rejects.toMatchObject({ status: 0, code: 'network_error' });

		const badResp = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ error: { code: 'vault_unavailable', message: 'no key' } }), {
				status: 503
			})
		);
		await expect(
			exportBackupBundle(
				{ servers: true, watchlists: false, alerts: false, runbooks: false },
				'strong-passphrase-123',
				{ currentPassword: 'admin-password' },
				badResp
			)
		).rejects.toMatchObject({ status: 503, code: 'vault_unavailable' });
	});

	it('sends multipart FormData on preview and restore', async () => {
		const file = new File(['bundle-bytes'], 'test.suarbak', { type: 'application/octet-stream' });

		const previewFetch = vi.fn().mockImplementation(async (_url: string, init: RequestInit) => {
			const form = init.body as FormData;
			expect(form.get('file')).toBe(file);
			expect(form.get('passphrase')).toBe('my-passphrase');
			expect(form.get('conflictMode')).toBe('overwrite');
			expect(form.get('currentPassword')).toBeNull();
			return new Response(JSON.stringify(samplePreview), { status: 200 });
		});

		const prev = await previewBackupRestore(file, 'my-passphrase', 'overwrite', previewFetch);
		expect(prev.create.servers).toBe(2);

		const restoreFetch = vi.fn().mockImplementation(async (_url: string, init: RequestInit) => {
			const form = init.body as FormData;
			expect(form.get('file')).toBe(file);
			expect(form.get('passphrase')).toBe('my-passphrase');
			expect(form.get('conflictMode')).toBe('skip');
			expect(form.get('currentPassword')).toBe('admin-password');
			expect(form.get('totpCode')).toBe('654321');
			return new Response(JSON.stringify(sampleRestore), { status: 200 });
		});

		const res = await applyBackupRestore(
			file,
			'my-passphrase',
			'skip',
			{ currentPassword: 'admin-password', totpCode: '654321' },
			restoreFetch
		);
		expect(res.created.servers).toBe(2);
	});

	it('maps all backend error codes and non-envelope errors cleanly', async () => {
		const file = new File(['x'], 'a.suarbak');
		const statusCases = [
			[400, 'decryption_failed'],
			[400, 'invalid_passphrase'],
			[400, 'invalid_selection'],
			[400, 'unsupported_version'],
			[400, 'invalid_bundle'],
			[400, 'invalid_request'],
			[400, 'step_up_required'],
			[403, 'forbidden'],
			[403, 'step_up_failed'],
			[403, 'totp_required'],
			[403, 'invalid_totp'],
			[409, 'split_conflict'],
			[413, 'bundle_too_large'],
			[429, 'rate_limited'],
			[429, 'backup_busy'],
			[503, 'vault_unavailable'],
			[503, 'step_up_unavailable'],
			[503, 'backup_unavailable'],
			[500, 'internal_error']
		] as const;

		for (const [status, code] of statusCases) {
			const fn = vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ error: { code, message: 'msg' } }), { status })
			);
			await expect(previewBackupRestore(file, 'p', 'skip', fn)).rejects.toMatchObject({
				status,
				code
			});
			const msg = formatBackupError(new BackupApiError(status, code, 'msg'));
			expect(msg.length).toBeGreaterThan(10);
		}

		// Flat { code, error } envelope fallback + network error on restore
		const flatFail = vi.fn().mockResolvedValue(
			new Response(JSON.stringify({ code: 'split_conflict', error: 'conflict' }), { status: 409 })
		);
		await expect(
			applyBackupRestore(file, 'p', 'overwrite', { currentPassword: 'pw' }, flatFail)
		).rejects.toMatchObject({
			status: 409,
			code: 'split_conflict',
			message: 'conflict'
		});

		const netPrev = vi.fn().mockRejectedValue(new Error('down'));
		await expect(previewBackupRestore(file, 'p', 'skip', netPrev)).rejects.toMatchObject({
			status: 0,
			code: 'network_error'
		});

		const netRes = vi.fn().mockRejectedValue(new Error('down'));
		await expect(
			applyBackupRestore(file, 'p', 'skip', { currentPassword: 'pw' }, netRes)
		).rejects.toMatchObject({
			status: 0,
			code: 'network_error'
		});

		const nonJson = vi.fn().mockResolvedValue(new Response('oops', { status: 502 }));
		await expect(previewBackupRestore(file, 'p', 'skip', nonJson)).rejects.toMatchObject({
			status: 502,
			code: 'http_error'
		});
	});

	it('formats unknown errors safely and triggers blob download', () => {
		expect(formatBackupError(new BackupApiError(418, 'custom_code', 'custom msg'))).toBe(
			'custom msg'
		);
		expect(formatBackupError(new BackupApiError(418, 'custom_code', ''))).toContain('HTTP 418');
		expect(formatBackupError(new Error('boom'))).toBe('boom');
		expect(formatBackupError('unknown')).toContain('unexpected error');

		const createUrl = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock');
		const revokeUrl = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
		const click = vi.fn();
		const appendChild = vi.fn();
		const removeChild = vi.fn();
		const link = { href: '', download: '', click };
		vi.stubGlobal('document', {
			createElement: vi.fn(() => link),
			body: { appendChild, removeChild }
		});

		try {
			triggerBlobDownload(new Blob(['abc']), 'test.suarbak');
			expect(createUrl).toHaveBeenCalledTimes(1);
			expect(link.download).toBe('test.suarbak');
			expect(click).toHaveBeenCalledTimes(1);
			expect(appendChild).toHaveBeenCalledWith(link);
			expect(removeChild).toHaveBeenCalledWith(link);
			expect(revokeUrl).toHaveBeenCalledWith('blob:mock');
		} finally {
			vi.unstubAllGlobals();
		}
	});
});
