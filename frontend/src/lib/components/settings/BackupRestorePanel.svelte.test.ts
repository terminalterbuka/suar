import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import {
	applyBackupRestore,
	BackupApiError,
	exportBackupBundle,
	MAX_BACKUP_BUNDLE_BYTES,
	previewBackupRestore,
	triggerBlobDownload,
	type EntityCounts,
	type PreviewResult,
	type RestoreResult
} from '$lib/api/backup';
import BackupRestorePanel from './BackupRestorePanel.svelte';

vi.mock('$lib/api/backup', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/backup')>();
	return {
		...actual,
		exportBackupBundle: vi.fn(),
		previewBackupRestore: vi.fn(),
		applyBackupRestore: vi.fn(),
		triggerBlobDownload: vi.fn()
	};
});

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
	counts: { ...emptyCounts, serverGroups: 1, servers: 2 },
	create: { ...emptyCounts, serverGroups: 1, servers: 1 },
	update: { ...emptyCounts, servers: 1 },
	skip: emptyCounts,
	conflicts: [{ kind: 'server', ref: 'srv-1', name: 'web-01', reason: 'name_or_host_exists' }],
	warnings: ['alert rule targets missing group']
};

const sampleRestore: RestoreResult = {
	mode: 'skip',
	created: { ...emptyCounts, servers: 2 },
	updated: emptyCounts,
	skipped: { ...emptyCounts, serverGroups: 1 },
	warnings: ['one warning']
};

beforeEach(() => {
	vi.mocked(exportBackupBundle).mockReset();
	vi.mocked(previewBackupRestore).mockReset();
	vi.mocked(applyBackupRestore).mockReset();
	vi.mocked(triggerBlobDownload).mockReset();
});

describe('BackupRestorePanel', () => {
	it('disables and unchecks watchlists when servers is unchecked, validates passphrase, and clears inputs on export success', async () => {
		vi.mocked(exportBackupBundle).mockResolvedValue({
			blob: new Blob(['enc']),
			filename: 'suar-backup-20261223-100000.suarbak'
		});

		render(BackupRestorePanel);

		const serversCheckbox = screen.getByTestId('export-domain-servers') as HTMLInputElement;
		const watchlistsCheckbox = screen.getByTestId('export-domain-watchlists') as HTMLInputElement;
		const passInput = screen.getByTestId('backup-export-passphrase') as HTMLInputElement;
		const confirmInput = screen.getByTestId('backup-export-confirm') as HTMLInputElement;
		const currentPwInput = screen.getByTestId('backup-export-current-password') as HTMLInputElement;

		expect(passInput.getAttribute('autocomplete')).toBe('new-password');
		expect(confirmInput.getAttribute('autocomplete')).toBe('new-password');
		expect(currentPwInput.getAttribute('autocomplete')).toBe('current-password');
		expect(screen.queryByTestId('backup-export-totp-code')).toBeNull();
		expect(watchlistsCheckbox.checked).toBe(true);
		expect(watchlistsCheckbox.disabled).toBe(false);

		// Export button disabled until currentPassword is entered
		expect((screen.getByTestId('backup-export-submit') as HTMLButtonElement).disabled).toBe(true);
		await fireEvent.input(currentPwInput, { target: { value: 'admin-password' } });
		expect((screen.getByTestId('backup-export-submit') as HTMLButtonElement).disabled).toBe(false);

		// Uncheck servers -> auto-unchecks and disables watchlists
		await fireEvent.click(serversCheckbox);
		expect(watchlistsCheckbox.checked).toBe(false);
		expect(watchlistsCheckbox.disabled).toBe(true);

		// Uncheck remaining domains -> empty selection error
		await fireEvent.click(screen.getByTestId('export-domain-alerts'));
		await fireEvent.click(screen.getByTestId('export-domain-runbooks'));
		await fireEvent.click(screen.getByTestId('export-domain-probes'));
		await fireEvent.click(screen.getByTestId('backup-export-submit'));
		expect(screen.getByTestId('backup-export-error')).toHaveTextContent(
			'Select at least one domain'
		);

		// Re-enable servers, test short passphrase & mismatch
		await fireEvent.click(serversCheckbox);
		await fireEvent.input(passInput, { target: { value: 'short' } });
		await fireEvent.click(screen.getByTestId('backup-export-submit'));
		expect(screen.getByTestId('backup-export-error')).toHaveTextContent('at least 12 characters');

		await fireEvent.input(passInput, { target: { value: 'valid-passphrase-123' } });
		await fireEvent.input(confirmInput, { target: { value: 'different-passphrase' } });
		await fireEvent.click(screen.getByTestId('backup-export-submit'));
		expect(screen.getByTestId('backup-export-error')).toHaveTextContent('do not match');

		// Toggle show/hide passphrase
		await fireEvent.click(screen.getByRole('button', { name: 'Show export passphrase' }));
		expect(passInput.type).toBe('text');

		// Valid export -> calls API, downloads blob, clears passphrases
		await fireEvent.input(confirmInput, { target: { value: 'valid-passphrase-123' } });
		await fireEvent.click(screen.getByTestId('backup-export-submit'));

		await waitFor(() => {
			expect(vi.mocked(exportBackupBundle)).toHaveBeenCalledWith(
				{ servers: true, watchlists: false, alerts: false, runbooks: false, probes: false },
				'valid-passphrase-123',
				{ currentPassword: 'admin-password', totpCode: undefined }
			);
		});
		expect(vi.mocked(triggerBlobDownload)).toHaveBeenCalledTimes(1);
		expect(screen.getByTestId('backup-export-success')).toHaveTextContent(
			'suar-backup-20261223-100000.suarbak'
		);
		expect(passInput.value).toBe('');
		expect(confirmInput.value).toBe('');
		expect(currentPwInput.value).toBe('');
	});

	it('shows export API error cleanly', async () => {
		vi.mocked(exportBackupBundle).mockRejectedValue(
			new BackupApiError(503, 'vault_unavailable', 'vault unavailable')
		);
		render(BackupRestorePanel);
		await fireEvent.input(screen.getByTestId('backup-export-passphrase'), {
			target: { value: 'valid-passphrase-123' }
		});
		await fireEvent.input(screen.getByTestId('backup-export-confirm'), {
			target: { value: 'valid-passphrase-123' }
		});
		await fireEvent.input(screen.getByTestId('backup-export-current-password'), {
			target: { value: 'admin-password' }
		});
		await fireEvent.click(screen.getByTestId('backup-export-submit'));
		await waitFor(() => {
			expect(screen.getByTestId('backup-export-error')).toHaveTextContent('encryption vault key');
		});
	});

	it('handles 2-step preview, invalidation on change, split conflict blocking, and apply restore', async () => {
		vi.mocked(previewBackupRestore).mockResolvedValue(samplePreview);
		vi.mocked(applyBackupRestore).mockResolvedValue(sampleRestore);

		render(BackupRestorePanel);

		const fileInput = screen.getByTestId('backup-restore-file') as HTMLInputElement;
		const passInput = screen.getByTestId('backup-restore-passphrase') as HTMLInputElement;
		const applyBtn = screen.getByTestId('backup-apply-submit') as HTMLButtonElement;

		expect(passInput.getAttribute('autocomplete')).toBe('new-password');
		expect(applyBtn.disabled).toBe(true);

		// Missing file validation
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		expect(screen.getByTestId('backup-restore-error')).toHaveTextContent('Select a .suarbak');

		// Oversized file validation (> 10 MiB)
		const hugeFile = new File([new Uint8Array(MAX_BACKUP_BUNDLE_BYTES + 1)], 'huge.suarbak');
		await fireEvent.change(fileInput, { target: { files: [hugeFile] } });
		expect(screen.getByTestId('backup-restore-error')).toHaveTextContent('10 MiB');

		// Valid file, missing passphrase
		const validFile = new File(['cipher'], 'good.suarbak');
		await fireEvent.change(fileInput, { target: { files: [validFile] } });
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		expect(screen.getByTestId('backup-restore-error')).toHaveTextContent('Enter the backup passphrase');

		// Preview succeeds -> renders table, warnings, conflicts, enables Apply Restore
		await fireEvent.input(passInput, { target: { value: 'valid-passphrase-123' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Show restore passphrase' }));
		expect(passInput.type).toBe('text');
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));

		await waitFor(() => {
			expect(screen.getByTestId('backup-preview-results')).toBeTruthy();
		});
		expect(screen.getByTestId('backup-preview-warnings')).toHaveTextContent('missing group');
		expect(screen.getByTestId('backup-preview-conflicts')).toHaveTextContent('web-01');
		// Apply remains disabled until current account password is entered
		expect(applyBtn.disabled).toBe(true);
		await fireEvent.input(screen.getByTestId('backup-restore-current-password'), {
			target: { value: 'admin-password' }
		});
		expect(applyBtn.disabled).toBe(false);

		// Changing conflictMode invalidates preview & shows overwrite warning
		await fireEvent.click(screen.getByTestId('conflict-mode-overwrite'));
		expect(screen.queryByTestId('backup-preview-results')).toBeNull();
		expect(screen.getByTestId('overwrite-warning')).toBeTruthy();
		expect(applyBtn.disabled).toBe(true);

		// Preview with split_conflict blocks Apply Restore
		vi.mocked(previewBackupRestore).mockResolvedValueOnce({
			...samplePreview,
			conflicts: [{ kind: 'server', ref: 'srv-1', name: 'web-01', reason: 'split_conflict' }]
		});
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		await waitFor(() => {
			expect(screen.getByTestId('backup-preview-conflicts')).toHaveTextContent('split_conflict');
		});
		expect(applyBtn.disabled).toBe(true);

		// Preview clean again -> Apply Restore succeeds and clears passphrase + step-up password
		vi.mocked(previewBackupRestore).mockResolvedValueOnce(samplePreview);
		await fireEvent.click(screen.getByTestId('conflict-mode-skip'));
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		await waitFor(() => {
			expect(applyBtn.disabled).toBe(false);
		});

		await fireEvent.click(applyBtn);
		await waitFor(() => {
			expect(screen.getByTestId('backup-restore-success')).toHaveTextContent('Created: 2');
		});
		expect(screen.getByTestId('backup-restore-success')).toHaveTextContent('one warning');
		expect(passInput.value).toBe('');
		expect(screen.queryByTestId('backup-preview-results')).toBeNull();
	});

	it('shows restore and preview API errors cleanly', async () => {
		vi.mocked(previewBackupRestore).mockRejectedValueOnce(
			new BackupApiError(400, 'decryption_failed', 'bad pass')
		);
		render(BackupRestorePanel);
		const file = new File(['cipher'], 'bad.suarbak');
		await fireEvent.change(screen.getByTestId('backup-restore-file'), {
			target: { files: [file] }
		});
		await fireEvent.input(screen.getByTestId('backup-restore-passphrase'), {
			target: { value: 'wrong-passphrase' }
		});
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		await waitFor(() => {
			expect(screen.getByTestId('backup-restore-error')).toHaveTextContent('Invalid passphrase');
		});
	});

	it('generates and copies a CSPRNG passphrase, unmasks both export fields, and resets on download', async () => {
		vi.mocked(exportBackupBundle).mockResolvedValue({
			blob: new Blob(['enc']),
			filename: 'suar-backup-gen.suarbak'
		});
		const writeText = vi.fn().mockResolvedValue(undefined);
		Object.defineProperty(navigator, 'clipboard', {
			value: { writeText },
			configurable: true
		});

		render(BackupRestorePanel);

		const passInput = screen.getByTestId('backup-export-passphrase') as HTMLInputElement;
		const confirmInput = screen.getByTestId('backup-export-confirm') as HTMLInputElement;
		const copyBtn = screen.getByTestId('backup-copy-passphrase') as HTMLButtonElement;

		expect(copyBtn.disabled).toBe(true);

		await fireEvent.click(screen.getByTestId('backup-generate-passphrase'));

		expect(passInput.value).toHaveLength(27);
		expect(confirmInput.value).toBe(passInput.value);
		expect(passInput.type).toBe('text');
		expect(confirmInput.type).toBe('text');
		expect(screen.getByTestId('backup-generated-notice')).toBeTruthy();
		expect(copyBtn.disabled).toBe(false);

		await fireEvent.click(copyBtn);
		await waitFor(() => {
			expect(writeText).toHaveBeenCalledWith(passInput.value);
			expect(copyBtn).toHaveTextContent('Copied');
		});

		// Successful download clears both inputs, notice, and copy feedback
		await fireEvent.input(screen.getByTestId('backup-export-current-password'), {
			target: { value: 'admin-password' }
		});
		await fireEvent.click(screen.getByTestId('backup-export-submit'));
		await waitFor(() => {
			expect(screen.getByTestId('backup-export-success')).toHaveTextContent(
				'suar-backup-gen.suarbak'
			);
		});
		expect(passInput.value).toBe('');
		expect(confirmInput.value).toBe('');
		expect(passInput.type).toBe('password');
		expect(confirmInput.type).toBe('password');
		expect(screen.queryByTestId('backup-generated-notice')).toBeNull();
		expect(copyBtn.disabled).toBe(true);
	});

	it('displays selected filename and size in custom file picker and clears via × button', async () => {
		vi.mocked(previewBackupRestore).mockResolvedValueOnce(samplePreview);
		render(BackupRestorePanel);

		const fileInput = screen.getByTestId('backup-restore-file') as HTMLInputElement;
		const file = new File([new Uint8Array(2048)], 'prod-2026.suarbak');

		await fireEvent.change(fileInput, { target: { files: [file] } });
		expect(screen.getByTestId('backup-selected-file')).toHaveTextContent('prod-2026.suarbak');
		expect(screen.getByTestId('backup-file-picker')).toHaveTextContent('2.0 KiB');

		await fireEvent.input(screen.getByTestId('backup-restore-passphrase'), {
			target: { value: 'valid-passphrase-123' }
		});
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		await waitFor(() => {
			expect(screen.getByTestId('backup-preview-results')).toBeTruthy();
		});

		await fireEvent.click(screen.getByTestId('backup-clear-file'));
		expect(screen.queryByTestId('backup-selected-file')).toBeNull();
		expect(screen.getByTestId('backup-file-picker')).toHaveTextContent('No file selected');
		expect(screen.queryByTestId('backup-preview-results')).toBeNull();
	});

	it('allows standalone probes export without servers and previews v2.5.x archives omitting probes', async () => {
		vi.mocked(exportBackupBundle).mockResolvedValue({
			blob: new Blob(['enc']),
			filename: 'probes-only.suarbak'
		});
		vi.mocked(previewBackupRestore).mockResolvedValue({
			...samplePreview,
			suarVersion: '2.5.1',
			selection: { servers: true, watchlists: false, alerts: false, runbooks: false },
			counts: { ...emptyCounts, servers: 1 },
			create: { ...emptyCounts, servers: 1 },
			update: emptyCounts,
			skip: emptyCounts,
			conflicts: [],
			warnings: ['probe "edge" targets missing group; will restore standalone']
		});

		render(BackupRestorePanel);
		await fireEvent.click(screen.getByTestId('export-domain-servers'));
		await fireEvent.click(screen.getByTestId('export-domain-alerts'));
		await fireEvent.click(screen.getByTestId('export-domain-runbooks'));
		expect((screen.getByTestId('export-domain-probes') as HTMLInputElement).checked).toBe(true);

		await fireEvent.input(screen.getByTestId('backup-export-passphrase'), {
			target: { value: 'standalone-probes-pass' }
		});
		await fireEvent.input(screen.getByTestId('backup-export-confirm'), {
			target: { value: 'standalone-probes-pass' }
		});
		await fireEvent.input(screen.getByTestId('backup-export-current-password'), {
			target: { value: 'admin-password' }
		});
		await fireEvent.click(screen.getByTestId('backup-export-submit'));

		await waitFor(() =>
			expect(vi.mocked(exportBackupBundle)).toHaveBeenCalledWith(
				{ servers: false, watchlists: false, alerts: false, runbooks: false, probes: true },
				'standalone-probes-pass',
				{ currentPassword: 'admin-password', totpCode: undefined }
			)
		);

		const fileInput = screen.getByTestId('backup-restore-file') as HTMLInputElement;
		const file = new File(['abc'], 'legacy-v251.suarbak');
		Object.defineProperty(fileInput, 'files', { value: [file], configurable: true });
		await fireEvent.change(fileInput);
		await fireEvent.input(screen.getByTestId('backup-restore-passphrase'), {
			target: { value: 'legacy-passphrase-123' }
		});
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));

		await waitFor(() => expect(screen.getByTestId('backup-preview-results')).toBeTruthy());
		expect(screen.getByTestId('backup-preview-warnings')).toHaveTextContent('will restore standalone');
	});

	it('requires 2FA TOTP code when totpEnabled is true, keeps preview on 403, and clears invalid TOTP code', async () => {
		vi.mocked(exportBackupBundle).mockResolvedValueOnce({
			blob: new Blob(['enc']),
			filename: 'totp-backup.suarbak'
		});
		vi.mocked(previewBackupRestore).mockResolvedValueOnce(samplePreview);
		vi.mocked(applyBackupRestore).mockRejectedValueOnce(
			new BackupApiError(403, 'invalid_totp', 'Invalid two-factor authentication code.')
		);

		render(BackupRestorePanel, { props: { totpEnabled: true } });

		// Export requires both currentPassword and 6-digit totpCode
		const exportBtn = screen.getByTestId('backup-export-submit') as HTMLButtonElement;
		await fireEvent.input(screen.getByTestId('backup-export-passphrase'), {
			target: { value: 'valid-passphrase-123' }
		});
		await fireEvent.input(screen.getByTestId('backup-export-confirm'), {
			target: { value: 'valid-passphrase-123' }
		});
		await fireEvent.input(screen.getByTestId('backup-export-current-password'), {
			target: { value: 'admin-password' }
		});
		expect(exportBtn.disabled).toBe(true);
		await fireEvent.input(screen.getByTestId('backup-export-totp-code'), {
			target: { value: '123456' }
		});
		expect(exportBtn.disabled).toBe(false);
		await fireEvent.click(exportBtn);
		await waitFor(() =>
			expect(vi.mocked(exportBackupBundle)).toHaveBeenCalledWith(
				{ servers: true, watchlists: true, alerts: true, runbooks: true, probes: true },
				'valid-passphrase-123',
				{ currentPassword: 'admin-password', totpCode: '123456' }
			)
		);

		// Restore preview works without step-up; invalid_totp keeps preview open & clears code
		const file = new File(['cipher'], 'totp.suarbak');
		await fireEvent.change(screen.getByTestId('backup-restore-file'), {
			target: { files: [file] }
		});
		await fireEvent.input(screen.getByTestId('backup-restore-passphrase'), {
			target: { value: 'bundle-pass-123' }
		});
		await fireEvent.click(screen.getByTestId('backup-preview-submit'));
		await waitFor(() => expect(screen.getByTestId('backup-preview-results')).toBeTruthy());

		const applyBtn = screen.getByTestId('backup-apply-submit') as HTMLButtonElement;
		const restoreTotp = screen.getByTestId('backup-restore-totp-code') as HTMLInputElement;
		await fireEvent.input(screen.getByTestId('backup-restore-current-password'), {
			target: { value: 'admin-password' }
		});
		expect(applyBtn.disabled).toBe(true);
		await fireEvent.input(restoreTotp, { target: { value: '999999' } });
		expect(applyBtn.disabled).toBe(false);
		await fireEvent.click(applyBtn);

		await waitFor(() => {
			expect(screen.getByTestId('backup-restore-error')).toHaveTextContent(
				'Invalid two-factor authentication code'
			);
		});
		expect(screen.getByTestId('backup-preview-results')).toBeTruthy();
		expect(restoreTotp.value).toBe('');

		const docsLink = screen.getByTestId('backup-docs-link');
		expect(docsLink).toHaveAttribute(
			'href',
			'https://suar.terminalterbuka.com/docs/backup-restore/'
		);
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
	});
});
