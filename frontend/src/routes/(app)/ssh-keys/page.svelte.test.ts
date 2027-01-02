import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import SSHKeysPage from './+page.svelte';
import { ApiError } from '$lib/api/client';
import {
	createSSHKey,
	deleteSSHKey,
	generateSSHKey,
	getSSHKey,
	listSSHKeys,
	rotateSSHKey,
	updateSSHKey
} from '$lib/ssh-keys/client';
import type { SSHKey, SSHKeyDetail } from '$lib/ssh-keys/types';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin' as 'admin' | 'operator' | 'viewer',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'ssh_keys.read', 'ssh_keys.manage'],
		accessScope: undefined as 'all' | 'restricted' | undefined,
		allowedGroups: undefined as Array<{ id: number; name: string }> | undefined,
		allowedTags: undefined as Array<{ id: number; name: string }> | undefined
	}
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		}
	}
}));
vi.mock('$lib/ssh-keys/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/ssh-keys/client')>();
	return {
		...actual,
		listSSHKeys: vi.fn(),
		getSSHKey: vi.fn(),
		createSSHKey: vi.fn(),
		generateSSHKey: vi.fn(),
		updateSSHKey: vi.fn(),
		rotateSSHKey: vi.fn(),
		deleteSSHKey: vi.fn()
	};
});

const sampleKeys: SSHKey[] = [
	{
		id: 1,
		name: 'prod-deploy-ed25519',
		description: 'Primary production deployment key',
		keyType: 'ssh-ed25519',
		fingerprintSha256: 'SHA256:ProdDeployFingerprint11111111111111111',
		publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProdDeployKey prod-deploy',
		hasPassphrase: true,
		attachedServerCount: 3,
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-10T10:00:00Z'
	},
	{
		id: 2,
		name: 'legacy-rsa',
		description: 'Bastion fallback RSA key',
		keyType: 'ssh-rsa',
		fingerprintSha256: 'SHA256:LegacyRsaFingerprint222222222222222222',
		publicKey: 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCLegacy legacy-rsa',
		hasPassphrase: false,
		attachedServerCount: 0,
		createdAt: '2026-11-15T00:00:00Z',
		updatedAt: '2026-12-08T12:00:00Z'
	}
];

const detailKey1: SSHKeyDetail = {
	...sampleKeys[0],
	attachedServers: [
		{ id: 42, name: 'web-prod-01', host: '10.0.0.10' },
		{ id: 43, name: 'web-prod-02', host: '10.0.0.11' }
	]
};

beforeEach(() => {
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'ssh_keys.read', 'ssh_keys.manage'],
		accessScope: undefined,
		allowedGroups: undefined,
		allowedTags: undefined
	};
	vi.mocked(listSSHKeys).mockReset().mockResolvedValue(sampleKeys);
	vi.mocked(getSSHKey).mockReset().mockResolvedValue(detailKey1);
	vi.mocked(createSSHKey).mockReset();
	vi.mocked(generateSSHKey).mockReset();
	vi.mocked(updateSSHKey).mockReset();
	vi.mocked(rotateSSHKey).mockReset();
	vi.mocked(deleteSSHKey).mockReset();

	Object.defineProperty(navigator, 'clipboard', {
		configurable: true,
		value: {
			writeText: vi.fn().mockResolvedValue(undefined)
		}
	});
});

describe('ssh keys workspace page', () => {
	it('renders access denied without calling listSSHKeys when ssh_keys.read is missing', () => {
		mocks.user = {
			...mocks.user,
			role: 'viewer',
			permissions: ['servers.read']
		};
		render(SSHKeysPage);
		expect(screen.getByTestId('ssh-keys-access-denied')).toBeTruthy();
		expect(vi.mocked(listSSHKeys)).not.toHaveBeenCalled();
	});

	it('renders KPI strip, key list, search filter, and Copy Public Key feedback', async () => {
		render(SSHKeysPage);
		await waitFor(() => expect(screen.getByTestId('ssh-key-row-1')).toBeTruthy());

		const summary = screen.getByRole('region', { name: 'SSH key summary' });
		expect(within(summary).getByText('Total Keys')).toBeTruthy();
		expect(within(summary).getByText('2')).toBeTruthy();
		expect(within(summary).getByText('Attached Servers')).toBeTruthy();
		expect(within(summary).getByText('3')).toBeTruthy();
		expect(within(summary).getByText('Ed25519 Keys')).toBeTruthy();
		expect(within(summary).getByText('Passphrase Protected')).toBeTruthy();

		expect(within(screen.getByTestId('ssh-key-row-1')).getByText('ED25519')).toBeTruthy();
		expect(within(screen.getByTestId('ssh-key-row-2')).getByText('RSA')).toBeTruthy();

		// Search by fingerprint
		await fireEvent.input(screen.getByLabelText('Search SSH keys'), {
			target: { value: 'LegacyRsaFingerprint' }
		});
		expect(screen.queryByTestId('ssh-key-row-1')).toBeNull();
		expect(screen.getByTestId('ssh-key-row-2')).toBeTruthy();

		await fireEvent.input(screen.getByLabelText('Search SSH keys'), {
			target: { value: '' }
		});
		expect(screen.getByTestId('ssh-key-row-1')).toBeTruthy();

		// Copy public key
		const row1 = screen.getByTestId('ssh-key-row-1');
		await fireEvent.click(within(row1).getByRole('button', { name: /Copy Public Key/i }));
		await waitFor(() => {
			expect(navigator.clipboard.writeText).toHaveBeenCalledWith(sampleKeys[0].publicKey);
			expect(within(row1).getByText('Copied!')).toBeTruthy();
		});
	});

	it('enforces RBAC: operator and viewer see Copy Public Key & View only without ActionMenu manage actions', async () => {
		for (const role of ['operator', 'viewer'] as const) {
			mocks.user = {
				...mocks.user,
				role,
				permissions: ['servers.read', 'ssh_keys.read']
			};
			const view = render(SSHKeysPage);
			await waitFor(() => expect(screen.getByTestId('ssh-key-row-1')).toBeTruthy());

			expect(screen.queryByRole('button', { name: 'Add SSH Key' })).toBeNull();
			const row1 = screen.getByTestId('ssh-key-row-1');
			expect(within(row1).getByRole('button', { name: /Copy Public Key/i })).toBeTruthy();
			expect(within(row1).getByRole('button', { name: /View/i })).toBeTruthy();
			expect(within(row1).queryByTestId('ssh-key-actions-btn-1')).toBeNull();
			expect(within(row1).queryByRole('button', { name: /Edit/i })).toBeNull();
			expect(within(row1).queryByRole('button', { name: /Rotate/i })).toBeNull();
			expect(within(row1).queryByRole('button', { name: /Delete/i })).toBeNull();
			view.unmount();
		}
	});

	it('renders calm read-only empty state for restricted scope without Add SSH Key CTA', async () => {
		mocks.user = {
			...mocks.user,
			role: 'viewer',
			permissions: ['servers.read', 'ssh_keys.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		vi.mocked(listSSHKeys).mockResolvedValueOnce([]);

		render(SSHKeysPage);
		await waitFor(() => expect(screen.getByText('No SSH keys in the vault')).toBeTruthy());
		expect(
			screen.getByText('SSH keys accessible to your restricted server scope will appear here once assigned.')
		).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'Add SSH Key' })).toBeNull();
	});

	it('supports generating an Ed25519 key and copying the resulting public key', async () => {
		const generated: SSHKey = {
			id: 9,
			name: 'ci-runner-key',
			description: 'CI deployment',
			keyType: 'ssh-ed25519',
			fingerprintSha256: 'SHA256:GeneratedFp999',
			publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGeneratedKey ci-runner-key',
			hasPassphrase: false,
			attachedServerCount: 0,
			createdAt: '2026-12-13T00:00:00Z',
			updatedAt: '2026-12-13T00:00:00Z'
		};
		vi.mocked(generateSSHKey).mockResolvedValue(generated);

		render(SSHKeysPage);
		await waitFor(() => expect(screen.getByTestId('ssh-key-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Add SSH Key' }));
		const dialog = screen.getByRole('dialog');

		await fireEvent.input(within(dialog).getByLabelText(/Name/), {
			target: { value: 'ci-runner-key' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Description'), {
			target: { value: 'CI deployment' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Generate Key' }));

		await waitFor(() => {
			expect(vi.mocked(generateSSHKey)).toHaveBeenCalledWith({
				name: 'ci-runner-key',
				description: 'CI deployment',
				passphrase: undefined
			});
			expect(within(dialog).getByTestId('ssh-key-created-fingerprint')).toHaveTextContent(
				'SHA256:GeneratedFp999'
			);
			expect(within(dialog).getByTestId('ssh-key-created-pubkey')).toHaveTextContent(
				generated.publicKey
			);
		});

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Copy Public Key' }));
		await waitFor(() => {
			expect(navigator.clipboard.writeText).toHaveBeenCalledWith(generated.publicKey);
			expect(within(dialog).getByText('Copied!')).toBeTruthy();
		});

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('supports importing an existing private key and editing metadata', async () => {
		const imported: SSHKey = {
			id: 10,
			name: 'imported-key',
			description: 'Imported PEM',
			keyType: 'ssh-ed25519',
			fingerprintSha256: 'SHA256:ImportedFp10',
			publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIImportedKey imported-key',
			hasPassphrase: true,
			attachedServerCount: 0,
			createdAt: '2026-12-13T00:00:00Z',
			updatedAt: '2026-12-13T00:00:00Z'
		};
		vi.mocked(createSSHKey).mockResolvedValue(imported);
		vi.mocked(updateSSHKey).mockResolvedValue({ ...sampleKeys[1], name: 'legacy-rsa-updated' });

		render(SSHKeysPage);
		await waitFor(() => expect(screen.getByTestId('ssh-key-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Add SSH Key' }));
		const dialog = screen.getByRole('dialog');

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Import Existing Key' }));
		const privateKeyTextarea = within(dialog).getByLabelText(/Private Key/);
		expect(privateKeyTextarea.getAttribute('autocomplete')).toBe('off');
		expect(privateKeyTextarea.getAttribute('spellcheck')).toBe('false');
		await fireEvent.input(within(dialog).getByLabelText(/Name/), {
			target: { value: 'imported-key' }
		});
		await fireEvent.input(privateKeyTextarea, {
			target: { value: '-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----' }
		});
		await fireEvent.input(within(dialog).getByLabelText(/Passphrase/), {
			target: { value: 'my-secret-pass' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Import Key' }));

		await waitFor(() => {
			expect(vi.mocked(createSSHKey)).toHaveBeenCalledWith({
				name: 'imported-key',
				description: undefined,
				privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----',
				passphrase: 'my-secret-pass'
			});
			expect(within(dialog).getByTestId('ssh-key-created-pubkey')).toHaveTextContent(
				imported.publicKey
			);
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));

		// Edit existing key via ActionMenu
		const row2 = screen.getByTestId('ssh-key-row-2');
		await fireEvent.click(within(row2).getByTestId('ssh-key-actions-btn-2'));
		await fireEvent.click(within(row2).getByRole('menuitem', { name: 'Edit' }));
		const editDialog = screen.getByRole('dialog');
		await fireEvent.input(within(editDialog).getByLabelText(/Name/), {
			target: { value: 'legacy-rsa-updated' }
		});
		await fireEvent.click(within(editDialog).getByRole('button', { name: 'Save Changes' }));

		await waitFor(() => {
			expect(vi.mocked(updateSSHKey)).toHaveBeenCalledWith(2, {
				name: 'legacy-rsa-updated',
				description: 'Bastion fallback RSA key'
			});
		});
	});

	it('opens detail modal with attached servers and handles rotate modal + 409 key_in_use delete error', async () => {
		const rotated: SSHKey = {
			...sampleKeys[0],
			fingerprintSha256: 'SHA256:RotatedFpNew',
			publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRotatedNew prod-deploy'
		};
		vi.mocked(rotateSSHKey).mockResolvedValue(rotated);
		vi.mocked(deleteSSHKey).mockRejectedValueOnce(
			new ApiError(409, 'key_in_use', 'SSH key is still attached to 3 servers')
		);

		render(SSHKeysPage);
		await waitFor(() => expect(screen.getByTestId('ssh-key-row-1')).toBeTruthy());

		// View detail modal via ActionMenu
		const row1 = screen.getByTestId('ssh-key-row-1');
		await fireEvent.click(within(row1).getByTestId('ssh-key-actions-btn-1'));
		await fireEvent.click(within(row1).getByRole('menuitem', { name: 'View' }));
		const detailDialog = screen.getByRole('dialog');
		await waitFor(() => {
			expect(vi.mocked(getSSHKey)).toHaveBeenCalledWith(1, undefined, expect.any(Object));
			expect(within(detailDialog).getByText('web-prod-01')).toBeTruthy();
			expect(within(detailDialog).getAllByRole('link', { name: /Open/i })).toHaveLength(2);
		});
		await fireEvent.click(within(detailDialog).getAllByRole('button', { name: 'Close' })[0]);

		// Rotate modal via ActionMenu
		await fireEvent.click(within(row1).getByTestId('ssh-key-actions-btn-1'));
		await fireEvent.click(within(row1).getByRole('menuitem', { name: 'Rotate' }));
		const rotateDialog = screen.getByRole('dialog');
		await waitFor(() => {
			expect(within(rotateDialog).getByText(/This key is attached to/i)).toBeTruthy();
			expect(within(rotateDialog).getByText('web-prod-01')).toBeTruthy();
		});
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Import Replacement Key' }));
		const rotateTextarea = within(rotateDialog).getByLabelText(/Replacement Private Key/);
		expect(rotateTextarea.getAttribute('autocomplete')).toBe('off');
		expect(rotateTextarea.getAttribute('spellcheck')).toBe('false');
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Generate New Ed25519' }));
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Rotate Key' }));
		await waitFor(() => {
			expect(vi.mocked(rotateSSHKey)).toHaveBeenCalledWith(1, {
				mode: 'generate',
				privateKey: undefined,
				passphrase: undefined
			});
			expect(within(rotateDialog).getByTestId('ssh-key-rotated-fingerprint')).toHaveTextContent(
				'SHA256:RotatedFpNew'
			);
			expect(within(rotateDialog).getByTestId('ssh-key-rotated-pubkey')).toHaveTextContent(
				rotated.publicKey
			);
		});
		await fireEvent.click(within(rotateDialog).getByRole('button', { name: 'Done' }));

		// Delete 409 key_in_use error handling via ActionMenu
		await fireEvent.click(within(row1).getByTestId('ssh-key-actions-btn-1'));
		await fireEvent.click(within(row1).getByRole('menuitem', { name: 'Delete' }));
		const deleteDialog = screen.getByRole('dialog');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Confirm Delete' }));

		await waitFor(() => {
			expect(vi.mocked(deleteSSHKey)).toHaveBeenCalledWith(1);
			expect(within(deleteDialog).getByTestId('ssh-key-delete-error')).toHaveTextContent(
				'SSH key is still attached to 3 servers'
			);
		});
	});
});
