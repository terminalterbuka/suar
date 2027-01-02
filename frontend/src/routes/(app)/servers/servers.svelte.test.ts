import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import {
	ApiError,
	createServer,
	deleteServer,
	getFleetOverview,
	getServer,
	getServerCapabilities,
	listGroups,
	listServers,
	listTags,
	revokeHostKey,
	scanHostKey,
	testServer,
	trustHostKey,
	updateServer,
	type Capability,
	type ServerResponse
} from '$lib/api/client';
import { getNetworkSummary } from '$lib/api/network';
import {
	bulkAssignGroup,
	bulkDeleteServers,
	bulkSetFleetVisibility,
	bulkSnoozeServers,
	bulkUpdateTags
} from '$lib/api/servers-bulk';
import ServersList from './+page.svelte';
import RegisterServer from './new/+page.svelte';
import ServerDetail from './[id]/+page.svelte';
import EditServer from './[id]/edit/+page.svelte';
import { listSSHKeys } from '$lib/ssh-keys/client';
import type { SSHKey } from '$lib/ssh-keys/types';
import { goto } from '$app/navigation';

vi.mock('$lib/api/network', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/network')>();
	return {
		...actual,
		getNetworkSummary: vi.fn().mockResolvedValue({
			counts: {
				total: 0,
				healthy: 0,
				drift: 0,
				firewallInactive: 0,
				permissionDenied: 0,
				unsupported: 0,
				error: 0,
				unknown: 0
			},
			items: []
		}),
		getServerNetwork: vi.fn().mockResolvedValue({
			collected: false,
			serverId: 42,
			overallStatus: 'unknown',
			socketsCapability: 'unsupported',
			firewallCapability: 'unsupported',
			firewallBackend: 'none',
			firewallStatus: 'unknown',
			totalListeningCount: 0,
			wildcardPortCount: 0,
			publicPortCount: 0,
			privatePortCount: 0,
			loopbackPortCount: 0,
			driftPortCount: 0,
			sensitiveExposedCount: 0,
			errorSummary: '',
			collectedAt: null,
			payload: {
				schemaVersion: 1,
				socketsCapability: 'unsupported',
				processAttributionAvailable: false,
				sockets: [],
				driftPorts: [],
				firewall: { capability: 'unsupported', backend: 'none', status: 'unknown', ruleCount: 0 }
			},
			baseline: { initialized: false, entries: [] }
		})
	};
});

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$lib/api/servers-bulk', () => ({
	bulkSetFleetVisibility: vi.fn().mockResolvedValue({ affected: 1, serverIds: [42] }),
	bulkAssignGroup: vi.fn().mockResolvedValue({ affected: 1, serverIds: [42] }),
	bulkUpdateTags: vi.fn().mockResolvedValue({ affected: 1, serverIds: [42] }),
	bulkSnoozeServers: vi.fn().mockResolvedValue({ affected: 1, serverIds: [42] }),
	bulkDeleteServers: vi.fn().mockResolvedValue({ affected: 1, serverIds: [42] })
}));

const mockParams = $state<Record<string, string>>({ id: '42' });
const testUrl = new URL('http://suar.test/servers');
const defaultMockUser = {
	id: 1,
	username: 'admin',
	role: 'admin' as 'admin' | 'operator' | 'viewer',
	permissions: [
		'servers.read',
		'servers.create',
		'servers.update',
		'servers.delete',
		'servers.connect',
		'servers.organize',
		'alerts.manage',
		'ssh_keys.read'
	],
	accessScope: undefined as 'all' | 'restricted' | undefined,
	allowedGroups: undefined as Array<{ id: number; name: string }> | undefined,
	allowedTags: undefined as Array<{ id: number; name: string }> | undefined
};
let mockUser = $state({ ...defaultMockUser });

vi.mock('$app/state', () => ({
	page: {
		get url() {
			return testUrl;
		},
		get params() {
			return mockParams;
		},
		get data() {
			return { user: mockUser };
		}
	}
}));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listServers: vi.fn(),
		getServer: vi.fn(),
		createServer: vi.fn(),
		updateServer: vi.fn(),
		deleteServer: vi.fn(),
		scanHostKey: vi.fn(),
		trustHostKey: vi.fn(),
		revokeHostKey: vi.fn(),
		testServer: vi.fn(),
		getServerCapabilities: vi.fn(),
		getFleetOverview: vi.fn().mockResolvedValue(null),
		listGroups: vi.fn().mockResolvedValue([]),
		listTags: vi.fn().mockResolvedValue([])
	};
});

vi.mock('$lib/ssh-keys/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/ssh-keys/client')>();
	return {
		...actual,
		listSSHKeys: vi.fn()
	};
});

const sampleVaultKey: SSHKey = {
	id: 7,
	name: 'prod-vault-ed25519',
	description: 'Shared production deploy key',
	keyType: 'ssh-ed25519',
	fingerprintSha256: 'SHA256:VaultKeyFp1234567890',
	publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIVaultKey prod-vault',
	hasPassphrase: false,
	attachedServerCount: 1,
	createdAt: '2026-12-01T00:00:00Z',
	updatedAt: '2026-12-10T00:00:00Z'
};

const sampleServer: ServerResponse = {
	id: 42,
	name: 'web-prod-01',
	hostname: '10.0.0.10',
	port: 22,
	username: 'root',
	authMethod: 'ssh_key',
	credentialStatus: 'ok',
	hostKeyStatus: 'trusted',
	hostKeyAddedAt: '2026-11-15T00:00:00Z',
	os: 'Debian 13',
	kernel: '6.12.0',
	architecture: 'x86_64',
	remoteHostname: 'web-prod-01',
	status: 'reachable',
	lastTestedAt: '2026-11-15T01:00:00Z',
	createdAt: '2026-11-15T00:00:00Z',
	updatedAt: '2026-11-15T00:00:00Z'
};

const sampleCaps: Capability[] = [
	{ capability: 'systemctl', available: true, version: null },
	{ capability: 'docker', available: true, version: 'Docker version 27.1.1' },
	{ capability: 'podman', available: false, version: null }
];

beforeEach(() => {
	window.localStorage.removeItem('suar:servers:view-mode');
	mockUser = { ...defaultMockUser };
	vi.mocked(goto).mockReset();
	vi.mocked(listServers).mockReset().mockResolvedValue([sampleServer]);
	vi.mocked(listGroups).mockReset().mockResolvedValue([]);
	vi.mocked(listTags).mockReset().mockResolvedValue([]);
	vi.mocked(getServer).mockReset().mockResolvedValue(sampleServer);
	vi.mocked(createServer).mockReset();
	vi.mocked(updateServer).mockReset();
	vi.mocked(deleteServer).mockReset();
	vi.mocked(scanHostKey).mockReset();
	vi.mocked(trustHostKey).mockReset();
	vi.mocked(revokeHostKey).mockReset();
	vi.mocked(testServer).mockReset();
	vi.mocked(getServerCapabilities).mockReset().mockResolvedValue([]);
	vi.mocked(listSSHKeys).mockReset().mockResolvedValue([sampleVaultKey]);
	mockParams.id = '42';
});

describe('servers inventory page', () => {
	it('renders server list with badges and actions', async () => {
		vi.mocked(listServers).mockResolvedValue([sampleServer]);
		render(ServersList);

		await waitFor(() => {
			expect(screen.getByText('web-prod-01')).toBeTruthy();
			expect(screen.getByText('root@10.0.0.10:22')).toBeTruthy();
			expect(screen.getByText('reachable')).toBeTruthy();
			expect(screen.getByText('trusted')).toBeTruthy();
		});
	});

	it('renders empty state when no servers exist for creators, read-only users, and restricted scope', async () => {
		vi.mocked(listServers).mockResolvedValue([]);
		const creatorView = render(ServersList);

		await waitFor(() => {
			expect(screen.getByText('No servers registered')).toBeTruthy();
		});
		expect(screen.getAllByRole('button', { name: 'Add Server' }).length).toBeGreaterThan(0);
		creatorView.unmount();

		mockUser = {
			...defaultMockUser,
			role: 'viewer',
			permissions: ['servers.read'],
			accessScope: 'all'
		};
		const viewerView = render(ServersList);
		await waitFor(() => {
			expect(screen.getByText('No servers registered yet.')).toBeTruthy();
		});
		expect(screen.queryByRole('button', { name: 'Add Server' })).toBeNull();
		viewerView.unmount();

		mockUser = {
			...defaultMockUser,
			role: 'viewer',
			permissions: ['servers.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		render(ServersList);
		await waitFor(() => {
			expect(screen.getByText('No servers assigned to your scope')).toBeTruthy();
		});
		expect(
			screen.getByText(
				'Your account has restricted server access and currently matches no servers. Contact an administrator to assign server groups or tags.'
			)
		).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'Add Server' })).toBeNull();
	});

	it('hides Actions column completely for read-only users without row actions', async () => {
		mockUser = {
			...defaultMockUser,
			role: 'viewer',
			permissions: ['servers.read']
		};
		vi.mocked(listServers).mockResolvedValue([sampleServer]);
		render(ServersList);

		await waitFor(() => {
			expect(screen.getByText('web-prod-01')).toBeTruthy();
		});
		expect(screen.queryByRole('columnheader', { name: 'Actions' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Test' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Terminal' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Logs' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Files' })).toBeNull();
		expect(screen.queryByRole('link', { name: 'Edit' })).toBeNull();
	});

	it('triggers connection test and shows outcome', async () => {
		vi.mocked(listServers).mockResolvedValue([sampleServer]);
		vi.mocked(testServer).mockResolvedValue({
			reachable: true,
			reason: 'connected',
			latencyMs: 18
		});
		render(ServersList);

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Test' })).toBeTruthy();
		});

		fireEvent.click(screen.getByRole('button', { name: 'Test' }));

		await waitFor(() => {
			expect(vi.mocked(testServer)).toHaveBeenCalledWith(42);
		});
	});

	it('hides bulk checkboxes for viewers and supports bulk select & actions for operators/admins', async () => {
		const s2: ServerResponse = { ...sampleServer, id: 43, name: 'web-prod-02', hostname: '10.0.0.2' };
		vi.mocked(listServers).mockResolvedValue([sampleServer, s2]);

		// Viewer -> no checkboxes or bulk bar
		mockUser = { ...defaultMockUser, role: 'viewer', permissions: ['servers.read'] };
		const viewerView = render(ServersList);
		await waitFor(() => expect(screen.getByText('web-prod-01')).toBeTruthy());
		expect(screen.queryByTestId('servers-select-all')).toBeNull();
		expect(screen.queryByTestId('servers-bulk-bar')).toBeNull();
		viewerView.unmount();

		// Admin -> single select sets indeterminate, select all selects both, Hide from Fleet triggers bulk API
		mockUser = { ...defaultMockUser };
		render(ServersList);
		await waitFor(() => expect(screen.getByText('web-prod-02')).toBeTruthy());

		const selectAll = screen.getByTestId('servers-select-all') as HTMLInputElement;
		const cb1 = screen.getByTestId('server-select-42') as HTMLInputElement;
		await fireEvent.click(cb1);
		expect(selectAll.indeterminate).toBe(true);
		expect(screen.getByTestId('servers-bulk-bar')).toHaveTextContent('1 selected');

		await fireEvent.click(selectAll);
		expect(selectAll.checked).toBe(true);
		expect(screen.getByTestId('servers-bulk-bar')).toHaveTextContent('2 selected');

		vi.mocked(bulkSetFleetVisibility).mockResolvedValueOnce({ affected: 2, serverIds: [42, 43] });
		await fireEvent.click(screen.getByRole('button', { name: 'Hide from Fleet' }));
		await waitFor(() =>
			expect(vi.mocked(bulkSetFleetVisibility)).toHaveBeenCalledWith([42, 43], true)
		);
		await waitFor(() => expect(screen.queryByTestId('servers-bulk-bar')).toBeNull());

		// Also verify Snooze & Delete modals open and submit
		await fireEvent.click(screen.getByTestId('server-select-42'));
		await fireEvent.click(screen.getByRole('button', { name: 'Snooze alerts' }));
		await fireEvent.click(screen.getByTestId('snooze-submit-button'));
		await waitFor(() => expect(vi.mocked(bulkSnoozeServers)).toHaveBeenCalled());

		await fireEvent.click(screen.getByTestId('server-select-42'));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
		expect(screen.getByTestId('bulk-delete-modal')).toHaveTextContent('web-prod-01');
		await fireEvent.click(screen.getByRole('button', { name: 'Delete servers' }));
		await waitFor(() => expect(vi.mocked(bulkDeleteServers)).toHaveBeenCalled());
		expect(bulkAssignGroup).toBeDefined();
		expect(bulkUpdateTags).toBeDefined();
	});
});

describe('register server page', () => {
	it('submits registration without credentials (unset status allowed)', async () => {
		vi.mocked(createServer).mockResolvedValue({
			...sampleServer,
			credentialStatus: 'unset'
		});

		render(RegisterServer);

		fireEvent.input(screen.getByLabelText(/Server Name/), { target: { value: 'app-01' } });
		fireEvent.input(screen.getByLabelText(/Hostname or IP/), { target: { value: 'app-01.internal' } });
		fireEvent.input(screen.getByLabelText(/SSH Username/), { target: { value: 'deploy' } });

		fireEvent.click(screen.getByRole('button', { name: 'Register Server' }));

		await waitFor(() => {
			expect(vi.mocked(createServer)).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'app-01',
					hostname: 'app-01.internal',
					username: 'deploy',
					authMethod: 'ssh_key'
				})
			);
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/servers/42');
		});
	});

	it('validates required fields before submitting', async () => {
		render(RegisterServer);

		fireEvent.click(screen.getByRole('button', { name: 'Register Server' }));

		await waitFor(() => {
			expect(screen.getByText('Server name is required.')).toBeTruthy();
			expect(screen.getByText('Hostname or IP address is required.')).toBeTruthy();
			expect(screen.getByText('Username is required.')).toBeTruthy();
			expect(vi.mocked(createServer)).not.toHaveBeenCalled();
		});
	});

	it('allows selecting SSH Key Vault (vault_key) and submits credential.sshKeyId', async () => {
		vi.mocked(createServer).mockResolvedValue({
			...sampleServer,
			authMethod: 'vault_key',
			sshKeyId: 7,
			sshKeyName: 'prod-vault-ed25519',
			sshKeyFingerprint: 'SHA256:VaultKeyFp1234567890'
		});

		render(RegisterServer);

		fireEvent.input(screen.getByLabelText(/Server Name/), { target: { value: 'vault-app-01' } });
		fireEvent.input(screen.getByLabelText(/Hostname or IP/), { target: { value: '10.0.0.55' } });
		fireEvent.input(screen.getByLabelText(/SSH Username/), { target: { value: 'deploy' } });

		await fireEvent.click(screen.getByLabelText(/Authentication Method/));
		await fireEvent.click(screen.getByRole('option', { name: 'SSH Key Vault' }));

		await waitFor(() => {
			expect(vi.mocked(listSSHKeys)).toHaveBeenCalled();
			expect(screen.getByLabelText(/Vault SSH Key/)).toBeTruthy();
		});

		await fireEvent.click(screen.getByLabelText(/Vault SSH Key/));
		await fireEvent.click(screen.getByRole('option', { name: /prod-vault-ed25519/ }));

		fireEvent.click(screen.getByRole('button', { name: 'Register Server' }));

		await waitFor(() => {
			expect(vi.mocked(createServer)).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'vault-app-01',
					hostname: '10.0.0.55',
					username: 'deploy',
					authMethod: 'vault_key',
					credential: { sshKeyId: 7 }
				})
			);
		});
	});
});

describe('server detail page', () => {
	it('renders server details, system info, and capabilities', async () => {
		vi.mocked(getServer).mockResolvedValue(sampleServer);
		vi.mocked(getServerCapabilities).mockResolvedValue(sampleCaps);

		render(ServerDetail);

		await waitFor(() => {
			expect(screen.getByRole('heading', { name: 'web-prod-01' })).toBeTruthy();
		});
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		await waitFor(() => {
			expect(screen.getByText('Debian 13')).toBeTruthy();
			expect(screen.getByText('systemctl')).toBeTruthy();
			expect(screen.getByText('Docker version 27.1.1')).toBeTruthy();
		});
	});

	it('executes host key scan and trust flow', async () => {
		vi.mocked(getServer).mockResolvedValue({
			...sampleServer,
			hostKeyStatus: 'untrusted'
		});
		vi.mocked(scanHostKey).mockResolvedValue({
			algorithm: 'ssh-ed25519',
			sha256Fingerprint: 'SHA256:wirefingerprint123'
		});
		vi.mocked(trustHostKey).mockResolvedValue(sampleServer);

		render(ServerDetail);
		await fireEvent.click(screen.getByTestId('server-tab-access'));

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Scan Host Key' })).toBeTruthy();
		});

		fireEvent.click(screen.getByRole('button', { name: 'Scan Host Key' }));

		await waitFor(() => {
			expect(screen.getByText('SHA256:wirefingerprint123')).toBeTruthy();
			expect(screen.getByRole('button', { name: 'Approve & Trust This Key' })).toBeTruthy();
		});

		fireEvent.click(screen.getByRole('button', { name: 'Approve & Trust This Key' }));

		await waitFor(() => {
			expect(vi.mocked(trustHostKey)).toHaveBeenCalledWith(42, 'SHA256:wirefingerprint123');
		});
	});

	it('allows revoking host key trust', async () => {
		vi.mocked(getServer).mockResolvedValue(sampleServer);
		vi.mocked(revokeHostKey).mockResolvedValue({
			...sampleServer,
			hostKeyStatus: 'untrusted'
		});

		render(ServerDetail);
		await fireEvent.click(screen.getByTestId('server-tab-access'));

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Revoke Trust' })).toBeTruthy();
		});

		fireEvent.click(screen.getByRole('button', { name: 'Revoke Trust' }));

		await waitFor(() => {
			expect(vi.mocked(revokeHostKey)).toHaveBeenCalledWith(42);
		});
	});

	it('deletes server after confirmation', async () => {
		vi.mocked(getServer).mockResolvedValue(sampleServer);
		vi.mocked(deleteServer).mockResolvedValue(undefined);

		render(ServerDetail);

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Delete' })).toBeTruthy();
		});

		fireEvent.click(screen.getByRole('button', { name: 'Delete' }));

		await waitFor(() => {
			expect(screen.getByRole('button', { name: 'Delete Server' })).toBeTruthy();
		});

		fireEvent.click(screen.getByRole('button', { name: 'Delete Server' }));

		await waitFor(() => {
			expect(vi.mocked(deleteServer)).toHaveBeenCalledWith(42);
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/servers');
		});
	});

	it('renders vault_key metadata and allows replacing the attached vault key', async () => {
		const secondVaultKey: SSHKey = {
			...sampleVaultKey,
			id: 8,
			name: 'backup-vault-ed25519',
			fingerprintSha256: 'SHA256:BackupVaultFp987654321'
		};
		vi.mocked(listSSHKeys).mockResolvedValue([sampleVaultKey, secondVaultKey]);
		vi.mocked(getServer).mockResolvedValue({
			...sampleServer,
			authMethod: 'vault_key',
			sshKeyId: 7,
			sshKeyName: 'prod-vault-ed25519',
			sshKeyFingerprint: 'SHA256:VaultKeyFp1234567890'
		});
		vi.mocked(updateServer).mockResolvedValue({
			...sampleServer,
			authMethod: 'vault_key',
			sshKeyId: 8,
			sshKeyName: 'backup-vault-ed25519',
			sshKeyFingerprint: 'SHA256:BackupVaultFp987654321'
		});

		render(ServerDetail);
		await fireEvent.click(screen.getByTestId('server-tab-access'));

		await waitFor(() => {
			expect(screen.getByText('Method: SSH Key Vault')).toBeTruthy();
			expect(screen.getByTestId('server-vault-key-info')).toHaveTextContent('prod-vault-ed25519');
			expect(screen.getByTestId('server-vault-key-info')).toHaveTextContent('SHA256:VaultKeyFp1234567890');
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Replace Credentials' }));

		await waitFor(() => {
			expect(vi.mocked(listSSHKeys)).toHaveBeenCalled();
			expect(screen.getByRole('combobox', { name: 'Vault SSH Key' })).toBeTruthy();
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Vault SSH Key' }));
		await fireEvent.click(screen.getByRole('option', { name: /backup-vault-ed25519/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save Credential' }));

		await waitFor(() => {
			expect(vi.mocked(updateServer)).toHaveBeenCalledWith(42, {
				credential: { sshKeyId: 8 }
			});
		});
	});
});

describe('edit server page', () => {
	it('loads server and requires credential when changing auth method', async () => {
		vi.mocked(getServer).mockResolvedValue(sampleServer);

		render(EditServer);

		await waitFor(() => {
			expect(screen.getByDisplayValue('web-prod-01')).toBeTruthy();
		});

		// Change auth method to password
		await fireEvent.click(screen.getByLabelText(/Authentication Method/));
		await fireEvent.click(screen.getByRole('option', { name: 'Password' }));

		fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));

		await waitFor(() => {
			expect(
				screen.getByText('Changing authentication method to password requires entering a password.')
			).toBeTruthy();
			expect(vi.mocked(updateServer)).not.toHaveBeenCalled();
		});
	});

	it('requires selecting a vault key when switching to vault_key and submits sshKeyId', async () => {
		vi.mocked(getServer).mockResolvedValue(sampleServer);
		vi.mocked(updateServer).mockResolvedValue({
			...sampleServer,
			authMethod: 'vault_key',
			sshKeyId: 7
		});

		render(EditServer);

		await waitFor(() => {
			expect(screen.getByDisplayValue('web-prod-01')).toBeTruthy();
		});

		await fireEvent.click(screen.getByLabelText(/Authentication Method/));
		await fireEvent.click(screen.getByRole('option', { name: 'SSH Key Vault' }));

		await waitFor(() => {
			expect(vi.mocked(listSSHKeys)).toHaveBeenCalled();
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
		await waitFor(() => {
			expect(
				screen.getByText(
					'Changing authentication method to SSH Key Vault requires selecting a vault key.'
				)
			).toBeTruthy();
			expect(vi.mocked(updateServer)).not.toHaveBeenCalled();
		});

		await fireEvent.click(screen.getByLabelText(/Vault SSH Key/));
		await fireEvent.click(screen.getByRole('option', { name: /prod-vault-ed25519/ }));
		await fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));

		await waitFor(() => {
			expect(vi.mocked(updateServer)).toHaveBeenCalledWith(42, {
				name: undefined,
				hostname: undefined,
				port: undefined,
				username: undefined,
				authMethod: 'vault_key',
				jumpHostId: undefined,
				credential: { sshKeyId: 7 }
			});
			expect(vi.mocked(goto)).toHaveBeenCalledWith('/servers/42');
		});
	});

	it('renders Jump Host selector (1-hop filtered), via badge on list/detail, and disables jump host on bastion edit', async () => {
		const bastion: ServerResponse = {
			...sampleServer,
			id: 10,
			name: 'bastion-01',
			hostname: 'bastion.example.com',
			jumpHostId: null,
			jumpHostName: null
		};
		const chainedTarget: ServerResponse = {
			...sampleServer,
			id: 42,
			name: 'priv-db-01',
			hostname: '10.0.1.50',
			jumpHostId: 10,
			jumpHostName: 'bastion-01'
		};

		vi.mocked(listServers).mockResolvedValue([bastion, chainedTarget]);
		vi.mocked(createServer).mockResolvedValue(chainedTarget);

		const newView = render(RegisterServer);
		await waitFor(() => {
			expect(vi.mocked(listServers)).toHaveBeenCalled();
		});

		await fireEvent.click(screen.getByLabelText(/Jump Host/));
		expect(screen.getByRole('option', { name: /bastion-01/ })).toBeTruthy();
		// Non-direct server (priv-db-01) is now allowed as a jump host candidate in multi-hop chains.
		expect(screen.getByRole('option', { name: /priv-db-01/ })).toBeTruthy();
		await fireEvent.click(screen.getByRole('option', { name: /bastion-01/ }));

		await fireEvent.input(screen.getByLabelText(/Server Name/), { target: { value: 'priv-app-01' } });
		await fireEvent.input(screen.getByLabelText(/Hostname or IP/), { target: { value: '10.0.1.60' } });
		await fireEvent.input(screen.getByLabelText(/SSH Username/), { target: { value: 'ubuntu' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Register Server' }));

		await waitFor(() => {
			expect(vi.mocked(createServer)).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'priv-app-01',
					jumpHostId: 10
				})
			);
		});
		newView.unmount();

		// List page displays `via bastion-01` badge
		const listView = render(ServersList);
		await waitFor(() => {
			expect(screen.getByTestId('server-jump-host-badge-42')).toHaveTextContent('via bastion-01');
		});
		listView.unmount();

		// Detail page displays `via bastion-01` link
		vi.mocked(getServer).mockResolvedValue(chainedTarget);
		const detailView = render(ServerDetail);
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		await waitFor(() => {
			expect(screen.getByTestId('server-jump-host-link')).toHaveTextContent('via bastion-01');
		});
		detailView.unmount();

		// Edit page for bastion no longer locks the Jump Host editor in multi-hop mode.
		mockParams.id = '10';
		vi.mocked(getServer).mockResolvedValue(bastion);
		render(EditServer);
		await waitFor(() => {
			expect(screen.getByTestId('jump-host-chain-editor')).toBeTruthy();
		});
		expect(screen.queryByText(/used as a jump host by other servers/i)).toBeNull();
	});

	it('filters by status and toggles between List and Grid views with localStorage persistence', async () => {
		window.localStorage.removeItem('suar:servers:view-mode');
		vi.mocked(listServers).mockResolvedValue([
			sampleServer,
			{
				...sampleServer,
				id: 43,
				name: 'db-standby-02',
				hostname: '10.0.0.22',
				status: 'unreachable'
			}
		]);

		render(ServersList);
		await waitFor(() => expect(screen.getByText('web-prod-01')).toBeTruthy());
		expect(screen.getByText('db-standby-02')).toBeTruthy();
		expect(screen.queryByTestId('servers-grid')).toBeNull();

		// Switch to Grid view and verify localStorage persistence
		const gridBtn = screen.getByRole('button', { name: 'Grid view' });
		await fireEvent.click(gridBtn);
		expect(screen.getByTestId('servers-grid')).toBeTruthy();
		expect(window.localStorage.getItem('suar:servers:view-mode')).toBe('grid');

		// Filter by Status = Reachable
		const statusSelect = screen.getByRole('combobox', { name: 'Status' });
		await fireEvent.click(statusSelect);
		await fireEvent.click(screen.getByRole('option', { name: 'Reachable' }));
		expect(screen.getByText('web-prod-01')).toBeTruthy();
		expect(screen.queryByText('db-standby-02')).toBeNull();

		// Switch back to List view
		await fireEvent.click(screen.getByRole('button', { name: 'List view' }));
		expect(screen.queryByTestId('servers-grid')).toBeNull();
		expect(window.localStorage.getItem('suar:servers:view-mode')).toBe('list');
	});

	it('keeps bulk delete modal open and shows 409 jump_host_in_use message', async () => {
		const msg = 'Cannot delete web-prod-01 (10.0.0.10) because it is still used as a jump host by: db-01.';
		vi.mocked(listServers).mockResolvedValue([sampleServer]);
		vi.mocked(bulkDeleteServers).mockRejectedValueOnce(new ApiError(409, 'jump_host_in_use', msg));

		render(ServersList);
		await waitFor(() => expect(screen.getByText('web-prod-01')).toBeTruthy());

		await fireEvent.click(screen.getByRole('checkbox', { name: /select web-prod-01/i }));
		await fireEvent.click(screen.getByRole('button', { name: /^Delete$/i }));
		await waitFor(() => expect(screen.getByTestId('bulk-delete-modal')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: /Delete servers/i }));
		await waitFor(() => {
			expect(screen.getByTestId('bulk-delete-error').textContent).toContain(msg);
		});
		expect(screen.getByTestId('bulk-delete-modal')).toBeTruthy();
	});

	it('keeps single delete modal open and shows 409 jump_host_in_use message', async () => {
		const msg = 'Cannot delete web-prod-01 (10.0.0.10) because it is still used as a jump host by: db-01.';
		mockParams.id = '42';
		vi.mocked(getServer).mockResolvedValue(sampleServer);
		vi.mocked(getServerCapabilities).mockResolvedValue([]);
		vi.mocked(deleteServer).mockRejectedValueOnce(new ApiError(409, 'jump_host_in_use', msg));

		render(ServerDetail);
		await waitFor(() => expect(screen.getByRole('heading', { name: 'web-prod-01' })).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: /^Delete$/i }));
		await waitFor(() => expect(screen.getByRole('dialog')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: /Delete Server/i }));
		await waitFor(() => {
			expect(screen.getByTestId('delete-server-error').textContent).toContain(msg);
		});
		expect(screen.getByRole('dialog')).toBeTruthy();
		expect(goto).not.toHaveBeenCalledWith('/servers');
	});

	it('renders quiet Fleet network badges only for drift and inactive firewall', async () => {
		const sHealthy: ServerResponse = { ...sampleServer, id: 101, name: 'healthy-srv', hostname: '10.0.1.1' };
		const sDrift: ServerResponse = { ...sampleServer, id: 102, name: 'drift-srv', hostname: '10.0.1.2' };
		const sFwOff: ServerResponse = { ...sampleServer, id: 103, name: 'fwoff-srv', hostname: '10.0.1.3' };
		const sUnsup: ServerResponse = { ...sampleServer, id: 104, name: 'vps-srv', hostname: '10.0.1.4' };

		vi.mocked(listServers).mockResolvedValue([sHealthy, sDrift, sFwOff, sUnsup]);
		vi.mocked(getNetworkSummary).mockResolvedValueOnce({
			counts: {
				total: 4,
				healthy: 1,
				drift: 1,
				firewallInactive: 1,
				permissionDenied: 0,
				unsupported: 1,
				error: 0,
				unknown: 0
			},
			items: [
				{ serverId: 101, overallStatus: 'healthy', firewallBackend: 'ufw', firewallStatus: 'active', wildcardPortCount: 1, publicPortCount: 0, driftPortCount: 0, sensitiveExposedCount: 0, errorSummary: '', collectedAt: '2026-12-25T10:00:00Z' },
				{ serverId: 102, overallStatus: 'drift', firewallBackend: 'ufw', firewallStatus: 'active', wildcardPortCount: 2, publicPortCount: 0, driftPortCount: 2, sensitiveExposedCount: 1, errorSummary: '', collectedAt: '2026-12-25T10:00:00Z' },
				{ serverId: 103, overallStatus: 'firewall_inactive', firewallBackend: 'ufw', firewallStatus: 'inactive', wildcardPortCount: 1, publicPortCount: 0, driftPortCount: 0, sensitiveExposedCount: 0, errorSummary: '', collectedAt: '2026-12-25T10:00:00Z' },
				{ serverId: 104, overallStatus: 'unsupported', firewallBackend: 'none', firewallStatus: 'unsupported', wildcardPortCount: 1, publicPortCount: 0, driftPortCount: 0, sensitiveExposedCount: 0, errorSummary: '', collectedAt: '2026-12-25T10:00:00Z' }
			]
		});

		render(ServersList);
		await waitFor(() => expect(screen.getByText('drift-srv')).toBeTruthy());

		expect(screen.getByTestId('server-network-drift-badge-102')).toHaveTextContent('Port drift (2)');
		expect(screen.getByTestId('server-network-fw-badge-103')).toHaveTextContent('Firewall off');
		expect(screen.queryByTestId('server-network-drift-badge-101')).toBeNull();
		expect(screen.queryByTestId('server-network-fw-badge-101')).toBeNull();
		expect(screen.queryByTestId('server-network-drift-badge-104')).toBeNull();
		expect(screen.queryByTestId('server-network-fw-badge-104')).toBeNull();
	});

	it('hides Scan Host Key button for viewer role without servers.connect permission', async () => {
		mockUser = { ...defaultMockUser, role: 'viewer', permissions: ['servers.read'] };
		vi.mocked(getServer).mockResolvedValue({ ...sampleServer, hostKeyStatus: 'untrusted' });
		vi.mocked(getServerCapabilities).mockResolvedValue([]);

		render(ServerDetail);
		await waitFor(() => expect(screen.getByRole('heading', { name: 'web-prod-01' })).toBeTruthy());
		await fireEvent.click(screen.getByTestId('server-tab-access'));
		expect(screen.queryByRole('button', { name: 'Scan Host Key' })).toBeNull();
	});

	it('paginates fleet overview metadata beyond 100 servers so server #105 gets group badges', async () => {
		const srv105: ServerResponse = { ...sampleServer, id: 105, name: 'node-105', hostname: '10.0.1.105' };
		vi.mocked(listServers).mockResolvedValue([srv105]);
		vi.mocked(listGroups).mockResolvedValue([{ id: 9, name: 'edge-fleet', description: '', createdAt: '', updatedAt: '' }]);
		vi.mocked(getFleetOverview)
			.mockResolvedValueOnce({
				servers: [],
				summary: { total: 120, online: 120, degraded: 0, offline: 0, unknown: 0 },
				pagination: { page: 1, pageSize: 100, total: 120, totalPages: 2 },
				filters: { q: '', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc', page: 1, pageSize: 100 }
			} as never)
			.mockResolvedValueOnce({
				servers: [{ id: 105, groups: [{ id: 9, name: 'edge-fleet' }], tags: [] }],
				summary: { total: 120, online: 120, degraded: 0, offline: 0, unknown: 0 },
				pagination: { page: 2, pageSize: 100, total: 120, totalPages: 2 },
				filters: { q: '', groupId: null, tagId: null, health: 'all', freshness: 'all', sort: 'name', dir: 'asc', page: 2, pageSize: 100 }
			} as never);

		render(ServersList);
		await waitFor(() => expect(screen.getByText('node-105')).toBeTruthy());
		await waitFor(() => {
			expect(vi.mocked(getFleetOverview)).toHaveBeenCalledWith(
				{ page: 2, pageSize: 100 },
				undefined,
				expect.objectContaining({ signal: expect.any(AbortSignal) })
			);
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Grid view' }));
		await waitFor(() => {
			expect(screen.getAllByText('edge-fleet').length).toBeGreaterThanOrEqual(1);
		});
	});

	it('submits JIT policy toggles on edit server and handles 409 solo_admin_lockout gracefully', async () => {
		vi.mocked(getServer).mockResolvedValue({
			...sampleServer,
			jit_approval_required: false,
			jit_max_duration_minutes: 60,
			jit_enforce_for_admins: false
		});
		vi.mocked(updateServer).mockRejectedValueOnce(
			new ApiError(409, 'solo_admin_lockout', 'cannot enforce JIT approvals for admins')
		);

		render(EditServer);
		await waitFor(() => expect(screen.getByDisplayValue('web-prod-01')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('server-jit-required-toggle'));
		await fireEvent.click(screen.getByTestId('server-jit-enforce-admins-toggle'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));

		await waitFor(() => {
			expect(vi.mocked(updateServer)).toHaveBeenCalledWith(
				42,
				expect.objectContaining({
					jit_approval_required: true,
					jit_enforce_for_admins: true
				})
			);
			expect(screen.getByRole('alert')).toHaveTextContent('at least 2 active administrators');
		});
	});

	it('hides JIT policy controls for operators on create & edit and hides Bulk Snooze without alerts.manage', async () => {
		mockUser = {
			...defaultMockUser,
			role: 'operator',
			permissions: [
				'servers.read',
				'servers.create',
				'servers.update',
				'servers.connect',
				'servers.organize',
				'ssh_keys.read'
			]
		};
		vi.mocked(getServer).mockResolvedValue({
			...sampleServer,
			jit_approval_required: true,
			jit_max_duration_minutes: 30,
			jit_enforce_for_admins: false
		});
		vi.mocked(updateServer).mockResolvedValueOnce(sampleServer);

		const editView = render(EditServer);
		await waitFor(() => expect(screen.getByDisplayValue('web-prod-01')).toBeTruthy());
		expect(screen.queryByTestId('server-jit-policy-section')).toBeNull();

		await fireEvent.input(screen.getByDisplayValue('web-prod-01'), {
			target: { value: 'web-prod-renamed' }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
		await waitFor(() => expect(vi.mocked(updateServer)).toHaveBeenCalledTimes(1));
		const patchPayload = vi.mocked(updateServer).mock.calls[0]?.[1];
		expect(patchPayload).not.toHaveProperty('jit_approval_required');
		expect(patchPayload).not.toHaveProperty('jit_max_duration_minutes');
		expect(patchPayload).not.toHaveProperty('jit_enforce_for_admins');
		editView.unmount();

		const newView = render(RegisterServer);
		await waitFor(() => expect(screen.getByLabelText(/Server Name/i)).toBeTruthy());
		expect(screen.queryByTestId('server-jit-policy-section')).toBeNull();
		newView.unmount();

		vi.mocked(listServers).mockResolvedValue([sampleServer]);
		render(ServersList);
		await waitFor(() => expect(screen.getByText('web-prod-01')).toBeTruthy());
		await fireEvent.click(screen.getByTestId('server-select-42'));
		expect(screen.getByRole('button', { name: 'Assign Group' })).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Manage Tags' })).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'Snooze alerts' })).toBeNull();
	});

	it('reloads edit server form reactively when params.id changes and blocks viewer before fetching', async () => {
		mockUser = { ...defaultMockUser, role: 'viewer', permissions: ['servers.read'] };
		const deniedEdit = render(EditServer);
		expect(screen.getByTestId('server-edit-access-denied')).toBeTruthy();
		expect(vi.mocked(getServer)).not.toHaveBeenCalled();
		deniedEdit.unmount();

		const deniedCreate = render(RegisterServer);
		expect(screen.getByTestId('server-create-access-denied')).toBeTruthy();
		expect(vi.mocked(listServers)).not.toHaveBeenCalled();
		deniedCreate.unmount();

		mockUser = { ...defaultMockUser };
		mockParams.id = '42';
		const server99: ServerResponse = {
			...sampleServer,
			id: 99,
			name: 'db-prod-99',
			hostname: '10.0.0.99'
		};
		vi.mocked(getServer).mockImplementation(async (id) =>
			id === 99 ? server99 : sampleServer
		);

		render(EditServer);
		await waitFor(() => expect(screen.getByDisplayValue('web-prod-01')).toBeTruthy());
		expect(vi.mocked(getServer)).toHaveBeenCalledWith(
			42,
			expect.anything(),
			expect.objectContaining({ signal: expect.any(AbortSignal) })
		);

		mockParams.id = '99';
		await waitFor(() => expect(screen.getByDisplayValue('db-prod-99')).toBeTruthy());
		expect(vi.mocked(getServer)).toHaveBeenCalledWith(
			99,
			expect.anything(),
			expect.objectContaining({ signal: expect.any(AbortSignal) })
		);
	});
});
