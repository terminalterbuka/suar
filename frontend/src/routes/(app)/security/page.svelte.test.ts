import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	deleteKnownSSHKey,
	getFleetAuthorizedKeys,
	getFleetSecurityPosture,
	getServerSecurity,
	upsertKnownSSHKey,
	type FleetAuthorizedKeysResponse,
	type FleetSecurityPostureResponse
} from '$lib/api/security';
import SecurityPage from './+page.svelte';

const mockUserState = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin' as 'admin' | 'operator' | 'viewer',
		accessScope: 'all' as 'all' | 'restricted',
		permissions: ['servers.read', 'servers.connect', 'servers.update']
	}
}));

vi.mock('$app/state', () => ({
	page: {
		url: new URL('https://suar.local/security'),
		get data() {
			return { user: mockUserState.user };
		}
	}
}));

vi.mock('$lib/api/security', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/security')>();
	return {
		...actual,
		getFleetSecurityPosture: vi.fn(),
		getServerSecurity: vi.fn(),
		getFleetAuthorizedKeys: vi.fn(),
		upsertKnownSSHKey: vi.fn(),
		deleteKnownSSHKey: vi.fn()
	};
});

const sampleFleetPosture: FleetSecurityPostureResponse = {
	summary: {
		total_servers: 3,
		audited_servers: 3,
		average_score: 71.3,
		grade_distribution: { A: 1, B: 1, C: 0, D: 0, F: 1 },
		servers_with_open_critical: 1,
		servers_with_open_high: 2,
		total_security_updates_pending: 15,
		servers_reboot_required: 2,
		servers_with_security_drift: 1,
		servers_with_persistence_drift: 1,
		unclassified_authorized_keys: 2,
		revoked_keys_present: 1
	},
	servers: [
		{
			server_id: 10,
			server_name: 'db-01',
			hostname: '10.0.0.10',
			os: 'AlmaLinux 9.4',
			security_grade: 'F',
			security_score: 35,
			raw_score: 35,
			security_open_critical: 1,
			security_open_high: 2,
			security_restricted_checks: 2,
			security_updates_pending: 12,
			reboot_required: true,
			reboot_required_since: new Date(Date.now() - 10 * 86_400_000).toISOString(),
			security_audited_at: '2026-12-31T08:00:00Z',
			security_drift_detected: true,
			security_persistence_drift: false,
			authorized_keys_count: 3
		},
		{
			server_id: 20,
			server_name: 'web-01',
			hostname: '10.0.0.20',
			os: 'Debian 12',
			security_grade: 'A',
			security_score: 98,
			raw_score: 98,
			security_open_critical: 0,
			security_open_high: 0,
			security_restricted_checks: 0,
			security_updates_pending: 0,
			reboot_required: false,
			reboot_required_since: null,
			security_audited_at: '2026-12-31T08:05:00Z',
			security_drift_detected: false,
			security_persistence_drift: false,
			authorized_keys_count: 1
		},
		{
			server_id: 30,
			server_name: 'edge-01',
			hostname: '10.0.0.30',
			os: 'Ubuntu 24.04',
			security_grade: 'B',
			security_score: 81,
			raw_score: 60,
			security_open_critical: 0,
			security_open_high: 1,
			security_restricted_checks: 1,
			security_updates_pending: 3,
			reboot_required: true,
			reboot_required_since: new Date(Date.now() - 2 * 86_400_000).toISOString(),
			security_audited_at: '2026-12-31T08:10:00Z',
			security_drift_detected: false,
			security_persistence_drift: true,
			authorized_keys_count: 4
		}
	]
};

const sampleAuthorizedKeys: FleetAuthorizedKeysResponse = {
	summary: {
		total_unique_keys: 2,
		unclassified_count: 1,
		revoked_count: 1,
		root_access_count: 1,
		weak_count: 1
	},
	keys: [
		{
			fingerprint_sha256: 'SHA256:unclassified/key+1234567890',
			status: 'unclassified',
			key_type: 'ssh-rsa',
			key_bits: 1024,
			is_weak: true,
			server_count: 2,
			has_root_access: true,
			locations: [
				{
					server_id: 10,
					server_name: 'db-01',
					os_user: 'root',
					source_path: '/root/.ssh/authorized_keys',
					comment: 'legacy-ops@host',
					first_seen_at: '2026-12-20T00:00:00Z',
					last_seen_at: '2026-12-31T08:00:00Z'
				}
			]
		},
		{
			fingerprint_sha256: 'SHA256:revoked/key+abcdef123456',
			status: 'revoked',
			label: 'Old Contractor',
			owner: 'Ex-Vendor',
			notes: 'Contract ended',
			key_type: 'ssh-ed25519',
			key_bits: 256,
			is_weak: false,
			server_count: 1,
			has_root_access: false,
			locations: [
				{
					server_id: 30,
					server_name: 'edge-01',
					os_user: 'deploy',
					source_path: '/home/deploy/.ssh/authorized_keys',
					comment: 'vendor@laptop',
					first_seen_at: '2026-12-10T00:00:00Z',
					last_seen_at: '2026-12-31T08:10:00Z'
				}
			]
		}
	]
};

describe('/security page', () => {
	afterEach(() => {
		vi.clearAllMocks();
		mockUserState.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			accessScope: 'all',
			permissions: ['servers.read', 'servers.connect', 'servers.update']
		};
	});

	it('renders 4 KPI cards, Hardening Posture tab with Drift/Needs Attention filters, Patch Exposure tab, and Persistence Watch tab', async () => {
		vi.mocked(getFleetSecurityPosture).mockResolvedValue(sampleFleetPosture);
		vi.mocked(getServerSecurity).mockResolvedValue({
			server_id: 10,
			audited: false,
			snapshot: null,
			waivers: []
		});

		render(SecurityPage);

		// 4 KPI cards
		expect(await screen.findByTestId('kpi-fleet-posture')).toHaveTextContent('71');
		expect(screen.getByTestId('kpi-fleet-posture')).toHaveTextContent('3 / 3 audited');
		expect(screen.getByTestId('kpi-open-findings')).toHaveTextContent('1 posture drift');
		expect(screen.getByTestId('kpi-open-findings')).toHaveTextContent('1 persistence drift');
		expect(screen.getByTestId('kpi-security-patches')).toHaveTextContent('15');
		expect(screen.getByTestId('kpi-security-patches')).toHaveTextContent('2 servers pending reboot');
		expect(screen.getByTestId('kpi-authorized-keys')).toHaveTextContent('2');
		expect(screen.getByTestId('kpi-revoked-keys-warning')).toHaveTextContent('1 revoked key present');

		// Tab 1: Hardening Posture shows drift pills, restricted badge, and raw score hint
		expect(screen.getByTestId('drift-pill-10')).toHaveTextContent('Drift');
		expect(screen.getByTestId('persistence-pill-30')).toHaveTextContent('Persistence');
		expect(screen.getByTestId('hardening-row-10')).toHaveTextContent('2 restricted');
		expect(screen.getByTestId('hardening-row-30')).toHaveTextContent('raw 60');

		// Drift filter narrows to db-01 (posture drift) and edge-01 (persistence drift)
		await fireEvent.click(screen.getByTestId('filter-drift'));
		expect(screen.getByTestId('hardening-row-10')).toBeTruthy();
		expect(screen.getByTestId('hardening-row-30')).toBeTruthy();
		expect(screen.queryByTestId('hardening-row-20')).toBeNull();
		await fireEvent.click(screen.getByTestId('filter-drift'));

		// Needs Attention filter narrows to db-01 only
		await fireEvent.click(screen.getByTestId('filter-needs-attention'));
		expect(screen.getByTestId('hardening-row-10')).toBeTruthy();
		expect(screen.queryByTestId('hardening-row-20')).toBeNull();
		expect(screen.queryByTestId('hardening-row-30')).toBeNull();

		// Tab 2: Patch & Reboot Exposure sorts oldest reboot first (db-01 10d -> edge-01 2d -> web-01)
		await fireEvent.click(screen.getByTestId('security-tab-patches'));
		const patchCard = await screen.findByTestId('security-patches-table-card');
		const patchRows = within(patchCard).getAllByTestId(/^patch-row-/);
		expect(patchRows.map((r) => r.getAttribute('data-testid'))).toEqual([
			'patch-row-10',
			'patch-row-30',
			'patch-row-20'
		]);
		expect(patchRows[0]).toHaveTextContent('Reboot required · 10d');
		expect(patchRows[2]).toHaveTextContent('Up to date');

		// Tab 4: Persistence Watch sorts persistence drift first (edge-01), then posture drift (db-01), then clean (web-01)
		await fireEvent.click(screen.getByTestId('security-tab-persistence'));
		const persCard = await screen.findByTestId('security-persistence-table-card');
		const persRows = within(persCard).getAllByTestId(/^persistence-row-/);
		expect(persRows.map((r) => r.getAttribute('data-testid'))).toEqual([
			'persistence-row-30',
			'persistence-row-10',
			'persistence-row-20'
		]);
		expect(persRows[0]).toHaveTextContent('Changed');
		expect(persRows[2]).toHaveTextContent('Baseline clean');

		// Inspect opens ServerSecurityModal
		await fireEvent.click(screen.getByTestId('inspect-persistence-30'));
		expect(await screen.findByTestId('server-security-modal')).toBeTruthy();
	});

	it('renders Tab 3 Authorized Keys map, expands Locations, filters, and classifies/unclassifies via KnownSSHKeyModal', async () => {
		vi.mocked(getFleetSecurityPosture).mockResolvedValue(sampleFleetPosture);
		vi.mocked(getFleetAuthorizedKeys).mockResolvedValue(sampleAuthorizedKeys);
		vi.mocked(upsertKnownSSHKey).mockResolvedValue({
			key: {
				fingerprint_sha256: 'SHA256:unclassified/key+1234567890',
				label: 'Legacy Root Key',
				owner: 'Ops',
				status: 'revoked',
				notes: 'Rotate immediately',
				updated_at: '2026-12-31T09:00:00Z'
			},
			affected_server_ids: [10]
		});
		vi.mocked(deleteKnownSSHKey).mockResolvedValue({
			fingerprint_sha256: 'SHA256:revoked/key+abcdef123456',
			deleted: true,
			affected_server_ids: [30]
		});

		render(SecurityPage);
		await screen.findByTestId('kpi-fleet-posture');

		await fireEvent.click(screen.getByTestId('security-tab-keys'));
		expect(await screen.findByTestId('fleet-key-row-0')).toHaveTextContent('Weak');
		expect(screen.getByTestId('fleet-key-row-0')).toHaveTextContent('root');

		// Expand Locations for row 0
		await fireEvent.click(screen.getByTestId('toggle-key-locations-0'));
		expect(await screen.findByTestId('fleet-key-locations-0')).toHaveTextContent('/root/.ssh/authorized_keys');

		// Filter chip triggers getFleetAuthorizedKeys with params
		await fireEvent.click(screen.getByTestId('keys-filter-weak'));
		await waitFor(() => {
			expect(getFleetAuthorizedKeys).toHaveBeenCalledWith(
				expect.objectContaining({ weak_only: true }),
				fetch,
				expect.any(Object)
			);
		});

		// Classify row 0 as Revoked via KnownSSHKeyModal
		await fireEvent.click(screen.getByTestId('classify-key-btn-0'));
		expect(await screen.findByTestId('known-ssh-key-modal')).toBeTruthy();
		await fireEvent.click(screen.getByTestId('known-key-status-revoked'));
		expect(screen.getByTestId('known-key-revoked-warning')).toHaveTextContent('ssh.revoked_key_present');

		await fireEvent.input(screen.getByLabelText(/Label/i), { target: { value: 'Legacy Root Key' } });
		await fireEvent.input(screen.getByLabelText(/Owner/i), { target: { value: 'Ops' } });
		await fireEvent.click(screen.getByTestId('known-key-save-btn'));

		await waitFor(() => {
			expect(upsertKnownSSHKey).toHaveBeenCalledWith({
				fingerprint_sha256: 'SHA256:unclassified/key+1234567890',
				label: 'Legacy Root Key',
				owner: 'Ops',
				status: 'revoked',
				notes: ''
			});
		});

		// Edit already classified row 1 and Unclassify
		await fireEvent.click(screen.getByTestId('classify-key-btn-1'));
		expect(await screen.findByTestId('known-key-unclassify-btn')).toBeTruthy();
		await fireEvent.click(screen.getByTestId('known-key-unclassify-btn'));

		await waitFor(() => {
			expect(deleteKnownSSHKey).toHaveBeenCalledWith('SHA256:revoked/key+abcdef123456');
		});
	});

	it('hides global SSH key classification actions for viewer and scoped operator', async () => {
		vi.mocked(getFleetSecurityPosture).mockResolvedValue(sampleFleetPosture);
		vi.mocked(getFleetAuthorizedKeys).mockResolvedValue(sampleAuthorizedKeys);

		// Viewer
		mockUserState.user = {
			id: 2,
			username: 'viewer',
			role: 'viewer',
			accessScope: 'all',
			permissions: ['servers.read']
		};
		const { unmount } = render(SecurityPage);
		await screen.findByTestId('kpi-fleet-posture');
		await fireEvent.click(screen.getByTestId('security-tab-keys'));
		await screen.findByTestId('fleet-key-row-0');
		expect(screen.queryByTestId('classify-key-btn-0')).toBeNull();
		expect(screen.queryByTestId('keys-scoped-operator-note')).toBeNull();
		unmount();

		// Scoped operator (has servers.update, but accessScope === 'restricted')
		mockUserState.user = {
			id: 3,
			username: 'ops-scoped',
			role: 'operator',
			accessScope: 'restricted',
			permissions: ['servers.read', 'servers.connect', 'servers.update']
		};
		render(SecurityPage);
		await screen.findByTestId('kpi-fleet-posture');
		await fireEvent.click(screen.getByTestId('security-tab-keys'));
		await screen.findByTestId('fleet-key-row-0');
		expect(screen.queryByTestId('classify-key-btn-0')).toBeNull();
		expect(screen.getByTestId('keys-scoped-operator-note')).toHaveTextContent('unrestricted server scope');
	});
});
