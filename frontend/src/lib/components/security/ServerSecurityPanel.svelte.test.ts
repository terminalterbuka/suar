import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	SecurityApiError,
	acceptServerSecurityBaseline,
	acknowledgeServerAuthWatch,
	deleteServerSecurityWaiver,
	getServerAuthWatch,
	getServerSecurity,
	triggerServerAuthWatchScan,
	triggerServerSecurityAudit,
	upsertServerSecurityWaiver,
	type ServerAuthWatchResponse,
	type ServerSecurityResponse
} from '$lib/api/security';
import ServerSecurityPanel from './ServerSecurityPanel.svelte';

vi.mock('$lib/api/security', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/security')>();
	return {
		...actual,
		getServerSecurity: vi.fn(),
		triggerServerSecurityAudit: vi.fn(),
		upsertServerSecurityWaiver: vi.fn(),
		deleteServerSecurityWaiver: vi.fn(),
		acceptServerSecurityBaseline: vi.fn(),
		getServerAuthWatch: vi.fn(),
		triggerServerAuthWatchScan: vi.fn(),
		acknowledgeServerAuthWatch: vi.fn()
	};
});

function makeAuthWatchResponse(overrides: Partial<ServerAuthWatchResponse> = {}): ServerAuthWatchResponse {
	return {
		server_id: 7,
		audited: true,
		snapshot: {
			server_id: 7,
			log_source: 'journalctl',
			log_source_restricted: false,
			failed_logins_1h: 62,
			failed_logins_24h: 145,
			accepted_logins_24h: 3,
			top_failed_ips: [{ ip: '198.51.100.77', count_1h: 40, count_24h: 90 }],
			recent_logins: [
				{
					os_user: 'root',
					source_ip: '203.0.113.99',
					auth_method: 'publickey',
					observed_at: '2026-12-31T08:00:00Z',
					is_new_ip: true,
					is_trusted: false
				},
				{
					os_user: 'ops',
					source_ip: '100.64.0.10',
					auth_method: 'publickey',
					observed_at: '2026-12-31T07:30:00Z',
					is_new_ip: false,
					is_trusted: true
				}
			],
			new_users_detected: [
				{ username: 'shadowroot', uid: 0, shell: '/bin/sh', source: 'passwd_diff' }
			],
			guard_status: {
				engine: 'fail2ban',
				active: true,
				restricted: false,
				banned_count: 8,
				jails: ['sshd'],
				note: ''
			},
			anomalies: [
				{
					code: 'auth.new_login_ip',
					severity: 'critical',
					title: 'Root login from new IP 203.0.113.99',
					detail: 'Successful publickey login for root from unseen IP.',
					subject: '203.0.113.99',
					remediation: 'Verify and acknowledge or block the IP.'
				},
				{
					code: 'auth.new_linux_user',
					severity: 'critical',
					title: 'New UID 0 account detected: shadowroot',
					detail: 'Account shadowroot (UID 0) added outside baseline.',
					subject: 'shadowroot',
					remediation: 'Remove unexpected UID 0 account.'
				}
			],
			anomaly_detected: true,
			baseline_initialized: true,
			audited_at: '2026-12-31T08:05:00Z',
			updated_at: '2026-12-31T08:05:00Z'
		},
		known_login_ips: [],
		...overrides
	};
}

function makeAuditedResponse(overrides: Partial<ServerSecurityResponse> = {}): ServerSecurityResponse {
	return {
		server_id: 7,
		audited: true,
		snapshot: {
			server_id: 7,
			grade: 'C',
			score: 70,
			raw_score: 39,
			checks_total: 16,
			checks_passed: 12,
			checks_failed: 2,
			checks_restricted: 2,
			open_critical: 0,
			open_high: 1,
			checks: [
				{
					code: 'ssh.permit_root_login_yes',
					category: 'ssh',
					status: 'pass',
					title: 'SSH root password login disabled',
					observed: 'no',
					expected: 'no / prohibit-password'
				},
				{
					code: 'accounts.empty_shadow_password',
					category: 'accounts',
					status: 'restricted',
					title: 'No empty password hashes in /etc/shadow',
					observed: 'restricted',
					expected: '0'
				},
				{
					code: 'firewall.inactive',
					category: 'firewall',
					status: 'fail',
					title: 'Host firewall active',
					observed: 'inactive',
					expected: 'active'
				}
			],
			findings: [
				{
					code: 'firewall.inactive',
					category: 'firewall',
					severity: 'high',
					status: 'open',
					title: 'Host firewall is inactive',
					detail: 'No active host firewall was detected.',
					remediation: 'Enable ufw or firewalld.'
				},
				{
					code: 'ssh.empty_passwords_allowed',
					category: 'ssh',
					severity: 'critical',
					status: 'waived',
					title: 'SSH permits empty passwords',
					detail: 'PermitEmptyPasswords yes configured.',
					remediation: 'Set PermitEmptyPasswords no.'
				}
			],
			patch_exposure: {
				os_pretty: 'AlmaLinux 9.4',
				package_manager: 'dnf',
				running_kernel: '5.14.0-427.13.1.el9_4.x86_64',
				latest_installed_kernel: '5.14.0-427.20.1.el9_4.x86_64',
				kernel_mismatch: true,
				reboot_required: true,
				reboot_required_since: '2026-12-20T00:00:00Z',
				reboot_pending_days: 11,
				security_updates: 4,
				total_updates: 9,
				auto_updates: 'enabled:dnf-automatic',
				bruteforce_guard: 'fail2ban',
				proc_restricted: true
			},
			posture_hash: 'a'.repeat(64),
			posture_facts: {},
			baseline_hash: 'b'.repeat(64),
			baseline_facts: {},
			drift_detected: false,
			drift_summary: [],
			persistence_items: [
				{
					kind: 'cron',
					path: '/etc/cron.d/backup',
					owner: 'root',
					sha256: '11223344556677889900aabbccddeeff',
					exec_summary: '/usr/local/bin/backup.sh'
				}
			],
			persistence_baseline: [],
			persistence_drift_detected: false,
			persistence_drift_summary: [],
			persistence_restricted: false,
			authorized_keys: [
				{
					os_user: 'deploy',
					source_path: '/home/deploy/.ssh/authorized_keys',
					fingerprint_sha256: 'SHA256:deployKeyFingerprint1234567890',
					key_type: 'ssh-ed25519',
					key_bits: 256,
					is_weak: false,
					comment: 'deploy@ci',
					options_flags: 'no-port-forwarding',
					status: 'trusted',
					label: 'CI Runner',
					owner: 'Platform'
				}
			],
			authorized_keys_restricted: false,
			waivers: [
				{
					server_id: 7,
					finding_code: 'ssh.empty_passwords_allowed',
					reason: 'Lab isolation exception',
					created_at: '2026-12-30T10:00:00Z'
				}
			],
			audited_at: '2026-12-31T08:00:00Z',
			updated_at: '2026-12-31T08:00:00Z'
		},
		waivers: [
			{
				server_id: 7,
				finding_code: 'ssh.empty_passwords_allowed',
				reason: 'Lab isolation exception',
				created_at: '2026-12-30T10:00:00Z'
			}
		],
		...overrides
	};
}

describe('ServerSecurityPanel', () => {
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('renders unaudited state with Run First Audit for operator and read-only for viewer', async () => {
		vi.mocked(getServerAuthWatch).mockResolvedValue({
			server_id: 7,
			audited: false,
			snapshot: null,
			known_login_ips: []
		});
		vi.mocked(getServerSecurity).mockResolvedValue({
			server_id: 7,
			audited: false,
			snapshot: null,
			waivers: []
		});

		const { unmount } = render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: true, canManageWaivers: true }
		});
		expect(await screen.findByTestId('security-unaudited-state')).toBeTruthy();
		expect(screen.getByTestId('security-run-first-audit')).toBeTruthy();
		unmount();

		render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: false, canManageWaivers: false }
		});
		expect(await screen.findByTestId('security-unaudited-state')).toBeTruthy();
		expect(screen.queryByTestId('security-run-first-audit')).toBeNull();
	});

	it('renders full posture, handles Audit Now (success, 429 cooldown, 502 preservation), and enforces viewer RBAC', async () => {
		vi.mocked(getServerAuthWatch).mockResolvedValue({
			server_id: 7,
			audited: false,
			snapshot: null,
			known_login_ips: []
		});
		const initial = makeAuditedResponse();
		vi.mocked(getServerSecurity).mockResolvedValue(initial);

		const onUpdated = vi.fn();
		const { unmount } = render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: true, canManageWaivers: true, onUpdated }
		});

		expect(await screen.findByTestId('security-grade-badge')).toHaveTextContent('C');
		expect(screen.getByTestId('security-score-value')).toHaveTextContent('70/100');
		expect(screen.getByTestId('security-raw-score-badge')).toHaveTextContent('Raw 39/100');
		expect(screen.getByTestId('security-restricted-badge')).toHaveTextContent('2 restricted (non-root)');
		expect(screen.getByTestId('security-kernel-mismatch-badge')).toBeTruthy();
		expect(screen.getByTestId('security-reboot-badge')).toHaveTextContent('11d');
		expect(screen.getByText('All Checks (3)')).toBeTruthy();

		// 429 cooldown error displays Retry-After message and keeps existing snapshot visible.
		vi.mocked(triggerServerSecurityAudit).mockRejectedValueOnce(
			new SecurityApiError(429, 'rate_limited', 'cooldown active', 45)
		);
		await fireEvent.click(screen.getByTestId('security-audit-now-btn'));
		expect(await screen.findByTestId('security-action-error')).toHaveTextContent('45s');
		expect(screen.getByTestId('security-grade-badge')).toHaveTextContent('C');

		// 502 SSH failure preserves existing snapshot.
		vi.mocked(triggerServerSecurityAudit).mockRejectedValueOnce(
			new SecurityApiError(502, 'ssh_audit_failed', 'ssh failed')
		);
		await fireEvent.click(screen.getByTestId('security-audit-now-btn'));
		expect(await screen.findByTestId('security-action-error')).toHaveTextContent('Previous snapshot was preserved');
		expect(screen.getByTestId('security-grade-badge')).toHaveTextContent('C');

		// Successful Audit Now updates snapshot and calls onUpdated.
		const refreshed = makeAuditedResponse();
		refreshed.snapshot!.grade = 'A';
		refreshed.snapshot!.score = 95;
		refreshed.snapshot!.raw_score = 95;
		vi.mocked(triggerServerSecurityAudit).mockResolvedValueOnce(refreshed);
		await fireEvent.click(screen.getByTestId('security-audit-now-btn'));
		await waitFor(() => {
			expect(screen.getByTestId('security-grade-badge')).toHaveTextContent('A');
		});
		expect(onUpdated).toHaveBeenCalledTimes(1);
		unmount();

		// Viewer sees read-only posture with ZERO mutation buttons.
		render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: false, canManageWaivers: false }
		});
		expect(await screen.findByTestId('security-grade-badge')).toHaveTextContent('C');
		expect(screen.queryByTestId('security-audit-now-btn')).toBeNull();
		expect(screen.queryByTestId('waive-finding-firewall.inactive')).toBeNull();
		expect(screen.queryByTestId('revoke-waiver-ssh.empty_passwords_allowed')).toBeNull();
	});

	it('renders Posture & Persistence Drift banners, accepts baselines by scope, and enforces viewer read-only', async () => {
		vi.mocked(getServerAuthWatch).mockResolvedValue({
			server_id: 7,
			audited: false,
			snapshot: null,
			known_login_ips: []
		});
		const drifted = makeAuditedResponse();
		drifted.snapshot!.drift_detected = true;
		drifted.snapshot!.drift_summary = [
			{
				field: 'firewall_state',
				previous: 'pass',
				current: 'fail',
				severity: 'high'
			}
		];
		drifted.snapshot!.persistence_drift_detected = true;
		drifted.snapshot!.persistence_drift_summary = [
			{
				kind: 'preload',
				path: '/etc/ld.so.preload',
				change: 'added',
				current_sha256: 'deadbeef0123456789abcdef',
				severity: 'critical'
			}
		];
		drifted.snapshot!.persistence_items = [
			{
				kind: 'preload',
				path: '/etc/ld.so.preload',
				owner: 'root',
				sha256: 'deadbeef0123456789abcdef',
				exec_summary: '/lib/evil.so'
			}
		];
		drifted.snapshot!.authorized_keys_restricted = true;
		drifted.snapshot!.persistence_restricted = true;

		vi.mocked(getServerSecurity).mockResolvedValue(drifted);

		const afterPostureAccept = makeAuditedResponse();
		afterPostureAccept.snapshot!.drift_detected = false;
		afterPostureAccept.snapshot!.persistence_drift_detected = true;
		afterPostureAccept.snapshot!.persistence_drift_summary = drifted.snapshot!.persistence_drift_summary;

		const afterAllAccept = makeAuditedResponse();
		afterAllAccept.snapshot!.drift_detected = false;
		afterAllAccept.snapshot!.persistence_drift_detected = false;

		vi.mocked(acceptServerSecurityBaseline)
			.mockResolvedValueOnce(afterPostureAccept)
			.mockResolvedValueOnce(afterAllAccept);

		const onUpdated = vi.fn();
		const { unmount } = render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: true, canManageWaivers: true, onUpdated }
		});

		expect(await screen.findByTestId('security-posture-drift-banner')).toHaveTextContent('firewall_state');
		expect(screen.getByTestId('security-persistence-drift-banner')).toHaveTextContent('/etc/ld.so.preload');
		expect(screen.getByTestId('security-drift-combined-bar')).toBeTruthy();
		expect(screen.getByTestId('authorized-keys-restricted-badge')).toHaveTextContent('Restricted (non-root)');
		expect(screen.getByTestId('persistence-restricted-badge')).toHaveTextContent('Restricted (non-root)');
		expect(screen.getByTestId('persistence-preload-badge')).toHaveTextContent('preload · critical');

		// Accept posture baseline
		await fireEvent.click(screen.getByTestId('accept-baseline-posture-btn'));
		await waitFor(() => {
			expect(acceptServerSecurityBaseline).toHaveBeenCalledWith(7, 'posture');
		});
		expect(screen.queryByTestId('security-posture-drift-banner')).toBeNull();
		expect(screen.getByTestId('security-persistence-drift-banner')).toBeTruthy();

		// Accept persistence baseline
		await fireEvent.click(screen.getByTestId('accept-baseline-persistence-btn'));
		await waitFor(() => {
			expect(acceptServerSecurityBaseline).toHaveBeenCalledWith(7, 'persistence');
		});
		expect(screen.queryByTestId('security-persistence-drift-banner')).toBeNull();
		expect(onUpdated).toHaveBeenCalledTimes(2);
		unmount();

		// Viewer sees drift banners read-only with NO Accept Baseline buttons
		render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: false, canManageWaivers: false }
		});
		expect(await screen.findByTestId('security-posture-drift-banner')).toBeTruthy();
		expect(screen.getByTestId('security-persistence-drift-banner')).toBeTruthy();
		expect(screen.queryByTestId('accept-baseline-posture-btn')).toBeNull();
		expect(screen.queryByTestId('accept-baseline-persistence-btn')).toBeNull();
		expect(screen.queryByTestId('accept-baseline-all-btn')).toBeNull();
	});

	it('validates waiver reason length, submits waiver, and revokes waiver', async () => {
		vi.mocked(getServerAuthWatch).mockResolvedValue({
			server_id: 7,
			audited: false,
			snapshot: null,
			known_login_ips: []
		});
		const initial = makeAuditedResponse();
		vi.mocked(getServerSecurity).mockResolvedValue(initial);

		const afterWaive = makeAuditedResponse();
		afterWaive.snapshot!.grade = 'A';
		afterWaive.snapshot!.score = 100;
		afterWaive.snapshot!.findings[0].status = 'waived';
		vi.mocked(upsertServerSecurityWaiver).mockResolvedValueOnce(afterWaive);

		const afterRevoke = makeAuditedResponse();
		afterRevoke.snapshot!.grade = 'F';
		afterRevoke.snapshot!.score = 39;
		vi.mocked(deleteServerSecurityWaiver).mockResolvedValueOnce(afterRevoke);

		render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: true, canManageWaivers: true }
		});

		await screen.findByTestId('waive-finding-firewall.inactive');
		await fireEvent.click(screen.getByTestId('waive-finding-firewall.inactive'));

		// Reason < 3 chars is rejected client-side without calling API.
		const reasonInput = screen.getByLabelText(/Reason/i);
		await fireEvent.input(reasonInput, { target: { value: 'no' } });
		await fireEvent.click(screen.getByTestId('waiver-submit-btn'));
		expect(await screen.findByTestId('waiver-form-error')).toHaveTextContent('3 and 500');
		expect(upsertServerSecurityWaiver).not.toHaveBeenCalled();

		// Valid waiver submits and updates effective score.
		await fireEvent.input(reasonInput, { target: { value: 'Protected by upstream cloud security group' } });
		await fireEvent.click(screen.getByTestId('waiver-submit-btn'));
		await waitFor(() => {
			expect(upsertServerSecurityWaiver).toHaveBeenCalledWith(7, {
				finding_code: 'firewall.inactive',
				reason: 'Protected by upstream cloud security group',
				expires_at: null
			});
		});
		expect(screen.getByTestId('security-grade-badge')).toHaveTextContent('A');

		// Revoke existing waiver calls DELETE endpoint and recomputes score.
		await fireEvent.click(screen.getByTestId('revoke-waiver-ssh.empty_passwords_allowed'));
		await waitFor(() => {
			expect(deleteServerSecurityWaiver).toHaveBeenCalledWith(7, 'ssh.empty_passwords_allowed');
		});
		expect(screen.getByTestId('security-grade-badge')).toHaveTextContent('F');
	});

	it('escapes untrusted XSS payloads across posture, drift, keys, persistence, and auth watch with zero injected <img> elements', async () => {
		const xss = '<img src=x onerror=alert(1)>';
		const resp = makeAuditedResponse();
		resp.snapshot!.patch_exposure.os_pretty = xss;
		resp.snapshot!.patch_exposure.running_kernel = xss;
		resp.snapshot!.findings[0].detail = xss;
		resp.snapshot!.drift_detected = true;
		resp.snapshot!.drift_summary = [{ field: 'sshd', previous: 'a', current: xss, severity: 'high' }];
		resp.snapshot!.authorized_keys[0].comment = xss;
		resp.snapshot!.authorized_keys[0].options_flags = xss;
		resp.snapshot!.persistence_items[0].exec_summary = xss;
		resp.waivers[0].reason = xss;
		vi.mocked(getServerSecurity).mockResolvedValue(resp);

		const authResp = makeAuthWatchResponse();
		authResp.snapshot!.recent_logins[0].os_user = xss;
		authResp.snapshot!.anomalies[0].detail = xss;
		authResp.snapshot!.guard_status.note = xss;
		authResp.snapshot!.new_users_detected[0].username = xss;
		vi.mocked(getServerAuthWatch).mockResolvedValue(authResp);

		const { container } = render(ServerSecurityPanel, {
			props: { serverId: 7, canAudit: false, canManageWaivers: false }
		});

		await screen.findByTestId('security-summary-header');
		await screen.findByTestId('auth-watch-anomaly-banner');
		expect(container.querySelectorAll('img').length).toBe(0);
		expect(screen.getAllByText(xss).length).toBeGreaterThanOrEqual(10);
	});

	it('renders Auth & Login Watch anomalies, restricted badges, Scan Now (429/502/success), Acknowledge & Trust, and viewer RBAC', async () => {
		vi.mocked(getServerSecurity).mockResolvedValue(makeAuditedResponse());
		const authInitial = makeAuthWatchResponse();
		authInitial.snapshot!.log_source_restricted = true;
		authInitial.snapshot!.guard_status.restricted = true;
		vi.mocked(getServerAuthWatch).mockResolvedValue(authInitial);

		const onUpdated = vi.fn();
		const { unmount } = render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: true, canManageWaivers: true, onUpdated }
		});

		expect(await screen.findByTestId('auth-watch-anomaly-banner')).toHaveTextContent('203.0.113.99');
		expect(screen.getByTestId('auth-log-restricted-badge')).toHaveTextContent('Restricted (non-root)');
		expect(screen.getByTestId('auth-guard-restricted-badge')).toHaveTextContent('Restricted');
		expect(screen.getByTestId('auth-new-user-uid0-badge')).toHaveTextContent('UID 0 · critical');
		expect(screen.getByTestId('auth-watch-recent-logins')).toHaveTextContent('New IP');
		expect(screen.getByTestId('auth-watch-recent-logins')).toHaveTextContent('Trusted CIDR');

		// 429 cooldown preserves snapshot
		vi.mocked(triggerServerAuthWatchScan).mockRejectedValueOnce(
			new SecurityApiError(429, 'rate_limited', 'cooldown', 38)
		);
		await fireEvent.click(screen.getByTestId('auth-watch-scan-now-btn'));
		expect(await screen.findByTestId('auth-watch-action-error')).toHaveTextContent('38s');
		expect(screen.getByTestId('auth-watch-anomaly-banner')).toBeTruthy();

		// 502 preserves snapshot
		vi.mocked(triggerServerAuthWatchScan).mockRejectedValueOnce(
			new SecurityApiError(502, 'ssh_audit_failed', 'ssh failed')
		);
		await fireEvent.click(screen.getByTestId('auth-watch-scan-now-btn'));
		expect(await screen.findByTestId('auth-watch-action-error')).toHaveTextContent('Previous snapshot was preserved');
		expect(screen.getByTestId('auth-watch-anomaly-banner')).toBeTruthy();

		// Acknowledge & Trust clears anomalies and invokes onUpdated
		const acked = makeAuthWatchResponse();
		acked.snapshot!.anomaly_detected = false;
		acked.snapshot!.anomalies = [];
		acked.snapshot!.new_users_detected = [];
		vi.mocked(acknowledgeServerAuthWatch).mockResolvedValueOnce(acked);

		await fireEvent.click(screen.getByTestId('auth-watch-ack-btn'));
		await waitFor(() => {
			expect(acknowledgeServerAuthWatch).toHaveBeenCalledWith(7);
		});
		expect(screen.queryByTestId('auth-watch-anomaly-banner')).toBeNull();
		expect(onUpdated).toHaveBeenCalledTimes(1);
		unmount();

		// Viewer sees Auth Watch read-only with ZERO Scan Now or Acknowledge buttons
		render(ServerSecurityPanel, {
			props: { serverId: 7, serverName: 'app-01', canAudit: false, canManageWaivers: false }
		});
		expect(await screen.findByTestId('auth-watch-anomaly-banner')).toBeTruthy();
		expect(screen.queryByTestId('auth-watch-scan-now-btn')).toBeNull();
		expect(screen.queryByTestId('auth-watch-ack-btn')).toBeNull();
	});
});
