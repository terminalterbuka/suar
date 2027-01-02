import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import {
	ApiError,
	getHealth,
	getVersion,
	type CurrentUserWithPermissions,
	type HealthReport,
	type VersionInfo
} from '$lib/api/client';
import {
	confirmTwoFactor,
	disableTwoFactor,
	getTwoFactorStatus,
	regenerateRecoveryCodes,
	setupTwoFactor
} from '$lib/auth/twofa';
import { changeOwnPassword } from '$lib/users/client';
import {
	createMCPToken,
	getMCPStatus,
	listMCPTokens,
	revokeMCPToken
} from '$lib/mcp/client';
import {
	listActiveSessions,
	revokeOtherSessions,
	revokeSession
} from '$lib/auth/sessions';
import Settings from './+page.svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
	user: null as CurrentUserWithPermissions | null,
	url: new URL('http://localhost/settings')
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		},
		get url() {
			return mocks.url;
		}
	}
}));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return { ...actual, getHealth: vi.fn(), getVersion: vi.fn() };
});
vi.mock('$lib/auth/twofa', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/auth/twofa')>();
	return {
		...actual,
		getTwoFactorStatus: vi.fn(),
		setupTwoFactor: vi.fn(),
		confirmTwoFactor: vi.fn(),
		disableTwoFactor: vi.fn(),
		regenerateRecoveryCodes: vi.fn()
	};
});
vi.mock('$lib/users/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/users/client')>();
	return { ...actual, changeOwnPassword: vi.fn() };
});
vi.mock('$lib/mcp/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/mcp/client')>();
	return {
		...actual,
		getMCPStatus: vi.fn(),
		listMCPTokens: vi.fn(),
		createMCPToken: vi.fn(),
		revokeMCPToken: vi.fn()
	};
});
vi.mock('$lib/auth/sessions', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/auth/sessions')>();
	return {
		...actual,
		listActiveSessions: vi.fn(),
		revokeSession: vi.fn(),
		revokeOtherSessions: vi.fn()
	};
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
	mocks.user = null;
	mocks.url = new URL('http://localhost/settings');
	vi.mocked(goto).mockReset();
	vi.mocked(getHealth).mockReset();
	vi.mocked(getVersion).mockReset();
	vi.mocked(changeOwnPassword).mockReset();
	vi.mocked(getTwoFactorStatus).mockReset();
	vi.mocked(setupTwoFactor).mockReset();
	vi.mocked(confirmTwoFactor).mockReset();
	vi.mocked(disableTwoFactor).mockReset();
	vi.mocked(regenerateRecoveryCodes).mockReset();
	vi.mocked(getHealth).mockResolvedValue(report);
	vi.mocked(getVersion).mockResolvedValue(version);
	vi.mocked(getTwoFactorStatus).mockResolvedValue({
		enabled: false,
		enrolledAt: null,
		recoveryCodesRemaining: 0
	});
	vi.mocked(getMCPStatus).mockReset().mockResolvedValue({
		enabled: false,
		rate_limit_rpm: 60,
		available_tools: ['list_servers', 'get_server_overview']
	});
	vi.mocked(listMCPTokens).mockReset().mockResolvedValue([]);
	vi.mocked(createMCPToken).mockReset();
	vi.mocked(revokeMCPToken).mockReset().mockResolvedValue(undefined);
	vi.mocked(listActiveSessions).mockReset().mockResolvedValue({
		sessions: [],
		idle_timeout_seconds: 3600
	});
	vi.mocked(revokeSession).mockReset().mockResolvedValue(undefined);
	vi.mocked(revokeOtherSessions).mockReset().mockResolvedValue({ ok: true, revoked_count: 0 });
});

describe('settings page', () => {
	it('shows service health, simplified application information, and omits Appearance section', async () => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-11-01T00:00:00Z',
			permissions: ['settings.manage']
		};
		mocks.url = new URL('http://localhost/settings?section=system');
		render(Settings);
		expect(screen.getByRole('heading', { name: 'Settings' })).toBeTruthy();
		expect(screen.queryByRole('region', { name: 'Appearance' })).toBeNull();
		expect(screen.queryByRole('heading', { name: 'Appearance' })).toBeNull();
		expect(
			screen.getByText(
				'Account security, two-factor authentication, MCP access, and service diagnostics.'
			)
		).toBeTruthy();
		await waitFor(() => expect(screen.getByText('database')).toBeTruthy());
		await waitFor(() => expect(screen.getByText('v9.9.9')).toBeTruthy());
		expect(screen.getByText('Suar')).toBeTruthy();
		expect(screen.queryByText('abc123')).toBeNull();
		expect(screen.queryByText('go1.27')).toBeNull();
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

	it('validates new password confirmation mismatch before calling API', async () => {
		render(Settings);
		const accountSection = screen.getByRole('region', { name: 'Account & Security' });
		await fireEvent.input(within(accountSection).getByLabelText('Current password'), {
			target: { value: 'old-secret-123' }
		});
		await fireEvent.input(within(accountSection).getByLabelText('New password'), {
			target: { value: 'new-secret-123' }
		});
		await fireEvent.input(within(accountSection).getByLabelText('Confirm new password'), {
			target: { value: 'different-secret' }
		});
		await fireEvent.click(within(accountSection).getByRole('button', { name: 'Update password' }));

		expect(screen.getByTestId('settings-password-error')).toHaveTextContent(
			'New password and confirmation do not match.'
		);
		expect(vi.mocked(changeOwnPassword)).not.toHaveBeenCalled();
	});

	it('updates password and shows confirmation notice on success', async () => {
		vi.mocked(changeOwnPassword).mockResolvedValue({ ok: true, revokedSessions: 2 });
		render(Settings);
		const accountSection = screen.getByRole('region', { name: 'Account & Security' });

		const currentInput = within(accountSection).getByLabelText('Current password') as HTMLInputElement;
		const newInput = within(accountSection).getByLabelText('New password') as HTMLInputElement;
		const confirmInput = within(accountSection).getByLabelText(
			'Confirm new password'
		) as HTMLInputElement;

		await fireEvent.input(currentInput, { target: { value: 'old-secret-123' } });
		await fireEvent.input(newInput, { target: { value: 'new-secret-123' } });
		await fireEvent.input(confirmInput, { target: { value: 'new-secret-123' } });
		await fireEvent.click(within(accountSection).getByRole('button', { name: 'Update password' }));

		await waitFor(() => {
			expect(vi.mocked(changeOwnPassword)).toHaveBeenCalledWith('old-secret-123', 'new-secret-123');
		});
		expect(screen.getByTestId('settings-password-success')).toHaveTextContent(
			'Password updated. Other sessions have been signed out.'
		);
		expect(currentInput.value).toBe('');
		expect(newInput.value).toBe('');
		expect(confirmInput.value).toBe('');
	});

	it('fails closed on admin settings section when currentUser is null (MED-14)', () => {
		mocks.user = null;
		mocks.url = new URL('http://localhost/settings?section=system');
		render(Settings);
		expect(screen.queryByTestId('settings-nav-system')).toBeNull();
		expect(screen.queryByRole('heading', { name: 'Service & Health' })).toBeNull();
	});

	it('shows 401 invalid_credentials error inline without overwriting health or redirecting', async () => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-11-01T00:00:00Z',
			permissions: ['settings.manage']
		};
		vi.mocked(changeOwnPassword).mockRejectedValue(
			new ApiError(401, 'invalid_credentials', 'Current password is incorrect.')
		);
		render(Settings);
		await waitFor(() => expect(vi.mocked(getHealth)).toHaveBeenCalled());
		const accountSection = screen.getByRole('region', { name: 'Account & Security' });

		await fireEvent.input(within(accountSection).getByLabelText('Current password'), {
			target: { value: 'wrong-password' }
		});
		await fireEvent.input(within(accountSection).getByLabelText('New password'), {
			target: { value: 'new-secret-123' }
		});
		await fireEvent.input(within(accountSection).getByLabelText('Confirm new password'), {
			target: { value: 'new-secret-123' }
		});
		await fireEvent.click(within(accountSection).getByRole('button', { name: 'Update password' }));

		await waitFor(() => {
			expect(screen.getByTestId('settings-password-error')).toHaveTextContent(
				'Current password is incorrect.'
			);
		});
		expect(vi.mocked(goto)).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByTestId('settings-nav-system'));
		expect(screen.getByText('database')).toBeTruthy();
		expect(screen.getByText('v9.9.9')).toBeTruthy();
	});

	it('enrolls two-factor authentication and displays QR code, secret, and one-time recovery codes', async () => {
		mocks.url = new URL('http://localhost/settings?section=two-factor');
		const recoveryCodes = [
			'AAAA-BBBB-CCCC-DDDD',
			'EEEE-FFFF-GGGG-HHHH',
			'IIII-JJJJ-KKKK-LLLL',
			'MMMM-NNNN-OOOO-PPPP',
			'QQQQ-RRRR-SSSS-TTTT',
			'UUUU-VVVV-WWWW-XXXX',
			'YYYY-ZZZZ-1111-2222',
			'3333-4444-5555-6666'
		];
		vi.mocked(setupTwoFactor).mockResolvedValue({
			secret: 'JBSWY3DPEHPK3PXP',
			otpauthUrl: 'otpauth://totp/Suar:admin?secret=JBSWY3DPEHPK3PXP&issuer=Suar',
			qrSvg: '<svg data-testid="mock-qr-svg" viewBox="0 0 10 10"></svg>'
		});
		vi.mocked(confirmTwoFactor).mockResolvedValue({
			enabled: true,
			enrolledAt: '2026-12-11T02:00:00Z',
			recoveryCodes
		});

		render(Settings);
		const card = screen.getByTestId('two-factor-card');
		await waitFor(() => {
			expect(within(card).getByTestId('twofa-status-badge')).toHaveTextContent('Not enabled');
		});

		await fireEvent.input(within(card).getByLabelText('Current password'), {
			target: { value: 'admin-password' }
		});
		await fireEvent.click(
			within(card).getByRole('button', { name: 'Enable two-factor authentication' })
		);

		await waitFor(() => expect(vi.mocked(setupTwoFactor)).toHaveBeenCalledWith('admin-password'));
		expect(within(card).getByTestId('twofa-secret')).toHaveTextContent('JBSWY3DPEHPK3PXP');
		const qrImg = within(card).getByTestId('twofa-qr').querySelector('img');
		expect(qrImg).toBeTruthy();
		expect(qrImg?.getAttribute('src')).toMatch(/^data:image\/svg\+xml;utf8,/);
		expect(within(card).getByTestId('twofa-qr').querySelector('svg')).toBeNull();

		await fireEvent.input(within(card).getByLabelText('Verification code'), {
			target: { value: '654321' }
		});
		await fireEvent.click(within(card).getByRole('button', { name: 'Verify & Enable' }));

		await waitFor(() => expect(vi.mocked(confirmTwoFactor)).toHaveBeenCalledWith('654321'));
		expect(within(card).getByTestId('twofa-status-badge')).toHaveTextContent('Enabled');
		expect(within(card).getByTestId('twofa-recovery-remaining')).toHaveTextContent('8');
		const codesGrid = within(card).getByTestId('twofa-recovery-codes');
		for (const code of recoveryCodes) {
			expect(codesGrid).toHaveTextContent(code);
		}
		expect(within(card).getByRole('button', { name: 'Copy all codes' })).toBeTruthy();
	});

	it('regenerates recovery codes and disables 2FA when already enabled', async () => {
		mocks.url = new URL('http://localhost/settings?section=two-factor');
		vi.mocked(getTwoFactorStatus).mockResolvedValue({
			enabled: true,
			enrolledAt: '2026-12-10T12:00:00Z',
			recoveryCodesRemaining: 5
		});
		const newCodes = [
			'1111-2222-3333-4444',
			'5555-6666-7777-8888',
			'9999-0000-AAAA-BBBB',
			'CCCC-DDDD-EEEE-FFFF',
			'GGGG-HHHH-IIII-JJJJ',
			'KKKK-LLLL-MMMM-NNNN',
			'OOOO-PPPP-QQQQ-RRRR',
			'SSSS-TTTT-UUUU-VVVV'
		];
		vi.mocked(regenerateRecoveryCodes).mockResolvedValue({ recoveryCodes: newCodes });
		vi.mocked(disableTwoFactor).mockResolvedValue({ enabled: false });

		render(Settings);
		const card = screen.getByTestId('two-factor-card');
		await waitFor(() => {
			expect(within(card).getByTestId('twofa-status-badge')).toHaveTextContent('Enabled');
		});
		expect(within(card).getByTestId('twofa-recovery-remaining')).toHaveTextContent('5');

		await fireEvent.click(within(card).getByRole('button', { name: 'Regenerate recovery codes' }));
		const regenForm = within(card).getByTestId('twofa-regenerate-form');
		await fireEvent.input(within(regenForm).getByLabelText('Current password'), {
			target: { value: 'admin-password' }
		});
		await fireEvent.input(within(regenForm).getByLabelText('Authenticator code'), {
			target: { value: '123456' }
		});
		await fireEvent.click(within(regenForm).getByRole('button', { name: 'Confirm regeneration' }));

		await waitFor(() => {
			expect(vi.mocked(regenerateRecoveryCodes)).toHaveBeenCalledWith('admin-password', '123456');
		});
		expect(within(card).getByTestId('twofa-recovery-remaining')).toHaveTextContent('8');
		expect(within(card).getByTestId('twofa-recovery-codes')).toHaveTextContent('1111-2222-3333-4444');

		await fireEvent.click(within(card).getByRole('button', { name: 'Disable 2FA' }));
		const disableForm = within(card).getByTestId('twofa-disable-form');
		await fireEvent.input(within(disableForm).getByLabelText('Current password'), {
			target: { value: 'admin-password' }
		});
		await fireEvent.input(within(disableForm).getByLabelText('Authenticator or recovery code'), {
			target: { value: '654321' }
		});
		await fireEvent.click(within(disableForm).getByRole('button', { name: 'Confirm disable' }));

		await waitFor(() => {
			expect(vi.mocked(disableTwoFactor)).toHaveBeenCalledWith('admin-password', '654321');
		});
		expect(within(card).getByTestId('twofa-status-badge')).toHaveTextContent('Not enabled');
		expect(within(card).getByTestId('twofa-recovery-remaining')).toHaveTextContent('0');
	});

	it('displays Server access scope badges for restricted users and hides for all-scope users', async () => {
		mocks.user = {
			id: 2,
			username: 'alice',
			role: 'operator',
			createdAt: '2026-06-01T00:00:00Z',
			permissions: ['servers.read'],
			accessScope: 'restricted',
			allowedGroups: [{ id: 10, name: 'prod' }],
			allowedTags: [{ id: 20, name: 'linux' }]
		};
		const first = render(Settings);
		await waitFor(() => expect(vi.mocked(getHealth)).toHaveBeenCalled());
		const scopeEl = screen.getByTestId('settings-access-scope');
		expect(scopeEl).toHaveTextContent('Server access scope');
		expect(within(scopeEl).getByText('prod')).toBeTruthy();
		expect(within(scopeEl).getByText('linux')).toBeTruthy();
		first.unmount();

		mocks.user = {
			id: 3,
			username: 'bob',
			role: 'viewer',
			createdAt: '2026-07-01T00:00:00Z',
			permissions: ['servers.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		const second = render(Settings);
		await waitFor(() => expect(vi.mocked(getHealth)).toHaveBeenCalled());
		expect(screen.getByTestId('settings-access-scope')).toHaveTextContent('No servers assigned');
		second.unmount();

		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: ['servers.read', 'users.manage'],
			accessScope: 'all'
		};
		render(Settings);
		await waitFor(() => expect(vi.mocked(getHealth)).toHaveBeenCalled());
		expect(screen.queryByTestId('settings-access-scope')).toBeNull();
	});

	it('groups effective permissions by domain and toggles the expanded badge list across roles', async () => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: [
				'servers.read',
				'logs.read',
				'runtime.manage',
				'alerts.read',
				'ssh_keys.manage',
				'users.manage',
				'custom.unknown'
			],
			accessScope: 'all'
		};
		const adminRender = render(Settings);
		await waitFor(() => expect(vi.mocked(getHealth)).toHaveBeenCalled());

		const summary = screen.getByTestId('settings-permissions-summary');
		expect(summary).toHaveTextContent('Servers & Fleet');
		expect(summary).toHaveTextContent('2');
		expect(summary).toHaveTextContent('Runtime & Runbooks');
		expect(summary).toHaveTextContent('1');
		expect(summary).toHaveTextContent('Alerts & SSH Keys');
		expect(summary).toHaveTextContent('System & Administration');

		const toggleBtn = screen.getByTestId('toggle-permissions-btn');
		expect(toggleBtn.getAttribute('aria-expanded')).toBe('false');
		expect(toggleBtn).toHaveTextContent('Show permissions');
		expect(screen.queryByTestId('settings-permissions-list')).toBeNull();

		await fireEvent.click(toggleBtn);
		expect(toggleBtn.getAttribute('aria-expanded')).toBe('true');
		expect(toggleBtn).toHaveTextContent('Hide permissions');
		expect(screen.queryByTestId('settings-permissions-summary')).toBeNull();
		const list = screen.getByTestId('settings-permissions-list');
		const viewServers = within(list).getByText('View servers');
		expect(viewServers).toBeTruthy();
		expect(viewServers.getAttribute('title')).toBe('servers.read');
		expect(viewServers.className).not.toContain('font-mono');
		expect(within(list).getByText('Manage runtime').getAttribute('title')).toBe('runtime.manage');
		expect(within(list).getByText('Manage SSH keys').getAttribute('title')).toBe('ssh_keys.manage');
		expect(within(list).getByText('Custom Unknown').getAttribute('title')).toBe('custom.unknown');

		await fireEvent.click(toggleBtn);
		expect(toggleBtn.getAttribute('aria-expanded')).toBe('false');
		expect(screen.queryByTestId('settings-permissions-list')).toBeNull();
		expect(screen.getByTestId('settings-permissions-summary')).toBeTruthy();
		adminRender.unmount();

		// Viewer with only fleet permissions omits empty domain buckets
		mocks.user = {
			id: 4,
			username: 'viewer',
			role: 'viewer',
			createdAt: '2026-02-01T00:00:00Z',
			permissions: ['servers.read', 'monitoring.read'],
			accessScope: 'all'
		};
		render(Settings);
		await waitFor(() => expect(vi.mocked(getHealth)).toHaveBeenCalled());

		const viewerSummary = screen.getByTestId('settings-permissions-summary');
		expect(viewerSummary).toHaveTextContent('Servers & Fleet');
		expect(viewerSummary).not.toHaveTextContent('Runtime & Runbooks');
		expect(viewerSummary).not.toHaveTextContent('Alerts & SSH Keys');
		expect(viewerSummary).not.toHaveTextContent('System & Administration');
	});

	it('renders 2-column sub-sidebar layout, syncs section query param, and hides admin-only system tab for non-admins', async () => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: ['servers.read', 'settings.manage'],
			accessScope: 'all'
		};
		mocks.url = new URL('http://localhost/settings?section=invalid_tab');

		const adminView = render(Settings);
		const layout = screen.getByTestId('settings-layout');
		expect(layout.className).toContain('lg:flex-row');

		const subnav = screen.getByTestId('settings-subnav');
		expect(subnav.className).toContain('lg:w-60');
		expect(within(subnav).getByTestId('settings-nav-account')).toBeTruthy();
		expect(within(subnav).getByTestId('settings-nav-two-factor')).toBeTruthy();
		expect(within(subnav).getByTestId('settings-nav-mcp')).toBeTruthy();
		expect(within(subnav).getByTestId('settings-nav-system')).toBeTruthy();

		// Invalid ?section falls back safely to Account & Security
		expect(screen.getByTestId('settings-section-title')).toHaveTextContent('Account & Security');
		expect(screen.queryByTestId('mcp-access-card')).toBeNull();

		await fireEvent.click(within(subnav).getByTestId('settings-nav-mcp'));
		expect(screen.getByTestId('settings-section-title')).toHaveTextContent('MCP Access');
		expect(screen.getByTestId('mcp-access-card')).toBeTruthy();
		expect(vi.mocked(goto)).toHaveBeenCalledWith('/settings?section=mcp', {
			replace: true,
			reset: false
		});
		adminView.unmount();

		// Non-admin user does not see Service & Health admin section
		mocks.user = {
			id: 5,
			username: 'op',
			role: 'operator',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: ['servers.read'],
			accessScope: 'all'
		};
		mocks.url = new URL('http://localhost/settings?section=system');
		render(Settings);
		expect(screen.queryByTestId('settings-nav-system')).toBeNull();
		expect(screen.getByTestId('settings-section-title')).toHaveTextContent('Account & Security');
	});

	it('shows MCP disabled guide while still allowing legacy token revocation', async () => {
		mocks.url = new URL('http://localhost/settings?section=mcp');
		vi.mocked(listMCPTokens).mockResolvedValue([
			{
				id: 9,
				user_id: 1,
				name: 'Legacy Claude',
				token_prefix: 'suar_mcp_legacy1',
				expires_at: '2027-01-01T00:00:00Z',
				last_used_at: null,
				created_at: '2026-12-01T00:00:00Z'
			}
		]);

		render(Settings);
		const card = screen.getByTestId('mcp-access-card');
		await waitFor(() => {
			expect(within(card).getByTestId('mcp-status-badge')).toHaveTextContent('Disabled');
		});
		expect(within(card).getByTestId('mcp-disabled-guide')).toHaveTextContent('SUAR_MCP_ENABLED=true');
		expect(within(card).getByTestId('mcp-token-row-9')).toHaveTextContent('Legacy Claude');

		await fireEvent.click(within(within(card).getByTestId('mcp-token-row-9')).getByRole('button', { name: 'Revoke' }));
		await waitFor(() => expect(vi.mocked(revokeMCPToken)).toHaveBeenCalledWith(9));
		expect(within(card).queryByTestId('mcp-token-row-9')).toBeNull();
	});

	it('creates an MCP token with clean human-readable tool labels and renders Copy-Once Modal', async () => {
		mocks.url = new URL('http://localhost/settings?section=mcp');
		vi.mocked(getMCPStatus).mockResolvedValue({
			enabled: true,
			rate_limit_rpm: 60,
			available_tools: ['list_servers', 'get_power_telemetry']
		});
		vi.mocked(createMCPToken).mockResolvedValue({
			token: 'suar_mcp_secret_token_value_1234567890',
			token_info: {
				id: 12,
				user_id: 1,
				name: 'Ops Assistant',
				token_prefix: 'suar_mcp_secret_',
				allowed_tools: ['list_servers'],
				expires_at: '2027-01-14T00:00:00Z',
				created_at: '2026-12-15T00:00:00Z'
			}
		});

		render(Settings);
		const card = screen.getByTestId('mcp-access-card');
		await waitFor(() => {
			expect(within(card).getByTestId('mcp-status-badge')).toHaveTextContent('Enabled');
		});

		const checkboxes = within(card).getByTestId('mcp-tool-checkboxes');
		expect(within(checkboxes).getByText('List Servers')).toBeTruthy();
		expect(within(checkboxes).getByText('Fleet status & inventory')).toBeTruthy();
		expect(within(checkboxes).getByText('Power Telemetry')).toBeTruthy();
		expect(within(checkboxes).getByText('Power (Watt) & energy (kWh)')).toBeTruthy();
		expect(within(checkboxes).queryByText('list_servers')).toBeNull();

		await fireEvent.input(within(card).getByLabelText('Token name'), {
			target: { value: 'Ops Assistant' }
		});
		await fireEvent.click(within(card).getByRole('button', { name: '90d' }));
		await fireEvent.click(within(checkboxes).getByLabelText(/List Servers/));
		await fireEvent.click(within(card).getByRole('button', { name: 'Create MCP token' }));

		await waitFor(() => {
			expect(vi.mocked(createMCPToken)).toHaveBeenCalledWith({
				name: 'Ops Assistant',
				expires_in_days: 90,
				approval_mode: 'none',
				max_blast_radius: 5,
				allowed_tools: ['list_servers']
			});
		});

		const modal = screen.getByTestId('mcp-copy-once-modal');
		expect(within(modal).getByTestId('mcp-created-token-value')).toHaveTextContent(
			'suar_mcp_secret_token_value_1234567890'
		);
		expect(within(modal).getByTestId('mcp-created-token-tools')).toHaveTextContent('List Servers');
		expect(within(modal).getByTestId('mcp-client-snippet')).toHaveTextContent('"type": "http"');

		await fireEvent.click(within(modal).getByRole('tab', { name: 'Cursor' }));
		expect(within(modal).getByTestId('mcp-client-snippet')).toHaveTextContent('/api/mcp');

		await fireEvent.click(within(modal).getByRole('tab', { name: 'Gemini CLI' }));
		expect(within(modal).getByTestId('mcp-client-snippet')).toHaveTextContent('"httpUrl"');

		await fireEvent.click(within(modal).getByRole('button', { name: 'Done' }));
		expect(screen.queryByTestId('mcp-copy-once-modal')).toBeNull();
		expect(within(card).getByTestId('mcp-token-row-12')).toHaveTextContent('Ops Assistant');
		expect(within(card).getByTestId('mcp-token-tools-12')).toHaveTextContent('List Servers');
	});

	it('renders Active Sessions in Account & Security, allows revoking one or all other sessions', async () => {
		mocks.user = {
			id: 1,
			username: 'admin',
			role: 'admin',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: ['servers.read', 'settings.manage']
		};
		vi.mocked(listActiveSessions).mockResolvedValue({
			idle_timeout_seconds: 3600,
			sessions: [
				{
					id: 101,
					is_current: true,
					ip_address: '203.0.113.10',
					user_agent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0.0.0 Safari/537.36',
					created_at: '2026-12-15T08:00:00Z',
					last_activity_at: '2026-12-15T09:59:00Z',
					expires_at: '2026-12-16T08:00:00Z'
				},
				{
					id: 102,
					is_current: false,
					ip_address: '198.51.100.22',
					user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15) Firefox/132.0',
					created_at: '2026-12-15T07:00:00Z',
					last_activity_at: '2026-12-15T09:30:00Z',
					expires_at: '2026-12-16T07:00:00Z'
				},
				{
					id: 103,
					is_current: false,
					ip_address: '192.0.2.88',
					user_agent: 'curl/8.7.1',
					created_at: '2026-12-15T06:00:00Z',
					last_activity_at: '2026-12-15T09:00:00Z',
					expires_at: '2026-12-16T06:00:00Z'
				}
			]
		});
		vi.mocked(revokeOtherSessions).mockResolvedValue({ ok: true, revoked_count: 1 });

		render(Settings);
		const card = screen.getByTestId('active-sessions-card');
		await waitFor(() => {
			expect(within(card).getAllByTestId('active-session-row')).toHaveLength(3);
		});
		expect(within(card).getByTestId('active-sessions-policy')).toHaveTextContent('Idle timeout: 1h');
		expect(within(card).getByTestId('current-session-badge')).toHaveTextContent('Current');
		expect(within(card).getByText('Chrome on Linux')).toBeTruthy();
		expect(within(card).getByText('Firefox on macOS')).toBeTruthy();
		expect(within(card).getByText('curl')).toBeTruthy();
		expect(within(card).queryByTestId('revoke-session-btn-101')).toBeNull();

		await fireEvent.click(within(card).getByTestId('revoke-session-btn-102'));
		await waitFor(() => {
			expect(vi.mocked(revokeSession)).toHaveBeenCalledWith(102);
		});
		expect(within(card).getAllByTestId('active-session-row')).toHaveLength(2);

		await fireEvent.click(within(card).getByTestId('revoke-other-sessions-btn'));
		await waitFor(() => {
			expect(vi.mocked(revokeOtherSessions)).toHaveBeenCalledTimes(1);
		});
		expect(within(card).getAllByTestId('active-session-row')).toHaveLength(1);
		expect(within(card).getByTestId('active-sessions-success')).toHaveTextContent('Signed out 1 other session.');
	});
});
