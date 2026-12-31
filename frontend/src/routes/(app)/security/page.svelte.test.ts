import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	getFleetSecurityPosture,
	getServerSecurity,
	type FleetSecurityPostureResponse
} from '$lib/api/security';
import SecurityPage from './+page.svelte';

vi.mock('$app/state', () => ({
	page: {
		url: new URL('https://suar.local/security'),
		data: {
			user: {
				id: 1,
				username: 'admin',
				role: 'admin',
				permissions: ['servers.read', 'servers.connect', 'servers.update']
			}
		}
	}
}));

vi.mock('$lib/api/security', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/security')>();
	return {
		...actual,
		getFleetSecurityPosture: vi.fn(),
		getServerSecurity: vi.fn()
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
		servers_reboot_required: 2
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
			security_audited_at: '2026-12-31T08:00:00Z'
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
			security_audited_at: '2026-12-31T08:05:00Z'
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
			security_audited_at: '2026-12-31T08:10:00Z'
		}
	]
};

describe('/security page', () => {
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('renders 4 KPI cards, Hardening Posture tab with Needs Attention filter, and Patch & Reboot Exposure tab sorted by highest exposure', async () => {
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
		expect(screen.getByTestId('kpi-open-findings')).toHaveTextContent('1');
		expect(screen.getByTestId('kpi-security-patches')).toHaveTextContent('15');
		expect(screen.getByTestId('kpi-reboot-exposure')).toHaveTextContent('2');

		// Tab 1: Hardening Posture shows restricted badge and raw score hint
		expect(screen.getByTestId('hardening-row-10')).toHaveTextContent('2 restricted');
		expect(screen.getByTestId('hardening-row-30')).toHaveTextContent('raw 60');

		// Needs Attention filter narrows to db-01 only
		await fireEvent.click(screen.getByTestId('filter-needs-attention'));
		expect(screen.getByTestId('hardening-row-10')).toBeTruthy();
		expect(screen.queryByTestId('hardening-row-20')).toBeNull();
		expect(screen.queryByTestId('hardening-row-30')).toBeNull();

		// Tab 2: Patch & Reboot Exposure sorts oldest reboot first (db-01 10d -> edge-01 2d -> web-01)
		await fireEvent.click(screen.getByTestId('security-tab-patches'));
		const patchCard = await screen.findByTestId('security-patches-table-card');
		const rows = within(patchCard).getAllByTestId(/^patch-row-/);
		expect(rows.map((r) => r.getAttribute('data-testid'))).toEqual([
			'patch-row-10',
			'patch-row-30',
			'patch-row-20'
		]);
		expect(rows[0]).toHaveTextContent('Reboot required · 10d');
		expect(rows[0]).toHaveTextContent('12 pending');
		expect(rows[2]).toHaveTextContent('Up to date');

		// Inspect opens ServerSecurityModal
		await fireEvent.click(screen.getByTestId('inspect-patch-10'));
		expect(await screen.findByTestId('server-security-modal')).toBeTruthy();
	});
});
