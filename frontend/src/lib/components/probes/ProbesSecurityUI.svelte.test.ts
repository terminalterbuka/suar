import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import {
	acceptProbeSecurityBaseline,
	createProbe,
	getProbeSecurity,
	listProbes,
	type EndpointProbe
} from '$lib/api/probes';
import ProbeModal from './ProbeModal.svelte';
import ProbesPanel from './ProbesPanel.svelte';

vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		listProbes: vi.fn(),
		getProbeSecurity: vi.fn(),
		acceptProbeSecurityBaseline: vi.fn(),
		createProbe: vi.fn(),
		updateProbe: vi.fn()
	};
});

function makeProbe(overrides: Partial<EndpointProbe> = {}): EndpointProbe {
	return {
		id: 1,
		name: 'Edge API',
		probeType: 'https',
		target: 'https://edge.example.com/health',
		serverId: null,
		groupId: null,
		intervalSec: 300,
		timeoutMs: 5000,
		httpMethod: 'GET',
		expectedStatusMin: 200,
		expectedStatusMax: 399,
		followRedirects: true,
		tlsVerify: true,
		tlsWarnDays: 30,
		tlsCritDays: 7,
		sniServerName: '',
		enabled: true,
		lastStatus: 'up',
		lastCheckedAt: '2026-12-31T07:00:00Z',
		lastLatencyMs: 30,
		lastHttpStatus: 200,
		lastTlsNotAfter: '2027-03-31T00:00:00Z',
		lastErrorCode: '',
		lastErrorMessage: '',
		security_audit_mode: 'off',
		security_grade: null,
		security_score: null,
		security_drift_detected: false,
		security_audited_at: null,
		createdAt: '2026-12-30T00:00:00Z',
		updatedAt: '2026-12-31T07:00:00Z',
		sla_24h: 100,
		sla_7d: 100,
		sla_30d: 100,
		history: [],
		...overrides
	};
}

describe('ProbesPanel Security column, Security Issues filter, and baseline sync', () => {
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('renders Off, Pending, Grade A-F, and Drift pill and filters accurately with Security Issues', async () => {
		const probes: EndpointProbe[] = [
			makeProbe({ id: 1, name: 'Off Probe', security_audit_mode: 'off', security_grade: null }),
			makeProbe({ id: 2, name: 'Pending Probe', security_audit_mode: 'passive', security_grade: null }),
			makeProbe({ id: 3, name: 'Healthy A', security_audit_mode: 'full', security_grade: 'A', security_score: 100 }),
			makeProbe({
				id: 4,
				name: 'Drifted B',
				security_audit_mode: 'full',
				security_grade: 'B',
				security_score: 80,
				security_drift_detected: true
			}),
			makeProbe({
				id: 5,
				name: 'Weak F',
				security_audit_mode: 'full',
				security_grade: 'F',
				security_score: 35,
				security_drift_detected: false
			})
		];
		vi.mocked(listProbes).mockResolvedValue(probes);
		vi.mocked(getProbeSecurity).mockResolvedValue({
			probe_id: 4,
			security_audit_mode: 'full',
			audited: true,
			snapshot: {
				probe_id: 4,
				grade: 'B',
				score: 80,
				tls_summary: {
					applicable: true,
					negotiated_version: 'TLS 1.3',
					weak_cipher: false,
					legacy_tls_checked: true,
					legacy_tls_accepted: false,
					verified: true,
					verification_skipped: false,
					chain_complete: true
				},
				header_summary: { applicable: true, checks: [] },
				findings: [],
				baseline_hash: 'oldhash123456',
				baseline_posture: {},
				drift_detected: true,
				drift_summary: [{ field: 'headers.strict_transport_security', previous: 'strong', current: 'missing', severity: 'high' }],
				audited_at: '2026-12-31T07:00:00Z',
				updated_at: '2026-12-31T07:00:00Z'
			}
		});
		vi.mocked(acceptProbeSecurityBaseline).mockResolvedValue({
			probe_id: 4,
			security_audit_mode: 'full',
			audited: true,
			snapshot: {
				probe_id: 4,
				grade: 'B',
				score: 80,
				tls_summary: {
					applicable: true,
					negotiated_version: 'TLS 1.3',
					weak_cipher: false,
					legacy_tls_checked: true,
					legacy_tls_accepted: false,
					verified: true,
					verification_skipped: false,
					chain_complete: true
				},
				header_summary: { applicable: true, checks: [] },
				findings: [],
				baseline_hash: 'newhash999999',
				baseline_posture: {},
				drift_detected: false,
				drift_summary: [],
				audited_at: '2026-12-31T07:00:00Z',
				updated_at: '2026-12-31T07:05:00Z'
			}
		});

		render(ProbesPanel, {
			props: { canRead: true, canManage: true, canUseGlobal: true }
		});

		expect(await screen.findByTestId('probe-row-1')).toBeInTheDocument();
		expect(screen.getByTestId('probe-security-cell-1')).toHaveTextContent('Off');
		expect(screen.getByTestId('probe-security-cell-2')).toHaveTextContent('Pending');
		expect(screen.getByTestId('probe-security-cell-3')).toHaveTextContent('A');
		expect(screen.getByTestId('probe-security-cell-4')).toHaveTextContent('B');
		expect(screen.getByTestId('probe-drift-pill-4')).toHaveTextContent('Drift');
		expect(screen.getByTestId('probe-security-cell-5')).toHaveTextContent('F');

		// Filter by Security Issues -> only Drifted B (id 4) and Weak F (id 5) remain visible.
		const filterBtn = screen.getByTestId('filter-security-issues');
		expect(filterBtn).toHaveTextContent('2');
		await fireEvent.click(filterBtn);

		expect(screen.queryByTestId('probe-row-1')).not.toBeInTheDocument();
		expect(screen.queryByTestId('probe-row-2')).not.toBeInTheDocument();
		expect(screen.queryByTestId('probe-row-3')).not.toBeInTheDocument();
		expect(screen.getByTestId('probe-row-4')).toBeInTheDocument();
		expect(screen.getByTestId('probe-row-5')).toBeInTheDocument();

		// Open Security modal from grade badge button and Accept as Baseline -> removes Drift pill & row leaves Security Issues filter!
		await fireEvent.click(screen.getByTestId('probe-security-btn-4'));
		const acceptBtn = await screen.findByTestId('accept-security-baseline-btn');
		await fireEvent.click(acceptBtn);

		await waitFor(() => {
			expect(acceptProbeSecurityBaseline).toHaveBeenCalledWith(4);
			expect(screen.queryByTestId('probe-row-4')).not.toBeInTheDocument();
		});
		expect(screen.getByTestId('probe-row-5')).toBeInTheDocument();
	});
});

describe('ProbeModal security_audit_mode compatibility', () => {
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('adapts security_audit_mode options and auto-resets when switching probe type (https -> http -> tcp)', async () => {
		vi.mocked(createProbe).mockResolvedValue(makeProbe({ id: 9, probeType: 'tcp', security_audit_mode: 'off' }));

		render(ProbeModal, {
			props: {
				modal: { kind: 'create' },
				servers: [],
				groups: [],
				canUseGlobal: true,
				onClose: vi.fn(),
				onSuccess: vi.fn()
			}
		});

		const typeCombo = screen.getByRole('combobox', { name: 'Probe type' });
		const auditCombo = screen.getByRole('combobox', { name: 'Security Audit' });

		// Default create (https) suggests passive; switching to full works for https.
		expect(auditCombo).toHaveTextContent('Passive — TLS & Headers');
		await fireEvent.click(auditCombo);
		await fireEvent.click(await screen.findByRole('option', { name: 'Full — + Legacy TLS 1.0/1.1' }));
		expect(auditCombo).toHaveTextContent('Full — + Legacy TLS 1.0/1.1');

		// Switch probe type from https -> http: full auto-resets to passive, and Full option is disabled.
		await fireEvent.click(typeCombo);
		await fireEvent.click(await screen.findByRole('option', { name: 'HTTP' }));
		expect(auditCombo).toHaveTextContent('Passive — HTTPS Redirect & Headers');

		await fireEvent.click(auditCombo);
		const disabledFullOpt = await screen.findByRole('option', {
			name: 'Full — + Legacy TLS 1.0/1.1 (HTTPS/TLS only)'
		});
		expect(disabledFullOpt).toBeDisabled();
		await fireEvent.click(auditCombo);

		// Switch probe type from http -> tcp: security audit resets to Off and combobox is disabled.
		await fireEvent.click(typeCombo);
		await fireEvent.click(await screen.findByRole('option', { name: 'TCP port' }));
		expect(auditCombo).toBeDisabled();
		expect(auditCombo).toHaveTextContent('Off');

		// Submit TCP probe -> payload sends security_audit_mode: 'off'.
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'DB TCP' } });
		await fireEvent.input(screen.getByLabelText('Target (host:port)'), { target: { value: 'db.example.com:5432' } });
		await fireEvent.click(screen.getByTestId('probe-modal-submit'));

		await waitFor(() => {
			expect(createProbe).toHaveBeenCalledWith(
				expect.objectContaining({
					probeType: 'tcp',
					security_audit_mode: 'off'
				})
			);
		});
	});

	it('hydrates existing security_audit_mode in edit mode', () => {
		render(ProbeModal, {
			props: {
				modal: {
					kind: 'edit',
					probe: makeProbe({ probeType: 'tls', target: 'mail.example.com:465', security_audit_mode: 'full' })
				},
				servers: [],
				groups: [],
				canUseGlobal: true,
				onClose: vi.fn(),
				onSuccess: vi.fn()
			}
		});

		const modal = screen.getByRole('dialog');
		expect(within(modal).getByRole('combobox', { name: 'Security Audit' })).toHaveTextContent(
			'Full — + Legacy TLS 1.0/1.1'
		);
	});
});
