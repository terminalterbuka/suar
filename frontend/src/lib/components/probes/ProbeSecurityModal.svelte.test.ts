import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import {
	acceptProbeSecurityBaseline,
	getProbeSecurity,
	ProbeApiError,
	runProbeNow,
	type EndpointProbe,
	type ProbeSecurityResponse
} from '$lib/api/probes';
import ProbeSecurityModal from './ProbeSecurityModal.svelte';

vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		getProbeSecurity: vi.fn(),
		acceptProbeSecurityBaseline: vi.fn(),
		runProbeNow: vi.fn()
	};
});

function makeProbe(overrides: Partial<EndpointProbe> = {}): EndpointProbe {
	return {
		id: 42,
		name: 'Public API',
		probeType: 'https',
		target: 'https://api.example.com/health',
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
		lastLatencyMs: 28,
		lastHttpStatus: 200,
		lastTlsNotAfter: '2027-03-31T00:00:00Z',
		lastErrorCode: '',
		lastErrorMessage: '',
		security_audit_mode: 'full',
		security_grade: 'B',
		security_score: 80,
		security_drift_detected: true,
		security_audited_at: '2026-12-31T07:05:00Z',
		createdAt: '2026-12-30T00:00:00Z',
		updatedAt: '2026-12-31T07:05:00Z',
		history: [],
		...overrides
	};
}

function makeAuditedResponse(overrides: Partial<ProbeSecurityResponse> = {}): ProbeSecurityResponse {
	return {
		probe_id: 42,
		security_audit_mode: 'full',
		audited: true,
		snapshot: {
			probe_id: 42,
			grade: 'B',
			score: 80,
			tls_summary: {
				applicable: true,
				negotiated_version: 'TLS 1.3',
				cipher_suite: 'TLS_AES_128_GCM_SHA256',
				weak_cipher: false,
				legacy_tls_checked: true,
				legacy_tls_accepted: false,
				verified: true,
				verification_skipped: false,
				chain_complete: true,
				subject_cn: 'api.example.com',
				issuer_cn: "Let's Encrypt",
				key_algorithm: 'ECDSA-P256',
				signature_algorithm: 'ECDSA-SHA256',
				not_after: '2027-03-31T00:00:00Z',
				days_remaining: 90
			},
			header_summary: {
				applicable: true,
				https_upgraded: null,
				checks: [
					{ name: 'Strict-Transport-Security', status: 'fail', note: 'missing on HTTPS response' },
					{ name: 'Content-Security-Policy', status: 'pass', value: "default-src 'self'" },
					{ name: 'X-Frame-Options', status: 'pass', value: 'DENY' },
					{ name: 'X-Content-Type-Options', status: 'pass', value: 'nosniff' },
					{ name: 'Referrer-Policy', status: 'pass', value: 'strict-origin-when-cross-origin' },
					{ name: 'Permissions-Policy', status: 'pass', value: 'camera=()' },
					{ name: 'Server / X-Powered-By', status: 'pass' }
				]
			},
			findings: [
				{
					code: 'headers.hsts_missing',
					category: 'headers',
					severity: 'high',
					title: 'Missing Strict-Transport-Security header',
					detail: 'HTTPS response does not send HSTS.',
					remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.'
				}
			],
			baseline_hash: '0123456789abcdef0123456789abcdef',
			baseline_posture: {},
			drift_detected: true,
			drift_summary: [
				{
					field: 'headers.strict_transport_security',
					previous: 'strong',
					current: 'missing',
					severity: 'high'
				}
			],
			audited_at: '2026-12-31T07:05:00Z',
			updated_at: '2026-12-31T07:05:00Z'
		},
		...overrides
	};
}

describe('ProbeSecurityModal', () => {
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('renders unaudited state with Run Check Now for operator/admin and hides it for viewer', async () => {
		vi.mocked(getProbeSecurity).mockResolvedValue({
			probe_id: 42,
			security_audit_mode: 'passive',
			audited: false,
			snapshot: null
		});
		vi.mocked(runProbeNow).mockResolvedValue({
			probe: makeProbe({ security_grade: 'A', security_score: 100, security_drift_detected: false }),
			result: {
				id: 1,
				probeId: 42,
				status: 'up',
				latencyMs: 25,
				httpStatus: 200,
				tlsNotBefore: null,
				tlsNotAfter: null,
				tlsIssuer: '',
				tlsSubject: '',
				tlsSans: [],
				tlsDaysRemaining: null,
				errorCode: '',
				errorMessage: '',
				checkedAt: '2026-12-31T07:06:00Z'
			}
		});

		const onUpdated = vi.fn();
		const { unmount } = render(ProbeSecurityModal, {
			props: {
				probe: makeProbe({ security_audit_mode: 'passive', security_grade: null }),
				canManage: true,
				onClose: vi.fn(),
				onUpdated
			}
		});

		expect(await screen.findByTestId('probe-security-unaudited')).toBeInTheDocument();
		const runBtn = screen.getByTestId('security-run-check-now');
		await fireEvent.click(runBtn);

		await waitFor(() => {
			expect(runProbeNow).toHaveBeenCalledWith(42);
			expect(onUpdated).toHaveBeenCalled();
		});
		unmount();

		// Viewer sees unaudited state without Run Check Now button.
		render(ProbeSecurityModal, {
			props: {
				probe: makeProbe({ security_audit_mode: 'passive', security_grade: null }),
				canManage: false,
				onClose: vi.fn()
			}
		});
		expect(await screen.findByTestId('probe-security-unaudited')).toBeInTheDocument();
		expect(screen.queryByTestId('security-run-check-now')).not.toBeInTheDocument();
	});

	it('renders full TLS, 7 headers, findings, drift banner, and accepts baseline for operator/admin', async () => {
		const initial = makeAuditedResponse();
		const accepted: ProbeSecurityResponse = {
			...initial,
			snapshot: {
				...initial.snapshot!,
				baseline_hash: 'fedcba9876543210fedcba9876543210',
				drift_detected: false,
				drift_summary: []
			}
		};
		vi.mocked(getProbeSecurity).mockResolvedValue(initial);
		vi.mocked(acceptProbeSecurityBaseline).mockResolvedValue(accepted);

		const onUpdated = vi.fn();
		render(ProbeSecurityModal, {
			props: {
				probe: makeProbe(),
				canManage: true,
				onClose: vi.fn(),
				onUpdated
			}
		});

		expect(await screen.findByTestId('probe-security-summary')).toHaveTextContent('80/100');
		expect(screen.getByTestId('probe-security-tls')).toHaveTextContent('TLS 1.3');
		expect(screen.getByTestId('probe-security-tls')).toHaveTextContent('Checked & Disabled');
		expect(screen.getByTestId('probe-security-headers')).toHaveTextContent('Strict-Transport-Security');
		expect(screen.getByTestId('probe-security-headers')).toHaveTextContent('Permissions-Policy');
		expect(screen.getByTestId('probe-security-findings')).toHaveTextContent('Missing Strict-Transport-Security header');
		expect(screen.getByTestId('security-drift-banner')).toHaveTextContent('headers.strict_transport_security');

		await fireEvent.click(screen.getByTestId('accept-security-baseline-btn'));

		await waitFor(() => {
			expect(acceptProbeSecurityBaseline).toHaveBeenCalledWith(42);
			expect(onUpdated).toHaveBeenCalledWith(
				42,
				expect.objectContaining({ security_drift_detected: false, security_grade: 'B', security_score: 80 })
			);
		});
		expect(screen.queryByTestId('security-drift-banner')).not.toBeInTheDocument();
	});

	it('enforces read-only RBAC for viewer (hides Accept as Baseline) and blocks XSS payloads', async () => {
		const xssPayload = '<img src=x onerror=alert(1)>';
		const audited = makeAuditedResponse();
		audited.snapshot!.tls_summary.subject_cn = xssPayload;
		audited.snapshot!.header_summary.checks[1] = {
			name: 'Content-Security-Policy',
			status: 'warn',
			value: xssPayload
		};
		audited.snapshot!.findings[0].detail = `Observed ${xssPayload}`;
		vi.mocked(getProbeSecurity).mockResolvedValue(audited);

		const { container } = render(ProbeSecurityModal, {
			props: {
				probe: makeProbe(),
				canManage: false,
				onClose: vi.fn()
			}
		});

		expect(await screen.findByTestId('security-drift-banner')).toBeInTheDocument();
		// Viewer MUST NOT see Accept as Baseline or Run Check Now.
		expect(screen.queryByTestId('accept-security-baseline-btn')).not.toBeInTheDocument();
		expect(screen.queryByTestId('security-footer-run-check')).not.toBeInTheDocument();

		// Anti-XSS: payload rendered as literal plain text with ZERO <img> elements in DOM.
		expect(container.querySelectorAll('img')).toHaveLength(0);
		expect(screen.getByTestId('probe-security-headers')).toHaveTextContent(xssPayload);
		expect(screen.getByTestId('probe-security-tls')).toHaveTextContent(xssPayload);
	});

	it('shows error banner with retry button on load failure', async () => {
		vi.mocked(getProbeSecurity)
			.mockRejectedValueOnce(new ProbeApiError(500, 'internal_error', 'temporary failure'))
			.mockResolvedValueOnce(makeAuditedResponse());

		render(ProbeSecurityModal, {
			props: {
				probe: makeProbe(),
				canManage: true,
				onClose: vi.fn()
			}
		});

		expect(await screen.findByTestId('probe-security-error')).toHaveTextContent('temporary failure');
		await fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
		expect(await screen.findByTestId('probe-security-summary')).toBeInTheDocument();
	});
});
