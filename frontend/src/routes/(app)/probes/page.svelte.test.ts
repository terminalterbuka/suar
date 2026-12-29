import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import {
	listGroups,
	listServers,
	type CurrentUserWithPermissions,
	type ServerResponse
} from '$lib/api/client';
import { listProbes } from '$lib/api/probes';
import {
	checkCertificate,
	createCertificate,
	deleteCertificate,
	listCertificates,
	updateCertificate
} from '$lib/certificates/client';
import type { Certificate, CertificateListResponse } from '$lib/certificates/types';
import ProbesPage from './+page.svelte';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
	user: null as CurrentUserWithPermissions | null,
	search: ''
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		},
		get url() {
			return new URL(`https://suar.local/probes${mocks.search}`);
		}
	}
}));
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listServers: vi.fn(),
		listGroups: vi.fn().mockResolvedValue([])
	};
});
vi.mock('$lib/api/probes', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/probes')>();
	return {
		...actual,
		listProbes: vi.fn().mockResolvedValue([])
	};
});
vi.mock('$lib/certificates/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/certificates/client')>();
	return {
		...actual,
		listCertificates: vi.fn(),
		createCertificate: vi.fn(),
		updateCertificate: vi.fn(),
		deleteCertificate: vi.fn(),
		checkCertificate: vi.fn()
	};
});

function makeCert(overrides: Partial<Certificate> = {}): Certificate {
	return {
		id: 1,
		name: 'api.example.com',
		host: 'api.example.com',
		port: 443,
		sni: null,
		serverId: 7,
		serverName: 'web-01',
		enabled: true,
		warningDays: 30,
		criticalDays: 7,
		status: 'valid',
		subject: 'api.example.com',
		issuer: "Let's Encrypt R3",
		sans: ['api.example.com', '*.example.com'],
		notBefore: '2026-10-01T00:00:00Z',
		notAfter: '2027-01-30T00:00:00Z',
		daysRemaining: 48,
		chainValid: true,
		fingerprintSha256: 'AA:BB:CC:DD',
		lastError: null,
		lastCheckedAt: '2026-12-13T12:00:00Z',
		lastAlertState: 'valid',
		lastAlertedAt: null,
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-13T12:00:00Z',
		...overrides
	};
}

function makeListResponse(certs: Certificate[] = [makeCert()]): CertificateListResponse {
	const summary = { total: certs.length, valid: 0, expiring: 0, expired: 0, error: 0, pending: 0 };
	for (const c of certs) {
		summary[c.status] += 1;
	}
	return { summary, certificates: certs };
}

const sampleServers: ServerResponse[] = [
	{
		id: 7,
		name: 'web-01',
		hostname: '10.0.0.7',
		port: 22,
		username: 'root',
		authMethod: 'password',
		credentialStatus: 'ok',
		hostKeyStatus: 'trusted',
		hostKeyAddedAt: null,
		os: 'Ubuntu',
		kernel: null,
		architecture: 'x86_64',
		remoteHostname: null,
		status: 'reachable',
		lastTestedAt: null,
		createdAt: '2026-01-01T00:00:00Z',
		updatedAt: '2026-01-01T00:00:00Z'
	}
];

beforeEach(() => {
	mocks.search = '';
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['alerts.read', 'servers.read', 'servers.update'],
		accessScope: 'all'
	};
	vi.mocked(goto).mockReset();
	vi.mocked(listServers).mockReset().mockResolvedValue(sampleServers);
	vi.mocked(listGroups).mockReset().mockResolvedValue([]);
	vi.mocked(listProbes).mockReset().mockResolvedValue([]);
	vi.mocked(listCertificates).mockReset().mockResolvedValue(
		makeListResponse([
			makeCert({ id: 1, name: 'api.example.com', status: 'valid', daysRemaining: 48 }),
			makeCert({
				id: 2,
				name: 'auth.example.com',
				host: 'auth.example.com',
				status: 'expiring',
				daysRemaining: 12,
				serverId: null,
				serverName: null
			}),
			makeCert({
				id: 3,
				name: 'broken.example.com',
				host: 'broken.example.com',
				status: 'error',
				daysRemaining: null,
				chainValid: false,
				lastError: 'x509: certificate signed by unknown authority',
				serverId: null,
				serverName: null
			})
		])
	);
	vi.mocked(createCertificate).mockReset();
	vi.mocked(updateCertificate).mockReset();
	vi.mocked(deleteCertificate).mockReset();
	vi.mocked(checkCertificate).mockReset();
});

describe('/probes page', () => {
	it('opens directly on TLS Inventory when ?tab=tls is present and renders title', async () => {
		mocks.search = '?tab=tls';
		render(ProbesPage);

		expect(screen.getByRole('heading', { name: /Probes & TLS Certificates/i })).toBeTruthy();
		await waitFor(() => expect(screen.getByText('api.example.com')).toBeTruthy());
		expect(screen.getByTestId('tab-tls-inventory')).toHaveAttribute('aria-selected', 'true');
	});

	it('renders summary strip, table rows, linked server link, and search filter', async () => {
		render(ProbesPage);
		await fireEvent.click(screen.getByTestId('tab-tls-inventory'));
		await waitFor(() => expect(screen.getByText('api.example.com')).toBeTruthy());

		const summaryEl = screen.getByTestId('certificates-summary');
		expect(summaryEl).toHaveTextContent('Total');
		expect(summaryEl).toHaveTextContent('3');
		expect(summaryEl).toHaveTextContent('Valid');
		expect(summaryEl).toHaveTextContent('Expiring soon');
		expect(summaryEl).toHaveTextContent('Expired / Error');

		expect(screen.getByText('48d')).toBeTruthy();
		expect(screen.getByText('12d')).toBeTruthy();
		expect(screen.getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/servers/7');

		await fireEvent.input(screen.getByLabelText('Search certificates'), {
			target: { value: 'broken' }
		});
		expect(screen.queryByText('api.example.com')).toBeNull();
		expect(screen.getByText('broken.example.com')).toBeTruthy();
	});

	it('enforces RBAC: hides Add certificate and mutation menu items for viewer role', async () => {
		mocks.user = {
			id: 4,
			username: 'viewer',
			role: 'viewer',
			createdAt: '2026-01-01T00:00:00Z',
			permissions: ['alerts.read', 'servers.read'],
			accessScope: 'all'
		};

		render(ProbesPage);
		await fireEvent.click(screen.getByTestId('tab-tls-inventory'));
		await waitFor(() => expect(screen.getByText('api.example.com')).toBeTruthy());

		expect(screen.queryByTestId('add-certificate-btn')).toBeNull();
		expect(listServers).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByTestId('cert-actions-1'));
		expect(screen.getByRole('menuitem', { name: 'Details' })).toBeTruthy();
		expect(screen.queryByRole('menuitem', { name: 'Check now' })).toBeNull();
		expect(screen.queryByRole('menuitem', { name: 'Edit' })).toBeNull();
		expect(screen.queryByRole('menuitem', { name: 'Delete' })).toBeNull();
	});

	it('supports adding, editing, inspecting details, checking, and deleting certificates', async () => {
		const createdCert = makeCert({ id: 9, name: 'new.example.com', host: 'new.example.com', status: 'pending', daysRemaining: null });
		vi.mocked(createCertificate).mockResolvedValue(createdCert);
		vi.mocked(updateCertificate).mockResolvedValue(makeCert({ id: 1, name: 'api-prod' }));
		vi.mocked(checkCertificate).mockResolvedValue(makeCert({ id: 3, status: 'valid', daysRemaining: 88, chainValid: true, lastError: null }));
		vi.mocked(deleteCertificate).mockResolvedValue(undefined);

		render(ProbesPage);
		await fireEvent.click(screen.getByTestId('tab-tls-inventory'));
		await waitFor(() => expect(screen.getByText('api.example.com')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('add-certificate-btn'));
		const modal = screen.getByTestId('certificate-modal');
		await fireEvent.input(within(modal).getByLabelText('Name'), { target: { value: 'new.example.com' } });
		await fireEvent.input(within(modal).getByLabelText('Host'), { target: { value: 'new.example.com' } });
		await fireEvent.click(within(modal).getByRole('button', { name: 'Save certificate' }));

		await waitFor(() =>
			expect(createCertificate).toHaveBeenCalledWith(
				expect.objectContaining({ name: 'new.example.com', host: 'new.example.com', port: 443 })
			)
		);

		await fireEvent.click(screen.getByTestId('cert-actions-3'));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Details' }));
		const detailModal = screen.getByTestId('certificate-detail-modal');
		expect(within(detailModal).getByTestId('certificate-detail-fingerprint')).toHaveTextContent('AA:BB:CC:DD');
		expect(within(detailModal).getByTestId('certificate-detail-error')).toHaveTextContent('unknown authority');
		expect(within(detailModal).getByTestId('certificate-detail-sans')).toHaveTextContent('*.example.com');

		await fireEvent.click(within(detailModal).getByRole('button', { name: 'Check now' }));
		await waitFor(() => expect(checkCertificate).toHaveBeenCalledWith(3));
		await fireEvent.click(within(detailModal).getByRole('button', { name: 'Close' }));

		await fireEvent.click(screen.getByTestId('cert-actions-1'));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Edit' }));
		const editModal = screen.getByTestId('certificate-modal');
		await fireEvent.input(within(editModal).getByLabelText('Name'), { target: { value: 'api-prod' } });
		await fireEvent.click(within(editModal).getByRole('button', { name: 'Save changes' }));
		await waitFor(() => expect(updateCertificate).toHaveBeenCalledWith(1, expect.objectContaining({ name: 'api-prod' })));

		await fireEvent.click(screen.getByTestId('cert-actions-2'));
		await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
		const deleteDialog = screen.getByTestId('certificate-delete-dialog');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(deleteCertificate).toHaveBeenCalledWith(2));
	});
});
