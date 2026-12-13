import { ApiError, fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	Certificate,
	CertificateListResponse,
	CertificateStatus,
	CreateCertificateInput,
	UpdateCertificateInput
} from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return options?.signal ? { signal: options.signal } : undefined;
}

/** Lists scoped SSL/TLS certificates and status summary counts. */
export function listCertificates(
	params: { serverId?: number } = {},
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<CertificateListResponse> {
	const query = new URLSearchParams();
	if (typeof params.serverId === 'number' && Number.isFinite(params.serverId) && params.serverId > 0) {
		query.set('serverId', String(params.serverId));
	}
	const qs = query.toString();
	return fetchApi<CertificateListResponse>(`/certificates${qs ? `?${qs}` : ''}`, fetchFn, {
		init: signalInit(options)
	});
}

/** Fetches one SSL/TLS certificate by ID. */
export async function getCertificate(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<Certificate> {
	const res = await fetchApi<{ certificate: Certificate }>(
		`/certificates/${encodeURIComponent(id)}`,
		fetchFn,
		{ init: signalInit(options) }
	);
	return res.certificate;
}

/** Creates a new SSL/TLS monitoring target. */
export async function createCertificate(
	input: CreateCertificateInput,
	fetchFn: Fetch = fetch
): Promise<Certificate> {
	const res = await fetchApi<{ certificate: Certificate }>('/certificates', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
	return res.certificate;
}

/** Updates an existing SSL/TLS monitoring target. */
export async function updateCertificate(
	id: number,
	input: UpdateCertificateInput,
	fetchFn: Fetch = fetch
): Promise<Certificate> {
	const res = await fetchApi<{ certificate: Certificate }>(
		`/certificates/${encodeURIComponent(id)}`,
		fetchFn,
		{
			init: {
				method: 'PATCH',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(input)
			}
		}
	);
	return res.certificate;
}

/** Deletes an SSL/TLS monitoring target. */
export async function deleteCertificate(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<unknown>(`/certificates/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

/** Triggers an immediate on-demand TLS check and returns the updated certificate. */
export async function checkCertificate(id: number, fetchFn: Fetch = fetch): Promise<Certificate> {
	const res = await fetchApi<{ certificate: Certificate }>(
		`/certificates/${encodeURIComponent(id)}/check`,
		fetchFn,
		{ init: { method: 'POST' } }
	);
	return res.certificate;
}

/** Formats certificate status for badge labels. */
export function formatCertificateStatus(status: CertificateStatus | string): string {
	switch (status) {
		case 'valid':
			return 'Valid';
		case 'expiring':
			return 'Expiring';
		case 'expired':
			return 'Expired';
		case 'error':
			return 'Error';
		case 'pending':
			return 'Pending';
		default:
			return 'Unknown';
	}
}

/** Formats remaining days with explicit handling for expired and unknown values. */
export function formatDaysRemaining(days: number | null | undefined): string {
	if (typeof days !== 'number' || !Number.isFinite(days)) return '—';
	if (days < 0) return `${days}d`;
	return `${days}d`;
}

/** Maps certificate API errors into readable messages. */
export function formatCertificateApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		return err.message || fallback;
	}
	return fallback;
}
