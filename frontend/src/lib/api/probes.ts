// Typed client for Suar's active endpoint & TLS probes API (/api/v1/probes).

import { API_BASE, notifyUnauthorizedIfSessionExpired } from '$lib/api/client';

export type ProbeType = 'http' | 'https' | 'tls' | 'tcp';
export type ProbeStatus = 'unknown' | 'up' | 'degraded' | 'down';
export type ProbeHTTPMethod = 'GET' | 'HEAD';
export type ProbeSLAWindowKey = '24h' | '7d' | '30d';
export type SecurityAuditMode = 'off' | 'passive' | 'full';
export type SecurityGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type SecurityFindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SecurityHeaderStatus = 'pass' | 'warn' | 'fail' | 'info';
export type SecurityDriftSeverity = 'high' | 'medium' | 'low';

export interface ProbeSecurityFinding {
	code: string;
	category: string;
	severity: SecurityFindingSeverity;
	title: string;
	detail: string;
	remediation: string;
}

export interface ProbeSecurityTLSSummary {
	applicable: boolean;
	negotiated_version?: string;
	cipher_suite?: string;
	weak_cipher: boolean;
	legacy_tls_checked: boolean;
	legacy_tls_accepted: boolean;
	legacy_tls_version?: string;
	legacy_tls_cipher?: string;
	verified: boolean;
	verification_skipped: boolean;
	chain_complete: boolean;
	subject_cn?: string;
	issuer_cn?: string;
	key_algorithm?: string;
	signature_algorithm?: string;
	not_after?: string;
	days_remaining?: number;
}

export interface ProbeSecurityHeaderCheck {
	name: string;
	status: SecurityHeaderStatus;
	value?: string;
	note?: string;
}

export interface ProbeSecurityHeaderSummary {
	applicable: boolean;
	https_upgraded?: boolean | null;
	checks: ProbeSecurityHeaderCheck[];
}

export interface ProbeSecurityDriftEntry {
	field: string;
	previous: string;
	current: string;
	severity: SecurityDriftSeverity;
}

export interface ProbeSecuritySnapshot {
	probe_id: number;
	grade: SecurityGrade;
	score: number;
	tls_summary: ProbeSecurityTLSSummary;
	header_summary: ProbeSecurityHeaderSummary;
	findings: ProbeSecurityFinding[];
	baseline_hash: string;
	baseline_posture: Record<string, unknown>;
	drift_detected: boolean;
	drift_summary: ProbeSecurityDriftEntry[];
	audited_at: string;
	updated_at: string;
}

export interface ProbeSecurityResponse {
	probe_id: number;
	security_audit_mode: SecurityAuditMode;
	audited: boolean;
	snapshot: ProbeSecuritySnapshot | null;
}

export interface ProbeResult {
	id: number;
	probeId: number;
	status: Exclude<ProbeStatus, 'unknown'>;
	latencyMs: number;
	httpStatus: number | null;
	tlsNotBefore: string | null;
	tlsNotAfter: string | null;
	tlsIssuer: string;
	tlsSubject: string;
	tlsSans: string[];
	tlsDaysRemaining: number | null;
	errorCode: string;
	errorMessage: string;
	inMaintenance?: boolean;
	checkedAt: string;
}

export interface ProbeSLAWindow {
	uptime_pct: number | null;
	total_checks: number;
	up_checks: number;
	degraded_checks: number;
	down_checks: number;
	maintenance_checks: number;
	avg_latency_ms: number | null;
	max_latency_ms: number | null;
}

export interface ProbeHourlyBucket {
	bucket_start: string;
	total_checks: number;
	up_checks: number;
	degraded_checks: number;
	down_checks: number;
	maintenance_checks: number;
	uptime_pct: number | null;
	avg_latency_ms: number | null;
	max_latency_ms: number | null;
}

export interface ProbeSLAResponse {
	probe_id: number;
	enabled: boolean;
	sla_24h: number | null;
	sla_7d: number | null;
	sla_30d: number | null;
	window_24h: ProbeSLAWindow;
	window_7d: ProbeSLAWindow;
	window_30d: ProbeSLAWindow;
	hourly_buckets: ProbeHourlyBucket[];
}

export interface EndpointProbe {
	id: number;
	name: string;
	probeType: ProbeType;
	target: string;
	serverId: number | null;
	groupId: number | null;
	intervalSec: number;
	timeoutMs: number;
	httpMethod: ProbeHTTPMethod;
	expectedStatusMin: number;
	expectedStatusMax: number;
	followRedirects: boolean;
	tlsVerify: boolean;
	tlsWarnDays: number;
	tlsCritDays: number;
	sniServerName: string;
	enabled: boolean;
	lastStatus: ProbeStatus;
	lastCheckedAt: string | null;
	lastLatencyMs: number | null;
	lastHttpStatus: number | null;
	lastTlsNotAfter: string | null;
	lastErrorCode: string;
	lastErrorMessage: string;
	security_audit_mode?: SecurityAuditMode;
	security_grade?: SecurityGrade | null;
	security_score?: number | null;
	security_drift_detected?: boolean;
	security_audited_at?: string | null;
	createdAt: string;
	updatedAt: string;
	sla_24h?: number | null;
	sla_7d?: number | null;
	sla_30d?: number | null;
	history: ProbeResult[];
}

export interface ProbeWriteInput {
	name: string;
	probeType: ProbeType;
	target: string;
	serverId?: number | null;
	groupId?: number | null;
	intervalSec?: number;
	timeoutMs?: number;
	httpMethod?: ProbeHTTPMethod;
	expectedStatusMin?: number;
	expectedStatusMax?: number;
	followRedirects?: boolean;
	tlsVerify?: boolean;
	tlsWarnDays?: number;
	tlsCritDays?: number;
	sniServerName?: string;
	enabled?: boolean;
	security_audit_mode?: SecurityAuditMode;
}

export interface ProbeListParams {
	historyLimit?: number;
	serverId?: number;
	groupId?: number;
}

export interface ProbeRunResponse {
	probe: EndpointProbe;
	result: ProbeResult;
}

/** Error raised by /api/v1/probes endpoints carrying HTTP status, code, and optional Retry-After seconds. */
export class ProbeApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly retryAfterSeconds: number | null = null
	) {
		super(message);
		this.name = 'ProbeApiError';
	}
}

export type FetchFn = typeof fetch;

function parseRetryAfterHeader(header: string | null): number | null {
	if (!header) return null;
	const trimmed = header.trim();
	if (!/^\d+$/.test(trimmed)) return null;
	const n = Number(trimmed);
	return Number.isFinite(n) && n > 0 ? Math.ceil(n) : null;
}

async function parseProbeError(path: string, res: Response): Promise<ProbeApiError> {
	const body: unknown = await res.json().catch(() => null);
	let code = 'http_error';
	let message = `HTTP ${res.status}`;
	let retryAfter = parseRetryAfterHeader(res.headers.get('Retry-After'));

	if (typeof body === 'object' && body !== null) {
		const rawErr = 'error' in body ? body.error : undefined;
		if (typeof rawErr === 'object' && rawErr !== null) {
			if ('code' in rawErr && typeof rawErr.code === 'string') code = rawErr.code;
			if ('message' in rawErr && typeof rawErr.message === 'string') message = rawErr.message;
			if (
				retryAfter === null &&
				'retryAfterSeconds' in rawErr &&
				typeof rawErr.retryAfterSeconds === 'number' &&
				Number.isFinite(rawErr.retryAfterSeconds) &&
				rawErr.retryAfterSeconds > 0
			) {
				retryAfter = Math.ceil(rawErr.retryAfterSeconds);
			}
		}
	}

	if (res.status === 401) {
		notifyUnauthorizedIfSessionExpired(path, res.status, code);
	}
	return new ProbeApiError(res.status, code, message, retryAfter);
}

async function probeRequest<T>(
	path: string,
	init?: RequestInit,
	fetchFn: FetchFn = fetch
): Promise<T> {
	const headers = new Headers(init?.headers);
	if (init?.body !== undefined && !headers.has('Content-Type')) {
		headers.set('Content-Type', 'application/json');
	}
	let res: Response;
	try {
		res = await fetchFn(`${API_BASE}${path}`, {
			credentials: 'same-origin',
			...init,
			headers
		});
	} catch (err) {
		const msg = err instanceof Error && err.message ? err.message : 'Unable to reach Suar API.';
		throw new ProbeApiError(0, 'network_error', msg);
	}
	if (!res.ok) {
		throw await parseProbeError(path, res);
	}
	if (res.status === 204) {
		return undefined as T;
	}
	return (await res.json()) as T;
}

export function formatProbeApiError(err: unknown, fallback = 'Probe request failed.'): string {
	if (err instanceof ProbeApiError) {
		if (err.code === 'already_exists') {
			return 'A probe with this name already exists.';
		}
		if (err.status === 409) {
			return err.message || 'A probe with this name already exists.';
		}
		if (err.status === 429) {
			return err.retryAfterSeconds
				? `Rate limited. Retry in ${err.retryAfterSeconds}s.`
				: 'Rate limited. Please wait before running this probe again.';
		}
		if (err.code === 'forbidden' || err.status === 403) {
			return err.message || 'You do not have permission for this probe scope.';
		}
		return err.message || fallback;
	}
	if (err instanceof Error && err.message.trim() !== '') {
		return err.message;
	}
	return fallback;
}

export function hasProbeSecurityIssue(
	probe: Pick<EndpointProbe, 'security_grade' | 'security_drift_detected'>
): boolean {
	return (
		probe.security_grade === 'D' ||
		probe.security_grade === 'F' ||
		Boolean(probe.security_drift_detected)
	);
}

export function formatSecurityAuditMode(mode: SecurityAuditMode | null | undefined): string {
	switch (mode) {
		case 'passive':
			return 'Passive';
		case 'full':
			return 'Full';
		default:
			return 'Off';
	}
}

export function isSecurityAuditModeValidForType(
	probeType: ProbeType,
	mode: SecurityAuditMode
): boolean {
	if (mode === 'off') return true;
	if (mode === 'passive') {
		return probeType === 'http' || probeType === 'https' || probeType === 'tls';
	}
	return probeType === 'https' || probeType === 'tls';
}

export function computeTlsDaysRemaining(
	notAfter: string | null | undefined,
	nowMs: number = Date.now()
): number | null {
	if (!notAfter) return null;
	const ts = Date.parse(notAfter);
	if (!Number.isFinite(ts)) return null;
	return Math.floor((ts - nowMs) / 86_400_000);
}

export function getProbeWindowSLA(
	probe: Pick<EndpointProbe, 'sla_24h' | 'sla_7d' | 'sla_30d'>,
	windowKey: ProbeSLAWindowKey
): number | null {
	switch (windowKey) {
		case '24h':
			return probe.sla_24h ?? null;
		case '7d':
			return probe.sla_7d ?? null;
		case '30d':
			return probe.sla_30d ?? null;
	}
}

export function formatProbeStatus(status: ProbeStatus): string {
	switch (status) {
		case 'up':
			return 'Up';
		case 'degraded':
			return 'Degraded';
		case 'down':
			return 'Down';
		default:
			return 'Pending';
	}
}

export async function listProbes(
	params: ProbeListParams = {},
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<EndpointProbe[]> {
	const qs = new URLSearchParams();
	if (params.historyLimit !== undefined) {
		qs.set('history_limit', String(params.historyLimit));
	}
	if (params.serverId !== undefined) {
		qs.set('server_id', String(params.serverId));
	}
	if (params.groupId !== undefined) {
		qs.set('group_id', String(params.groupId));
	}
	const query = qs.toString();
	const path = query ? `/probes?${query}` : '/probes';
	const data = await probeRequest<{ probes: EndpointProbe[] }>(path, init, fetchFn);
	return data.probes ?? [];
}

export async function getProbe(
	id: number,
	limit = 50,
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<EndpointProbe> {
	const data = await probeRequest<{ probe: EndpointProbe }>(
		`/probes/${id}?limit=${encodeURIComponent(String(limit))}`,
		init,
		fetchFn
	);
	return data.probe;
}

export async function createProbe(
	input: ProbeWriteInput,
	fetchFn: FetchFn = fetch
): Promise<EndpointProbe> {
	const data = await probeRequest<{ probe: EndpointProbe }>(
		'/probes',
		{ method: 'POST', body: JSON.stringify(input) },
		fetchFn
	);
	return data.probe;
}

export async function updateProbe(
	id: number,
	input: Partial<ProbeWriteInput>,
	fetchFn: FetchFn = fetch
): Promise<EndpointProbe> {
	const data = await probeRequest<{ probe: EndpointProbe }>(
		`/probes/${id}`,
		{ method: 'PUT', body: JSON.stringify(input) },
		fetchFn
	);
	return data.probe;
}

export async function deleteProbe(id: number, fetchFn: FetchFn = fetch): Promise<void> {
	await probeRequest<void>(`/probes/${id}`, { method: 'DELETE' }, fetchFn);
}

export async function runProbeNow(id: number, fetchFn: FetchFn = fetch): Promise<ProbeRunResponse> {
	return probeRequest<ProbeRunResponse>(`/probes/${id}/run`, { method: 'POST' }, fetchFn);
}

export async function getProbeSLA(
	id: number,
	hours = 168,
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<ProbeSLAResponse> {
	return probeRequest<ProbeSLAResponse>(
		`/probes/${id}/sla?hours=${encodeURIComponent(String(hours))}`,
		init,
		fetchFn
	);
}

export async function pauseProbe(id: number, fetchFn: FetchFn = fetch): Promise<EndpointProbe> {
	const data = await probeRequest<{ probe: EndpointProbe }>(
		`/probes/${id}/pause`,
		{ method: 'POST' },
		fetchFn
	);
	return data.probe;
}

export async function resumeProbe(id: number, fetchFn: FetchFn = fetch): Promise<EndpointProbe> {
	const data = await probeRequest<{ probe: EndpointProbe }>(
		`/probes/${id}/resume`,
		{ method: 'POST' },
		fetchFn
	);
	return data.probe;
}

export async function getProbeSecurity(
	id: number,
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<ProbeSecurityResponse> {
	return probeRequest<ProbeSecurityResponse>(`/probes/${id}/security`, init, fetchFn);
}

export async function acceptProbeSecurityBaseline(
	id: number,
	fetchFn: FetchFn = fetch
): Promise<ProbeSecurityResponse> {
	return probeRequest<ProbeSecurityResponse>(
		`/probes/${id}/security/baseline`,
		{ method: 'POST', body: JSON.stringify({}) },
		fetchFn
	);
}
