// Typed client for Suar's Server Security Posture & Patch/Reboot Exposure API
// (/api/v1/security/posture and /api/v1/servers/{id}/security*).

import { API_BASE, notifyUnauthorizedIfSessionExpired } from './client';

export type SecurityPostureGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type SecurityCheckStatus = 'pass' | 'fail' | 'restricted' | 'info';
export type SecurityFindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SecurityFindingStatus = 'open' | 'waived';
export type SecurityBaselineScope = 'all' | 'posture' | 'persistence';
export type KnownSSHKeyStatus = 'trusted' | 'revoked';
export type AuthorizedKeyStatus = 'trusted' | 'revoked' | 'unclassified';

export interface FleetSecuritySummary {
	total_servers: number;
	audited_servers: number;
	average_score: number | null;
	grade_distribution: Record<SecurityPostureGrade, number>;
	servers_with_open_critical: number;
	servers_with_open_high: number;
	total_security_updates_pending: number;
	servers_reboot_required: number;
	servers_with_security_drift: number;
	servers_with_persistence_drift: number;
	unclassified_authorized_keys: number;
	revoked_keys_present: number;
}

export interface FleetServerPostureRow {
	server_id: number;
	server_name: string;
	hostname: string;
	os: string;
	security_grade: SecurityPostureGrade | null;
	security_score: number | null;
	raw_score: number | null;
	security_open_critical: number;
	security_open_high: number;
	security_restricted_checks: number;
	security_updates_pending: number;
	reboot_required: boolean;
	reboot_required_since: string | null;
	security_audited_at: string | null;
	security_drift_detected: boolean;
	security_persistence_drift: boolean;
	authorized_keys_count: number;
}

export interface FleetSecurityPostureResponse {
	summary: FleetSecuritySummary;
	servers: FleetServerPostureRow[];
}

export interface ServerSecurityCheck {
	code: string;
	category: 'ssh' | 'accounts' | 'firewall' | 'kernel' | 'mac' | 'patches' | string;
	status: SecurityCheckStatus;
	title: string;
	observed?: string;
	expected?: string;
}

export interface ServerSecurityFinding {
	code: string;
	category: string;
	severity: SecurityFindingSeverity;
	status?: SecurityFindingStatus;
	title: string;
	detail: string;
	remediation: string;
}

export interface ServerPatchExposure {
	os_pretty?: string;
	package_manager?: string;
	running_kernel?: string;
	latest_installed_kernel?: string;
	kernel_mismatch: boolean;
	reboot_required: boolean;
	reboot_required_since?: string | null;
	reboot_pending_days: number;
	security_updates: number;
	total_updates: number;
	auto_updates?: string;
	bruteforce_guard?: string;
	proc_restricted: boolean;
}

export interface ServerSecurityWaiver {
	server_id: number;
	finding_code: string;
	reason: string;
	created_by?: number | null;
	expires_at?: string | null;
	created_at: string;
}

export interface PostureDriftEntry {
	field: string;
	previous: string;
	current: string;
	severity: 'critical' | 'high' | 'medium' | 'low';
}

export interface PersistenceItem {
	kind: 'preload' | 'cron' | 'systemd' | 'startup' | string;
	path: string;
	owner?: string;
	sha256: string;
	exec_summary?: string;
}

export interface PersistenceDriftEntry {
	kind: string;
	path: string;
	change: 'added' | 'modified' | 'removed';
	previous_sha256?: string;
	current_sha256?: string;
	severity: 'critical' | 'high' | 'info';
}

export interface ServerAuthorizedKeyEntry {
	server_id?: number;
	os_user: string;
	source_path: string;
	fingerprint_sha256: string;
	key_type: string;
	key_bits: number;
	is_weak: boolean;
	comment?: string;
	options_flags?: string;
	status?: AuthorizedKeyStatus;
	label?: string;
	owner?: string;
	first_seen_at?: string | null;
	last_seen_at?: string | null;
}

export interface KnownSSHKey {
	fingerprint_sha256: string;
	label: string;
	owner?: string;
	status: KnownSSHKeyStatus;
	notes?: string;
	updated_by?: number | null;
	updated_at: string;
}

export interface FleetAuthorizedKeyLocation {
	server_id: number;
	server_name: string;
	os_user: string;
	source_path: string;
	comment?: string;
	options_flags?: string;
	first_seen_at: string;
	last_seen_at: string;
}

export interface FleetAuthorizedKey {
	fingerprint_sha256: string;
	status: AuthorizedKeyStatus;
	label?: string;
	owner?: string;
	notes?: string;
	key_type: string;
	key_bits: number;
	is_weak: boolean;
	server_count: number;
	has_root_access: boolean;
	locations: FleetAuthorizedKeyLocation[];
}

export interface FleetAuthorizedKeysSummary {
	total_unique_keys: number;
	unclassified_count: number;
	revoked_count: number;
	root_access_count: number;
	weak_count: number;
}

export interface FleetAuthorizedKeysResponse {
	summary: FleetAuthorizedKeysSummary;
	keys: FleetAuthorizedKey[];
}

export interface FleetAuthorizedKeysQueryParams {
	status?: AuthorizedKeyStatus | '';
	root_only?: boolean;
	weak_only?: boolean;
	q?: string;
}

export interface KnownSSHKeyPayload {
	fingerprint_sha256: string;
	label: string;
	owner?: string;
	status: KnownSSHKeyStatus;
	notes?: string;
}

export interface KnownSSHKeyMutationResponse {
	key: KnownSSHKey;
	affected_server_ids: number[];
}

export interface KnownSSHKeyDeleteResponse {
	fingerprint_sha256: string;
	deleted: boolean;
	affected_server_ids: number[];
}

export interface ServerSecuritySnapshot {
	server_id: number;
	grade: SecurityPostureGrade;
	score: number;
	raw_score: number;
	checks_total: number;
	checks_passed: number;
	checks_failed: number;
	checks_restricted: number;
	open_critical: number;
	open_high: number;
	checks: ServerSecurityCheck[];
	findings: ServerSecurityFinding[];
	patch_exposure: ServerPatchExposure;
	posture_hash: string;
	posture_facts: Record<string, unknown>;
	baseline_hash: string;
	baseline_facts: Record<string, unknown>;
	drift_detected: boolean;
	drift_summary: PostureDriftEntry[];
	persistence_items: PersistenceItem[];
	persistence_baseline: PersistenceItem[];
	persistence_drift_detected: boolean;
	persistence_drift_summary: PersistenceDriftEntry[];
	persistence_restricted: boolean;
	persistence_truncated?: boolean;
	authorized_keys: ServerAuthorizedKeyEntry[];
	authorized_keys_restricted: boolean;
	authorized_keys_truncated?: boolean;
	waivers: ServerSecurityWaiver[];
	audited_at: string;
	updated_at: string;
}

export interface ServerSecurityResponse {
	server_id: number;
	audited: boolean;
	snapshot: ServerSecuritySnapshot | null;
	waivers: ServerSecurityWaiver[];
}

export interface UpsertServerSecurityWaiverInput {
	finding_code: string;
	reason: string;
	expires_at?: string | null;
}

/** Error raised by /api/v1/security* and /api/v1/servers/{id}/security* endpoints. */
export class SecurityApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly retryAfterSeconds: number | null = null
	) {
		super(message);
		this.name = 'SecurityApiError';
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

async function parseSecurityError(path: string, res: Response): Promise<SecurityApiError> {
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
	return new SecurityApiError(res.status, code, message, retryAfter);
}

async function securityRequest<T>(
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
		throw new SecurityApiError(0, 'network_error', msg);
	}
	if (!res.ok) {
		throw await parseSecurityError(path, res);
	}
	return (await res.json()) as T;
}

export function getFleetSecurityPosture(
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<FleetSecurityPostureResponse> {
	return securityRequest<FleetSecurityPostureResponse>('/security/posture', init, fetchFn);
}

export function getServerSecurity(
	serverId: number,
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<ServerSecurityResponse> {
	return securityRequest<ServerSecurityResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security`,
		init,
		fetchFn
	);
}

export function triggerServerSecurityAudit(
	serverId: number,
	fetchFn: FetchFn = fetch
): Promise<ServerSecurityResponse> {
	return securityRequest<ServerSecurityResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/audit`,
		{ method: 'POST', body: JSON.stringify({}) },
		fetchFn
	);
}

export function upsertServerSecurityWaiver(
	serverId: number,
	input: UpsertServerSecurityWaiverInput,
	fetchFn: FetchFn = fetch
): Promise<ServerSecurityResponse> {
	const payload: Record<string, unknown> = {
		finding_code: input.finding_code,
		reason: input.reason
	};
	if (input.expires_at) {
		payload.expires_at = input.expires_at;
	}
	return securityRequest<ServerSecurityResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/waivers`,
		{ method: 'POST', body: JSON.stringify(payload) },
		fetchFn
	);
}

export function deleteServerSecurityWaiver(
	serverId: number,
	findingCode: string,
	fetchFn: FetchFn = fetch
): Promise<ServerSecurityResponse> {
	return securityRequest<ServerSecurityResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/waivers/${encodeURIComponent(findingCode)}`,
		{ method: 'DELETE' },
		fetchFn
	);
}

export function acceptServerSecurityBaseline(
	serverId: number,
	scope: SecurityBaselineScope = 'all',
	fetchFn: FetchFn = fetch
): Promise<ServerSecurityResponse> {
	return securityRequest<ServerSecurityResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/baseline`,
		{ method: 'POST', body: JSON.stringify({ scope }) },
		fetchFn
	);
}

export function getFleetAuthorizedKeys(
	params: FleetAuthorizedKeysQueryParams = {},
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<FleetAuthorizedKeysResponse> {
	const query = new URLSearchParams();
	if (params.status) query.set('status', params.status);
	if (params.root_only) query.set('root_only', 'true');
	if (params.weak_only) query.set('weak_only', 'true');
	const trimmedQ = params.q?.trim();
	if (trimmedQ) query.set('q', trimmedQ);
	const encoded = query.toString();
	return securityRequest<FleetAuthorizedKeysResponse>(
		`/security/authorized-keys${encoded ? `?${encoded}` : ''}`,
		init,
		fetchFn
	);
}

export function upsertKnownSSHKey(
	payload: KnownSSHKeyPayload,
	fetchFn: FetchFn = fetch
): Promise<KnownSSHKeyMutationResponse> {
	return securityRequest<KnownSSHKeyMutationResponse>(
		'/security/authorized-keys',
		{
			method: 'PUT',
			body: JSON.stringify({
				fingerprint_sha256: payload.fingerprint_sha256,
				label: payload.label,
				owner: payload.owner ?? '',
				status: payload.status,
				notes: payload.notes ?? ''
			})
		},
		fetchFn
	);
}

export function deleteKnownSSHKey(
	fingerprint: string,
	fetchFn: FetchFn = fetch
): Promise<KnownSSHKeyDeleteResponse> {
	const qs = new URLSearchParams({ fingerprint }).toString();
	return securityRequest<KnownSSHKeyDeleteResponse>(
		`/security/authorized-keys?${qs}`,
		{ method: 'DELETE' },
		fetchFn
	);
}

// --- Auth & Login Anomaly Watch (v3.5.0) ---

export interface FleetAuthWatchSummary {
	total_servers: number;
	scanned_servers: number;
	servers_with_anomalies: number;
	total_failed_logins_1h: number;
	total_accepted_logins_24h: number;
	servers_without_guard: number;
	trusted_cidrs_count: number;
}

export interface FleetAuthWatchRow {
	server_id: number;
	server_name: string;
	hostname: string;
	auth_anomaly_detected: boolean;
	auth_failed_logins_1h: number;
	failed_logins_24h: number;
	accepted_logins_24h: number;
	log_source: string;
	log_source_restricted: boolean;
	auth_guard_engine: string;
	guard_active: boolean;
	guard_restricted: boolean;
	guard_banned_count: number;
	anomalies_count: number;
	auth_audited_at: string | null;
}

export interface FleetAuthWatchResponse {
	summary: FleetAuthWatchSummary;
	servers: FleetAuthWatchRow[];
}

export interface TopFailedIP {
	ip: string;
	count_1h: number;
	count_24h: number;
}

export interface AcceptedLogin {
	os_user: string;
	source_ip: string;
	auth_method?: string;
	observed_at?: string;
	is_new_ip: boolean;
	is_trusted: boolean;
}

export interface NewLinuxUser {
	username: string;
	uid: number;
	shell?: string;
	source: string;
}

export interface AuthGuardStatus {
	engine: 'fail2ban' | 'crowdsec' | 'lfd' | 'none' | string;
	active: boolean;
	restricted: boolean;
	banned_count: number;
	jails?: string[];
	note?: string;
}

export interface AuthAnomaly {
	code: 'auth.new_login_ip' | 'auth.new_linux_user' | 'auth.guard_degraded' | string;
	severity: 'critical' | 'high' | 'medium';
	title: string;
	detail: string;
	subject?: string;
	remediation: string;
}

export interface KnownLoginIP {
	server_id: number;
	source_ip: string;
	first_seen_at: string;
	last_seen_at: string;
}

export interface ServerAuthSnapshot {
	server_id: number;
	log_source: string;
	log_source_restricted: boolean;
	failed_logins_1h: number;
	failed_logins_24h: number;
	accepted_logins_24h: number;
	top_failed_ips: TopFailedIP[];
	recent_logins: AcceptedLogin[];
	new_users_detected: NewLinuxUser[];
	known_passwd_users?: Array<{ username: string; uid: number; shell?: string }>;
	guard_status: AuthGuardStatus;
	anomalies: AuthAnomaly[];
	anomaly_detected: boolean;
	baseline_initialized: boolean;
	audited_at: string;
	updated_at: string;
}

export interface ServerAuthWatchResponse {
	server_id: number;
	audited: boolean;
	snapshot: ServerAuthSnapshot | null;
	known_login_ips: KnownLoginIP[];
}

export interface TrustedCIDR {
	id: number;
	cidr: string;
	label: string;
	created_by?: number | null;
	created_at: string;
}

export interface TrustedCIDRsResponse {
	cidrs: TrustedCIDR[];
}

export interface CreateTrustedCIDRInput {
	cidr: string;
	label: string;
}

export interface CreateTrustedCIDRResponse {
	cidr: TrustedCIDR;
	affected_server_ids: number[];
}

export interface DeleteTrustedCIDRResponse {
	id: number;
	deleted: boolean;
}

export function getFleetAuthWatch(
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<FleetAuthWatchResponse> {
	return securityRequest<FleetAuthWatchResponse>('/security/auth-watch', init, fetchFn);
}

export function getServerAuthWatch(
	serverId: number,
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<ServerAuthWatchResponse> {
	return securityRequest<ServerAuthWatchResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/auth-watch`,
		init,
		fetchFn
	);
}

export function triggerServerAuthWatchScan(
	serverId: number,
	fetchFn: FetchFn = fetch
): Promise<ServerAuthWatchResponse> {
	return securityRequest<ServerAuthWatchResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/auth-watch/scan`,
		{ method: 'POST', body: JSON.stringify({}) },
		fetchFn
	);
}

export function acknowledgeServerAuthWatch(
	serverId: number,
	fetchFn: FetchFn = fetch
): Promise<ServerAuthWatchResponse> {
	return securityRequest<ServerAuthWatchResponse>(
		`/servers/${encodeURIComponent(String(serverId))}/security/auth-watch/ack`,
		{ method: 'POST', body: JSON.stringify({}) },
		fetchFn
	);
}

export function listTrustedCIDRs(
	fetchFn: FetchFn = fetch,
	init?: RequestInit
): Promise<TrustedCIDRsResponse> {
	return securityRequest<TrustedCIDRsResponse>('/security/trusted-cidrs', init, fetchFn);
}

export function createTrustedCIDR(
	input: CreateTrustedCIDRInput,
	fetchFn: FetchFn = fetch
): Promise<CreateTrustedCIDRResponse> {
	return securityRequest<CreateTrustedCIDRResponse>(
		'/security/trusted-cidrs',
		{
			method: 'POST',
			body: JSON.stringify({
				cidr: input.cidr,
				label: input.label
			})
		},
		fetchFn
	);
}

export function deleteTrustedCIDR(
	id: number,
	fetchFn: FetchFn = fetch
): Promise<DeleteTrustedCIDRResponse> {
	return securityRequest<DeleteTrustedCIDRResponse>(
		`/security/trusted-cidrs/${encodeURIComponent(String(id))}`,
		{ method: 'DELETE' },
		fetchFn
	);
}

export function formatGuardEngineLabel(engine: string | null | undefined): string {
	switch ((engine ?? '').toLowerCase()) {
		case 'fail2ban':
			return 'Fail2ban';
		case 'crowdsec':
			return 'CrowdSec';
		case 'lfd':
			return 'CSF / LFD';
		default:
			return 'None';
	}
}

export function formatSecurityApiError(
	err: unknown,
	fallback = 'Security posture request failed.'
): string {
	if (err instanceof SecurityApiError) {
		if (err.status === 429) {
			return err.retryAfterSeconds
				? `Security audit cooldown active. Retry in ${err.retryAfterSeconds}s.`
				: 'Security audit cooldown active. Please wait up to 60 seconds before auditing again.';
		}
		if (err.status === 502 || err.code === 'ssh_audit_failed') {
			return 'Unable to reach target server over SSH for security audit. Previous snapshot was preserved.';
		}
		if (err.status === 409 && err.code === 'duplicate_cidr') {
			return 'This CIDR prefix is already in the Trusted CIDRs list.';
		}
		if (err.status === 403 || err.code === 'forbidden') {
			return err.message || 'You do not have permission for this security action.';
		}
		return err.message || fallback;
	}
	if (err instanceof Error && err.message.trim() !== '') {
		return err.message;
	}
	return fallback;
}

export function computeRebootPendingDays(
	sinceIso: string | null | undefined,
	nowMs: number = Date.now()
): number {
	if (!sinceIso) return 0;
	const parsed = Date.parse(sinceIso);
	if (!Number.isFinite(parsed) || parsed > nowMs) return 0;
	return Math.floor((nowMs - parsed) / 86_400_000);
}

export function isRowNeedsAttention(row: FleetServerPostureRow): boolean {
	return (
		row.security_grade === 'D' ||
		row.security_grade === 'F' ||
		row.security_open_critical > 0
	);
}

export function isRowDrifted(row: FleetServerPostureRow): boolean {
	return Boolean(row.security_drift_detected || row.security_persistence_drift);
}

export function truncateFingerprint(fp: string, maxLen = 24): string {
	const clean = fp.trim();
	if (clean.length <= maxLen) return clean;
	return `${clean.slice(0, maxLen - 1)}…`;
}

export function shortSha256(hash: string | null | undefined): string {
	const clean = (hash ?? '').trim();
	if (!clean) return '—';
	return clean.length > 12 ? clean.slice(0, 12) : clean;
}
