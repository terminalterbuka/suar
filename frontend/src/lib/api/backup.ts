// Typed client for Suar's Admin-only portable configuration backup & restore API (.suarbak).

import { API_BASE, notifyUnauthorizedIfSessionExpired } from '$lib/api/client';

export const MIN_BACKUP_PASSPHRASE_LENGTH = 12;
export const MAX_BACKUP_BUNDLE_BYTES = 10 * 1024 * 1024;
export const DEFAULT_BACKUP_FILENAME = 'suar-backup.suarbak';

export type ConflictMode = 'skip' | 'overwrite';

export interface ExportSelection {
	servers: boolean;
	watchlists: boolean;
	alerts: boolean;
	runbooks: boolean;
	probes?: boolean;
}

export interface EntityCounts {
	serverGroups: number;
	serverTags: number;
	sshKeys: number;
	servers: number;
	watchlistItems: number;
	alertChannels: number;
	alertRules: number;
	runbooks: number;
	runbookSchedules: number;
	probes?: number;
}

export interface PreviewConflict {
	kind: string;
	ref: string;
	name: string;
	reason: string;
}

export interface PreviewResult {
	suarVersion: string;
	exportedAt: string;
	selection: ExportSelection;
	counts: EntityCounts;
	create: EntityCounts;
	update: EntityCounts;
	skip: EntityCounts;
	conflicts: PreviewConflict[];
	warnings: string[];
}

export interface RestoreResult {
	mode: ConflictMode;
	created: EntityCounts;
	updated: EntityCounts;
	skipped: EntityCounts;
	warnings: string[];
}

export interface BackupStepUp {
	currentPassword: string;
	totpCode?: string;
}

/** Error raised by backup/restore API endpoints carrying HTTP status and backend error code. */
export class BackupApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string
	) {
		super(message);
		this.name = 'BackupApiError';
	}
}

type Fetch = typeof fetch;

const BACKUP_ERROR_MESSAGES: Readonly<Record<string, string>> = {
	decryption_failed: 'Invalid passphrase or corrupted backup file. Check your passphrase and try again.',
	invalid_passphrase: `Passphrase must be at least ${MIN_BACKUP_PASSPHRASE_LENGTH} characters and not blank.`,
	invalid_selection: 'Select at least one domain to export. Watchlists require Servers to be selected.',
	unsupported_version: 'This backup bundle version is not supported by this Suar server.',
	invalid_bundle: 'The uploaded file is not a valid .suarbak backup bundle.',
	invalid_request: 'Invalid request parameters. Check your inputs and try again.',
	forbidden: 'Administrator access with unrestricted server scope is required.',
	step_up_required: 'Current account password is required to export or restore a backup.',
	step_up_failed: 'Invalid current password. Please verify your account password and try again.',
	totp_required: 'Two-factor authentication code is required to complete this action.',
	invalid_totp: 'Invalid two-factor authentication code. Enter a fresh 6-digit code and try again.',
	step_up_unavailable: 'Step-up verification service is currently unavailable.',
	rate_limited: 'Too many backup requests. Please wait a moment and try again.',
	backup_busy: 'Too many concurrent backup operations are running. Please try again shortly.',
	split_conflict:
		'A server in the backup matches one existing server by name and a different server by hostname:port. Resolve the conflict before restoring.',
	bundle_too_large: 'Backup bundle exceeds the 10 MiB maximum allowed size.',
	backup_unavailable: 'Backup service is currently unavailable on this server.',
	vault_unavailable:
		'Credential encryption vault key is not configured on this server. Set SUAR_CREDENTIAL_KEY to export or restore secrets.',
	internal_error: 'Backup operation failed on the server. Please check server logs and try again.',
	network_error: 'Unable to reach the Suar API. Check your connection and try again.'
};

/** Maps a BackupApiError or unknown error to a clear, actionable user-facing message. */
export function formatBackupError(err: unknown): string {
	if (err instanceof BackupApiError) {
		if (Object.prototype.hasOwnProperty.call(BACKUP_ERROR_MESSAGES, err.code)) {
			return BACKUP_ERROR_MESSAGES[err.code];
		}
		return err.message || `Backup operation failed (HTTP ${err.status}).`;
	}
	if (err instanceof Error && err.message.trim() !== '') {
		return err.message;
	}
	return 'An unexpected error occurred during the backup operation.';
}

function parseContentDispositionFilename(header: string | null): string {
	if (!header) return DEFAULT_BACKUP_FILENAME;
	const match = /filename="?([^";]+)"?/i.exec(header);
	const candidate = match?.[1]?.trim();
	return candidate ? candidate : DEFAULT_BACKUP_FILENAME;
}

async function parseBackupErrorResponse(path: string, res: Response): Promise<BackupApiError> {
	const body: unknown = await res.json().catch(() => null);
	let code = 'http_error';
	let message = `HTTP ${res.status}`;
	if (typeof body === 'object' && body !== null) {
		const rawErr = 'error' in body ? body.error : undefined;
		if (typeof rawErr === 'object' && rawErr !== null) {
			if ('code' in rawErr && typeof rawErr.code === 'string') code = rawErr.code;
			if ('message' in rawErr && typeof rawErr.message === 'string') message = rawErr.message;
		} else if ('code' in body && typeof body.code === 'string') {
			code = body.code;
			if (typeof rawErr === 'string') message = rawErr;
		}
	}
	notifyUnauthorizedIfSessionExpired(path, res.status, code);
	return new BackupApiError(res.status, code, message);
}

/** Triggers a browser download for a generated Blob using a temporary object URL. */
export function triggerBlobDownload(blob: Blob, filename: string): void {
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = filename;
	document.body.appendChild(link);
	link.click();
	document.body.removeChild(link);
	URL.revokeObjectURL(url);
}

/** Calls POST /api/v1/system/backup/export and returns the encrypted .suarbak blob and filename. */
export async function exportBackupBundle(
	selection: ExportSelection,
	passphrase: string,
	stepUp: BackupStepUp,
	fetchFn: Fetch = fetch
): Promise<{ blob: Blob; filename: string }> {
	const path = '/system/backup/export';
	const payload: {
		selection: ExportSelection;
		passphrase: string;
		currentPassword: string;
		totpCode?: string;
	} = {
		selection,
		passphrase,
		currentPassword: stepUp.currentPassword
	};
	const trimmedCode = stepUp.totpCode?.trim();
	if (trimmedCode) {
		payload.totpCode = trimmedCode;
	}
	let res: Response;
	try {
		res = await fetchFn(API_BASE + path, {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(payload)
		});
	} catch {
		throw new BackupApiError(0, 'network_error', 'Unable to reach the Suar API');
	}
	if (!res.ok) {
		throw await parseBackupErrorResponse(path, res);
	}
	const blob = await res.blob();
	const filename = parseContentDispositionFilename(res.headers.get('Content-Disposition'));
	return { blob, filename };
}

function buildRestoreFormData(
	file: File,
	passphrase: string,
	conflictMode: ConflictMode,
	stepUp?: BackupStepUp
): FormData {
	const form = new FormData();
	form.append('file', file);
	form.append('passphrase', passphrase);
	form.append('conflictMode', conflictMode);
	if (stepUp) {
		form.append('currentPassword', stepUp.currentPassword);
		const trimmedCode = stepUp.totpCode?.trim();
		if (trimmedCode) {
			form.append('totpCode', trimmedCode);
		}
	}
	return form;
}

/** Calls POST /api/v1/system/backup/preview (dry-run, read-only). */
export async function previewBackupRestore(
	file: File,
	passphrase: string,
	conflictMode: ConflictMode,
	fetchFn: Fetch = fetch
): Promise<PreviewResult> {
	const path = '/system/backup/preview';
	let res: Response;
	try {
		res = await fetchFn(API_BASE + path, {
			method: 'POST',
			credentials: 'same-origin',
			body: buildRestoreFormData(file, passphrase, conflictMode)
		});
	} catch {
		throw new BackupApiError(0, 'network_error', 'Unable to reach the Suar API');
	}
	if (!res.ok) {
		throw await parseBackupErrorResponse(path, res);
	}
	return (await res.json()) as PreviewResult;
}

/** Calls POST /api/v1/system/backup/restore (atomic cross-host re-encryption). */
export async function applyBackupRestore(
	file: File,
	passphrase: string,
	conflictMode: ConflictMode,
	stepUp: BackupStepUp,
	fetchFn: Fetch = fetch
): Promise<RestoreResult> {
	const path = '/system/backup/restore';
	let res: Response;
	try {
		res = await fetchFn(API_BASE + path, {
			method: 'POST',
			credentials: 'same-origin',
			body: buildRestoreFormData(file, passphrase, conflictMode, stepUp)
		});
	} catch {
		throw new BackupApiError(0, 'network_error', 'Unable to reach the Suar API');
	}
	if (!res.ok) {
		throw await parseBackupErrorResponse(path, res);
	}
	return (await res.json()) as RestoreResult;
}
