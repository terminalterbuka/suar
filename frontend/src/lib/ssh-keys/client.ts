import { ApiError, fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	CreateSSHKeyInput,
	GenerateSSHKeyInput,
	RotateSSHKeyInput,
	SSHKey,
	SSHKeyDetail,
	UpdateSSHKeyInput
} from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit | undefined {
	return options?.signal ? { signal: options.signal } : undefined;
}

/** Lists all SSH keys stored in the central vault. */
export async function listSSHKeys(
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<SSHKey[]> {
	const res = await fetchApi<{ sshKeys: SSHKey[] }>('/ssh-keys', fetchFn, {
		init: signalInit(options)
	});
	return res.sshKeys ?? [];
}

/** Fetches details and attached servers for a single SSH key. */
export function getSSHKey(
	id: number,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<SSHKeyDetail> {
	return fetchApi<SSHKeyDetail>(`/ssh-keys/${encodeURIComponent(id)}`, fetchFn, {
		init: signalInit(options)
	});
}

/** Imports an existing private key into the central SSH key vault. */
export function createSSHKey(input: CreateSSHKeyInput, fetchFn: Fetch = fetch): Promise<SSHKey> {
	return fetchApi<SSHKey>('/ssh-keys', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

/** Generates a new Ed25519 key pair inside the central SSH key vault. */
export function generateSSHKey(
	input: GenerateSSHKeyInput,
	fetchFn: Fetch = fetch
): Promise<SSHKey> {
	return fetchApi<SSHKey>('/ssh-keys/generate', fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

/** Updates metadata (name, description) for a vault SSH key. */
export function updateSSHKey(
	id: number,
	input: UpdateSSHKeyInput,
	fetchFn: Fetch = fetch
): Promise<SSHKey> {
	return fetchApi<SSHKey>(`/ssh-keys/${encodeURIComponent(id)}`, fetchFn, {
		init: {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

/** Rotates a vault SSH key by generating a new key or importing a replacement. */
export function rotateSSHKey(
	id: number,
	input: RotateSSHKeyInput,
	fetchFn: Fetch = fetch
): Promise<SSHKey> {
	return fetchApi<SSHKey>(`/ssh-keys/${encodeURIComponent(id)}/rotate`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(input)
		}
	});
}

/** Deletes a vault SSH key when it is not attached to any server. */
export async function deleteSSHKey(id: number, fetchFn: Fetch = fetch): Promise<void> {
	await fetchApi<unknown>(`/ssh-keys/${encodeURIComponent(id)}`, fetchFn, {
		init: { method: 'DELETE' }
	});
}

/** Normalizes an SSH key algorithm string into a short uppercase badge label. */
export function formatSSHKeyType(keyType: string): string {
	const normalized = keyType.trim().toLowerCase();
	if (normalized.includes('ed25519')) return 'ED25519';
	if (normalized.includes('ecdsa')) return 'ECDSA';
	if (normalized.includes('rsa')) return 'RSA';
	const stripped = normalized.replace(/^ssh-/, '');
	return stripped ? stripped.toUpperCase() : 'KEY';
}

/** Shortens a SHA-256 fingerprint for compact selector options. */
export function shortSSHKeyFingerprint(fingerprint: string, maxChars = 20): string {
	const trimmed = fingerprint.trim();
	if (!trimmed) return '';
	if (trimmed.length <= maxChars) return trimmed;
	return `${trimmed.slice(0, maxChars - 1)}…`;
}

/** Maps SSH key vault API errors into actionable messages for operators. */
export function formatSSHKeyApiError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		if (err.code === 'key_in_use') {
			return (
				err.message ||
				'This SSH key is still attached to one or more servers. Detach it before deleting.'
			);
		}
		return err.message || fallback;
	}
	return fallback;
}
