// Pure presentation and path utilities for the SFTP file manager.

import { ApiError } from '$lib/api/client';

export interface PathBreadcrumb {
	label: string;
	path: string;
}

/** Splits an absolute POSIX path into clickable breadcrumb segments. */
export function buildBreadcrumbs(currentPath: string): PathBreadcrumb[] {
	const trimmed = currentPath.trim();
	if (!trimmed || trimmed === '/') {
		return [{ label: '/', path: '/' }];
	}
	const isAbs = trimmed.startsWith('/');
	const parts = trimmed.split('/').filter(Boolean);
	const crumbs: PathBreadcrumb[] = isAbs ? [{ label: '/', path: '/' }] : [];
	let acc = isAbs ? '' : '.';
	for (const part of parts) {
		acc = acc === '' ? `/${part}` : acc === '.' ? part : `${acc}/${part}`;
		crumbs.push({ label: part, path: acc });
	}
	return crumbs;
}

/** Joins a remote directory path and a single entry name cleanly. */
export function joinRemotePath(dirPath: string, name: string): string {
	const cleanName = name.replace(/^\/+/, '');
	if (!dirPath || dirPath === '/') {
		return `/${cleanName}`;
	}
	let end = dirPath.length;
	while (end > 0 && dirPath.charCodeAt(end - 1) === 47) {
		end--;
	}
	return `${dirPath.slice(0, end)}/${cleanName}`;
}

/** Validates a single folder name (not a nested path) for New folder creation. */
export function validateEntryName(rawName: string): string | null {
	const name = rawName.trim();
	if (!name) return 'Folder name is required.';
	if (name.includes('/')) return 'Folder name cannot contain "/".';
	if (name === '.' || name === '..') return 'Folder name cannot be "." or "..".';
	return null;
}

const ERROR_MESSAGES: Record<string, string> = {
	sftp_unavailable: 'The SFTP subsystem is not installed or enabled on this server.',
	already_exists: 'A file or directory already exists at the target path.',
	directory_not_empty: 'The directory is not empty.',
	permission_denied: 'Permission denied by the remote host.',
	file_too_large: 'The file exceeds the maximum allowed size for this operation.',
	unsupported_media_type: 'Binary or non-UTF-8 files cannot be opened in the text editor.',
	file_conflict:
		'This file changed on the server since you opened it. Reload the latest version or overwrite it.',
	protected_path: 'This system path is protected and cannot be modified or deleted.',
	is_directory: 'The target path is a directory.',
	delete_limit_exceeded: 'Recursive delete exceeded the maximum entry safety limit.',
	host_key_untrusted: 'The server host key is not trusted. Verify it on the server page.',
	credential_missing: 'Server authentication credentials are not configured.',
	vault_unavailable: 'Stored credentials are unavailable because the vault is locked or unavailable.'
};

/** Maps SFTP API error codes into clear operator-facing messages. */
export function formatFileError(err: unknown, fallback: string): string {
	if (err instanceof ApiError) {
		if (err.message && err.message !== `HTTP ${err.status}`) {
			return err.message;
		}
		if (Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, err.code)) {
			return ERROR_MESSAGES[err.code];
		}
		return err.message || fallback;
	}
	return fallback;
}
