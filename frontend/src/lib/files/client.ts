// REST client helpers for remote SFTP file operations.

import { API_BASE, fetchApi, type RequestOptions } from '$lib/api/client';
import type {
	CreateDirectoryResponse,
	DeleteFileResponse,
	FileContentResponse,
	FileContentSaveResponse,
	FileListResponse,
	FilePreviewResponse,
	FileUploadResponse,
	RenameFileResponse,
	SaveFileContentOptions
} from './types';

type Fetch = typeof fetch;

function signalInit(options?: RequestOptions): RequestInit {
	return options?.signal ? { signal: options.signal } : {};
}

function serverFilesBase(serverId: number): string {
	return `/servers/${encodeURIComponent(serverId)}/files`;
}

/** Lists directory entries on a remote server. */
export function listFiles(
	serverId: number,
	path?: string,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<FileListResponse> {
	const query =
		path !== undefined && path !== '' ? `?${new URLSearchParams({ path }).toString()}` : '';
	return fetchApi<FileListResponse>(`${serverFilesBase(serverId)}${query}`, fetchFn, {
		init: signalInit(options)
	});
}

/** Fetches bounded preview metadata and content for a remote file. */
export function previewFile(
	serverId: number,
	path: string,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<FilePreviewResponse> {
	const query = new URLSearchParams({ path }).toString();
	return fetchApi<FilePreviewResponse>(`${serverFilesBase(serverId)}/preview?${query}`, fetchFn, {
		init: signalInit(options)
	});
}

/** Builds the attachment download URL for a remote file. */
export function downloadFileUrl(serverId: number, path: string): string {
	const query = new URLSearchParams({ path }).toString();
	return `${API_BASE}${serverFilesBase(serverId)}/download?${query}`;
}

/** Uploads a file into `dirPath` via multipart/form-data without forcing Content-Type. */
export function uploadFile(
	serverId: number,
	dirPath: string,
	file: File,
	overwrite = false,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<FileUploadResponse> {
	const form = new FormData();
	form.set('path', dirPath);
	form.set('file', file);
	form.set('overwrite', overwrite ? 'true' : 'false');

	return fetchApi<FileUploadResponse>(`${serverFilesBase(serverId)}/upload`, fetchFn, {
		init: {
			method: 'POST',
			body: form,
			...signalInit(options)
		}
	});
}

/** Reads full UTF-8 text/config content (<= 1 MiB) and its SHA-256 hash for inline editing. */
export function readFileContent(
	serverId: number,
	path: string,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<FileContentResponse> {
	const query = new URLSearchParams({ path }).toString();
	return fetchApi<FileContentResponse>(`${serverFilesBase(serverId)}/content?${query}`, fetchFn, {
		init: signalInit(options)
	});
}

/** Writes edited UTF-8 text content back to a remote file. */
export function saveFileContent(
	serverId: number,
	path: string,
	content: string,
	fetchFn: Fetch = fetch,
	options?: SaveFileContentOptions
): Promise<FileContentSaveResponse> {
	const payload: {
		path: string;
		content: string;
		expectedSha256?: string;
		force?: boolean;
	} = { path, content };
	if (options?.expectedSha256) {
		payload.expectedSha256 = options.expectedSha256;
	}
	if (options?.force) {
		payload.force = true;
	}

	return fetchApi<FileContentSaveResponse>(`${serverFilesBase(serverId)}/content`, fetchFn, {
		init: {
			method: 'PUT',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(payload),
			...signalInit(options)
		}
	});
}

/** Creates a directory at the specified absolute remote path. */
export function createDirectory(
	serverId: number,
	path: string,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<CreateDirectoryResponse> {
	return fetchApi<CreateDirectoryResponse>(`${serverFilesBase(serverId)}/mkdir`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ path }),
			...signalInit(options)
		}
	});
}

/** Renames or moves a remote file or directory. */
export function renameFile(
	serverId: number,
	from: string,
	to: string,
	overwrite = false,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<RenameFileResponse> {
	return fetchApi<RenameFileResponse>(`${serverFilesBase(serverId)}/rename`, fetchFn, {
		init: {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ from, to, overwrite }),
			...signalInit(options)
		}
	});
}

/** Deletes a remote file or directory (optionally recursively). */
export function deleteFile(
	serverId: number,
	path: string,
	recursive = false,
	fetchFn: Fetch = fetch,
	options?: RequestOptions
): Promise<DeleteFileResponse> {
	const query = new URLSearchParams({
		path,
		recursive: recursive ? 'true' : 'false'
	}).toString();
	return fetchApi<DeleteFileResponse>(`${serverFilesBase(serverId)}?${query}`, fetchFn, {
		init: {
			method: 'DELETE',
			...signalInit(options)
		}
	});
}
