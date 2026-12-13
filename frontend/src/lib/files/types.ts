// Shared wire types for the Suar SFTP file manager REST endpoints.

export const MAX_EDIT_FILE_BYTES = 1048576;

export type FileEntryType = 'file' | 'dir' | 'symlink' | 'other';

export interface FileEntry {
	name: string;
	path: string;
	type: FileEntryType;
	size: number;
	mode: string;
	modTime: string;
	linkTarget?: string | null;
}

export interface FileListResponse {
	currentPath: string;
	parentPath: string | null;
	entries: FileEntry[];
	truncated: boolean;
}

export interface FilePreviewResponse {
	path: string;
	name: string;
	size: number;
	mode: string;
	modTime: string;
	isBinary: boolean;
	truncated: boolean;
	content: string;
}

export interface FileUploadResponse {
	path: string;
	name: string;
	size: number;
	overwritten: boolean;
}

export interface FileContentResponse {
	path: string;
	content: string;
	size: number;
	mode?: string;
	modTime: string;
	sha256: string;
}

export interface FileContentSaveResponse {
	path: string;
	size: number;
	modTime: string;
	sha256?: string;
}

export interface SaveFileContentOptions {
	signal?: AbortSignal;
	expectedSha256?: string;
	force?: boolean;
}

export interface CreateDirectoryResponse {
	path: string;
	name: string;
}

export interface RenameFileResponse {
	from: string;
	to: string;
}

export interface DeleteFileResponse {
	path: string;
	deletedCount: number;
}
