import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import FilesPage from './+page.svelte';
import { ApiError, getServer, type ServerResponse } from '$lib/api/client';
import {
	createDirectory,
	deleteFile,
	listFiles,
	previewFile,
	readFileContent,
	renameFile,
	saveFileContent,
	uploadFile
} from '$lib/files/client';
import {
	MAX_EDIT_FILE_BYTES,
	type FileContentResponse,
	type FileListResponse,
	type FilePreviewResponse
} from '$lib/files/types';
import { goto } from '$app/navigation';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'files.read', 'files.write']
	}
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$app/state', () => ({
	page: {
		get params() {
			return { id: '42' };
		},
		get data() {
			return { user: mocks.user };
		}
	}
}));

vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		getServer: vi.fn()
	};
});

vi.mock('$lib/files/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/files/client')>();
	return {
		...actual,
		listFiles: vi.fn(),
		previewFile: vi.fn(),
		readFileContent: vi.fn(),
		uploadFile: vi.fn(),
		saveFileContent: vi.fn(),
		createDirectory: vi.fn(),
		renameFile: vi.fn(),
		deleteFile: vi.fn()
	};
});

const sampleServer: ServerResponse = {
	id: 42,
	name: 'web-prod-01',
	hostname: '10.0.0.10',
	port: 22,
	username: 'root',
	authMethod: 'ssh_key',
	credentialStatus: 'ok',
	hostKeyStatus: 'trusted',
	hostKeyAddedAt: '2026-11-15T00:00:00Z',
	os: 'Debian 13',
	kernel: '6.12.0',
	architecture: 'x86_64',
	remoteHostname: 'web-prod-01',
	status: 'reachable',
	lastTestedAt: '2026-11-15T01:00:00Z',
	createdAt: '2026-11-15T00:00:00Z',
	updatedAt: '2026-11-15T00:00:00Z'
};

function makeList(overrides: Partial<FileListResponse> = {}): FileListResponse {
	return {
		currentPath: '/etc/nginx',
		parentPath: '/etc',
		truncated: false,
		entries: [
			{
				name: 'conf.d',
				path: '/etc/nginx/conf.d',
				type: 'dir',
				size: 4096,
				mode: 'drwxr-xr-x',
				modTime: '2026-12-01T10:00:00Z',
				linkTarget: null
			},
			{
				name: 'nginx.conf',
				path: '/etc/nginx/nginx.conf',
				type: 'file',
				size: 1024,
				mode: '-rw-r--r--',
				modTime: '2026-12-02T12:30:00Z',
				linkTarget: null
			},
			{
				name: 'current.conf',
				path: '/etc/nginx/current.conf',
				type: 'symlink',
				size: 16,
				mode: 'lrwxrwxrwx',
				modTime: '2026-12-02T12:31:00Z',
				linkTarget: 'nginx.conf'
			},
			{
				name: '.env',
				path: '/etc/nginx/.env',
				type: 'file',
				size: 128,
				mode: '-rw-------',
				modTime: '2026-12-03T08:00:00Z',
				linkTarget: null
			}
		],
		...overrides
	};
}

function makePreview(overrides: Partial<FilePreviewResponse> = {}): FilePreviewResponse {
	return {
		path: '/etc/nginx/nginx.conf',
		name: 'nginx.conf',
		size: 1024,
		mode: '-rw-r--r--',
		modTime: '2026-12-02T12:30:00Z',
		isBinary: false,
		truncated: false,
		content: 'worker_processes auto;\nevents {}\n',
		...overrides
	};
}

function makeContent(overrides: Partial<FileContentResponse> = {}): FileContentResponse {
	return {
		path: '/etc/nginx/nginx.conf',
		content: 'worker_processes auto;\nevents {}\n',
		size: 32,
		mode: '0644',
		modTime: '2026-12-02T12:30:00Z',
		sha256: '1111111111111111111111111111111111111111111111111111111111111111',
		...overrides
	};
}

beforeEach(() => {
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		permissions: ['servers.read', 'files.read', 'files.write']
	};
	vi.mocked(goto).mockReset();
	vi.mocked(getServer).mockReset().mockResolvedValue(sampleServer);
	vi.mocked(listFiles).mockReset().mockResolvedValue(makeList());
	vi.mocked(previewFile).mockReset().mockResolvedValue(makePreview());
	vi.mocked(readFileContent).mockReset().mockResolvedValue(makeContent());
	vi.mocked(uploadFile).mockReset().mockResolvedValue({
		path: '/etc/nginx/upload.txt',
		name: 'upload.txt',
		size: 12,
		overwritten: false
	});
	vi.mocked(saveFileContent).mockReset().mockResolvedValue({
		path: '/etc/nginx/nginx.conf',
		size: 40,
		modTime: '2026-12-10T04:00:00Z'
	});
	vi.mocked(createDirectory).mockReset().mockResolvedValue({
		path: '/etc/nginx/sites',
		name: 'sites'
	});
	vi.mocked(renameFile).mockReset().mockResolvedValue({
		from: '/etc/nginx/nginx.conf',
		to: '/etc/nginx/nginx.conf.bak'
	});
	vi.mocked(deleteFile).mockReset().mockResolvedValue({
		path: '/etc/nginx/nginx.conf',
		deletedCount: 1
	});
});

describe('server files page', () => {
	it('denies access for viewer without files.read and never calls API endpoints', async () => {
		mocks.user = {
			id: 2,
			username: 'viewer',
			role: 'viewer',
			permissions: ['servers.read']
		};

		render(FilesPage);

		const denied = await screen.findByTestId('files-access-denied');
		expect(denied.textContent).toContain('Access denied');
		expect(getServer).not.toHaveBeenCalled();
		expect(listFiles).not.toHaveBeenCalled();
	});

	it('hides write controls when user has files.read only without files.write', async () => {
		mocks.user = {
			id: 3,
			username: 'reader',
			role: 'viewer',
			permissions: ['servers.read', 'files.read']
		};

		render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());

		expect(screen.queryByRole('button', { name: 'Upload' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'New folder' })).toBeNull();
		expect(screen.queryByRole('button', { name: /Rename/ })).toBeNull();
		expect(screen.queryByRole('button', { name: /Delete/ })).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'nginx.conf' }));
		await waitFor(() => expect(screen.getByTestId('preview-content')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
	});

	it('blocks files when host key is untrusted or credentials are unset/unavailable', async () => {
		vi.mocked(getServer).mockResolvedValueOnce({ ...sampleServer, hostKeyStatus: 'untrusted' });
		const first = render(FilesPage);

		const notice = await screen.findByTestId('files-preflight-blocked');
		expect(notice.textContent).toContain('Host key not trusted');
		expect(listFiles).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Go to server configuration' }));
		expect(goto).toHaveBeenCalledWith('/servers/42');
		first.unmount();

		vi.mocked(getServer).mockResolvedValueOnce({ ...sampleServer, credentialStatus: 'unset' });
		const second = render(FilesPage);
		const credUnset = await screen.findByTestId('files-preflight-blocked');
		expect(credUnset.textContent).toContain('Credentials not configured');
		expect(listFiles).not.toHaveBeenCalled();
		second.unmount();

		vi.mocked(getServer).mockResolvedValueOnce({ ...sampleServer, credentialStatus: 'unavailable' });
		render(FilesPage);
		const credUnavail = await screen.findByTestId('files-preflight-blocked');
		expect(credUnavail.textContent).toContain('Credentials unavailable');
		expect(listFiles).not.toHaveBeenCalled();
	});

	it('renders calm sftp_unavailable panel when SFTP subsystem is missing', async () => {
		vi.mocked(listFiles).mockRejectedValueOnce(
			new ApiError(503, 'sftp_unavailable', 'SFTP subsystem is not enabled on target host.')
		);

		render(FilesPage);

		const panel = await screen.findByTestId('files-sftp-unavailable');
		expect(panel.textContent).toContain('SFTP unavailable');
		expect(panel.textContent).toContain('SFTP subsystem is not enabled on target host.');
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('supports directory navigation via breadcrumbs, Up, Go-to path, filter, and hidden files toggle', async () => {
		render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());

		// Symlink target and POSIX mode rendered
		expect(screen.getByText('→ nginx.conf')).toBeTruthy();
		expect(screen.getByText('-rw-r--r--')).toBeTruthy();
		expect(screen.getByText('1 KiB')).toBeTruthy();

		// Dotfiles hidden by default, shown when toggled
		expect(screen.queryByText('.env')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /Hidden files/ }));
		expect(screen.getByText('.env')).toBeTruthy();

		// Client-side filter
		await fireEvent.input(screen.getByLabelText('Filter files'), { target: { value: 'conf.d' } });
		expect(screen.getByText('conf.d')).toBeTruthy();
		expect(screen.queryByText('nginx.conf')).toBeNull();
		await fireEvent.input(screen.getByLabelText('Filter files'), { target: { value: '' } });

		// Breadcrumb click
		vi.mocked(listFiles).mockResolvedValueOnce(
			makeList({ currentPath: '/etc', parentPath: '/', entries: [] })
		);
		await fireEvent.click(screen.getByRole('button', { name: 'etc' }));
		expect(listFiles).toHaveBeenLastCalledWith(42, '/etc', undefined, expect.anything());

		// Up button
		vi.mocked(listFiles).mockResolvedValueOnce(
			makeList({ currentPath: '/', parentPath: null, entries: [] })
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Up' }));
		expect(listFiles).toHaveBeenLastCalledWith(42, '/', undefined, expect.anything());

		// Go-to path
		vi.mocked(listFiles).mockResolvedValueOnce(
			makeList({ currentPath: '/var/log', parentPath: '/var', entries: [] })
		);
		const gotoInput = screen.getByLabelText('Go to path');
		await fireEvent.input(gotoInput, { target: { value: '/var/log' } });
		await fireEvent.submit(gotoInput.closest('form')!);
		expect(listFiles).toHaveBeenLastCalledWith(42, '/var/log', undefined, expect.anything());
	});

	it('previews text, handles binary & truncated notices, and supports inline edit & save', async () => {
		render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());

		// Text preview + Edit & Save
		await fireEvent.click(screen.getByRole('button', { name: 'nginx.conf' }));
		const pre = await screen.findByTestId('preview-content');
		expect(pre.textContent).toContain('worker_processes auto;');

		await fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
		const editor = screen.getByLabelText('File content editor') as HTMLTextAreaElement;
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();

		await fireEvent.input(editor, { target: { value: 'worker_processes 4;\n' } });
		expect(screen.getByTestId('editor-unsaved-badge')).toHaveTextContent('Unsaved changes');

		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await waitFor(() =>
			expect(saveFileContent).toHaveBeenCalledWith(
				42,
				'/etc/nginx/nginx.conf',
				'worker_processes 4;\n',
				undefined,
				expect.anything()
			)
		);
		expect(await screen.findByTestId('file-save-success')).toHaveTextContent('File saved.');

		// Binary preview notice hides content and Edit
		vi.mocked(previewFile).mockResolvedValueOnce(
			makePreview({ isBinary: true, content: 'SECRET_BINARY_SHOULD_NOT_SHOW' })
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview current.conf' }));
		expect(await screen.findByTestId('preview-binary-notice')).toBeTruthy();
		expect(screen.queryByTestId('preview-content')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();

		// Truncated preview notice disables Edit
		vi.mocked(previewFile).mockResolvedValueOnce(
			makePreview({ truncated: true, content: 'partial...' })
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Preview nginx.conf' }));
		expect(await screen.findByTestId('preview-truncated-notice')).toBeTruthy();
		expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
	});

	it('handles upload with 409 already_exists overwrite confirmation flow', async () => {
		render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());

		vi.mocked(uploadFile).mockRejectedValueOnce(
			new ApiError(409, 'already_exists', 'File already exists.')
		);

		const file = new File(['hello'], 'nginx.conf', { type: 'text/plain' });
		const input = screen.getByLabelText('Choose file to upload') as HTMLInputElement;
		await fireEvent.change(input, { target: { files: [file] } });

		const dialog = await screen.findByRole('dialog');
		expect(dialog.textContent).toContain('File already exists');
		expect(dialog.textContent).toContain('/etc/nginx/nginx.conf');
		expect(uploadFile).toHaveBeenCalledWith(42, '/etc/nginx', file, false, undefined, expect.anything());

		vi.mocked(uploadFile).mockResolvedValueOnce({
			path: '/etc/nginx/nginx.conf',
			name: 'nginx.conf',
			size: 5,
			overwritten: true
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Overwrite' }));

		await waitFor(() =>
			expect(uploadFile).toHaveBeenCalledWith(
				42,
				'/etc/nginx',
				file,
				true,
				undefined,
				expect.anything()
			)
		);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	});

	it('supports New folder, Rename with 409 overwrite, and Delete with 409 recursive confirmation', async () => {
		render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());

		// New folder
		await fireEvent.click(screen.getByRole('button', { name: 'New folder' }));
		let dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('Folder name'), {
			target: { value: 'sites' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create folder' }));
		await waitFor(() =>
			expect(createDirectory).toHaveBeenCalledWith(
				42,
				'/etc/nginx/sites',
				undefined,
				expect.anything()
			)
		);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

		// Rename with 409 already_exists -> Overwrite
		vi.mocked(renameFile).mockRejectedValueOnce(
			new ApiError(409, 'already_exists', 'Target exists.')
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Rename nginx.conf' }));
		dialog = screen.getByRole('dialog');
		await fireEvent.input(within(dialog).getByLabelText('New path'), {
			target: { value: '/etc/nginx/current.conf' }
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));

		await waitFor(() => expect(dialog.textContent).toContain('Destination already exists'));
		vi.mocked(renameFile).mockResolvedValueOnce({
			from: '/etc/nginx/nginx.conf',
			to: '/etc/nginx/current.conf'
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Overwrite' }));
		await waitFor(() =>
			expect(renameFile).toHaveBeenLastCalledWith(
				42,
				'/etc/nginx/nginx.conf',
				'/etc/nginx/current.conf',
				true,
				undefined,
				expect.anything()
			)
		);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

		// Delete directory with 409 directory_not_empty -> recursive confirmation
		vi.mocked(deleteFile).mockRejectedValueOnce(
			new ApiError(409, 'directory_not_empty', 'Directory is not empty.')
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete conf.d' }));
		dialog = screen.getByRole('dialog');
		expect(dialog.textContent).toContain('/etc/nginx/conf.d');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

		await waitFor(() => expect(dialog.textContent).toContain('Directory not empty'));
		vi.mocked(deleteFile).mockResolvedValueOnce({
			path: '/etc/nginx/conf.d',
			deletedCount: 3
		});
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete recursively' }));
		await waitFor(() =>
			expect(deleteFile).toHaveBeenLastCalledWith(
				42,
				'/etc/nginx/conf.d',
				true,
				undefined,
				expect.anything()
			)
		);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
	});

	it('provides row Edit/View action for regular files <= 1 MiB and disables > 1 MiB files', async () => {
		vi.mocked(listFiles).mockResolvedValueOnce(
			makeList({
				entries: [
					{
						name: 'conf.d',
						path: '/etc/nginx/conf.d',
						type: 'dir',
						size: 4096,
						mode: '0755',
						modTime: '2026-12-01T10:00:00Z',
						linkTarget: null
					},
					{
						name: 'nginx.conf',
						path: '/etc/nginx/nginx.conf',
						type: 'file',
						size: 1024,
						mode: '0644',
						modTime: '2026-12-02T12:30:00Z',
						linkTarget: null
					},
					{
						name: 'huge.log',
						path: '/etc/nginx/huge.log',
						type: 'file',
						size: MAX_EDIT_FILE_BYTES + 1,
						mode: '0644',
						modTime: '2026-12-02T12:30:00Z',
						linkTarget: null
					}
				]
			})
		);

		const first = render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());

		expect(screen.queryByRole('button', { name: 'Edit conf.d' })).toBeNull();
		const bigBtn = screen.getByRole('button', { name: 'Edit huge.log' });
		expect(bigBtn).toBeDisabled();

		const editBtn = screen.getByRole('button', { name: 'Edit nginx.conf' });
		expect(editBtn).not.toBeDisabled();
		await fireEvent.click(editBtn);

		const modal = await screen.findByTestId('file-editor-modal');
		expect(within(modal).getByTestId('editor-file-path').textContent).toContain('/etc/nginx/nginx.conf');
		expect(readFileContent).toHaveBeenCalledWith(42, '/etc/nginx/nginx.conf', undefined, expect.anything());
		first.unmount();

		// Viewer (files.read only) sees View action instead of Edit and opens read-only modal.
		mocks.user = {
			id: 3,
			username: 'reader',
			role: 'viewer',
			permissions: ['servers.read', 'files.read']
		};
		render(FilesPage);
		await waitFor(() => expect(screen.getByText('nginx.conf')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'Edit nginx.conf' })).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'View nginx.conf' }));
		const roModal = await screen.findByTestId('file-editor-modal');
		expect(within(roModal).getByTestId('editor-readonly-badge')).toHaveTextContent('Read-only');
	});
});
