import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import FileEditorModal from './FileEditorModal.svelte';
import { ApiError } from '$lib/api/client';
import { readFileContent, saveFileContent } from '$lib/files/client';
import type { FileContentResponse, FileContentSaveResponse } from '$lib/files/types';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

vi.mock('$lib/files/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/files/client')>();
	return {
		...actual,
		readFileContent: vi.fn(),
		saveFileContent: vi.fn()
	};
});

function makeLoaded(overrides: Partial<FileContentResponse> = {}): FileContentResponse {
	return {
		path: '/etc/nginx/nginx.conf',
		content: 'worker_processes auto;\n',
		size: 23,
		mode: '0644',
		modTime: '2026-12-01T10:00:00Z',
		sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
		...overrides
	};
}

function makeSaved(overrides: Partial<FileContentSaveResponse> = {}): FileContentSaveResponse {
	return {
		path: '/etc/nginx/nginx.conf',
		size: 25,
		modTime: '2026-12-10T10:00:00Z',
		sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
		...overrides
	};
}

beforeEach(() => {
	vi.mocked(readFileContent).mockReset().mockResolvedValue(makeLoaded());
	vi.mocked(saveFileContent).mockReset().mockResolvedValue(makeSaved());
});

describe('FileEditorModal', () => {
	it('loads content, inserts 2 spaces on Tab, marks dirty, and saves via Ctrl+S with expectedSha256', async () => {
		const onclose = vi.fn();
		const onsaved = vi.fn();

		render(FileEditorModal, {
			props: {
				open: true,
				serverId: 42,
				filePath: '/etc/nginx/nginx.conf',
				canWrite: true,
				onclose,
				onsaved
			}
		});

		const textarea = (await screen.findByTestId('file-editor-textarea')) as HTMLTextAreaElement;
		expect(textarea.value).toBe('worker_processes auto;\n');
		expect(screen.getByTestId('editor-file-path').textContent).toContain('/etc/nginx/nginx.conf');
		expect(screen.queryByTestId('editor-dirty-badge')).toBeNull();
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();

		textarea.setSelectionRange(0, 0);
		await fireEvent.keyDown(textarea, { key: 'Tab' });

		await waitFor(() => expect(textarea.value).toBe('  worker_processes auto;\n'));
		expect(screen.getByTestId('editor-dirty-badge')).toHaveTextContent('Unsaved changes');

		await fireEvent.keyDown(textarea, { key: 's', ctrlKey: true });

		await waitFor(() =>
			expect(saveFileContent).toHaveBeenCalledWith(
				42,
				'/etc/nginx/nginx.conf',
				'  worker_processes auto;\n',
				undefined,
				expect.objectContaining({
					expectedSha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
					force: false
				})
			)
		);
		expect(onsaved).toHaveBeenCalledTimes(1);
		expect(await screen.findByTestId('editor-save-notice')).toHaveTextContent('File saved.');
		expect(screen.queryByTestId('editor-dirty-badge')).toBeNull();
	});

	it('renders read-only mode when canWrite is false', async () => {
		render(FileEditorModal, {
			props: {
				open: true,
				serverId: 42,
				filePath: '/etc/nginx/nginx.conf',
				canWrite: false,
				onclose: vi.fn()
			}
		});

		const textarea = (await screen.findByTestId('file-editor-textarea')) as HTMLTextAreaElement;
		expect(textarea).toHaveAttribute('readonly');
		expect(screen.getByTestId('editor-readonly-badge')).toHaveTextContent('Read-only');
		expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
	});

	it('handles binary (415) and oversized (413) load errors clearly', async () => {
		vi.mocked(readFileContent).mockRejectedValueOnce(
			new ApiError(415, 'unsupported_media_type', 'Binary file not supported')
		);
		const first = render(FileEditorModal, {
			props: {
				open: true,
				serverId: 42,
				filePath: '/usr/bin/app',
				canWrite: true,
				onclose: vi.fn()
			}
		});

		const binErr = await screen.findByTestId('editor-load-error');
		expect(binErr.textContent).toContain('Binary or non-UTF-8');
		first.unmount();

		vi.mocked(readFileContent).mockRejectedValueOnce(
			new ApiError(413, 'file_too_large', 'Too large')
		);
		render(FileEditorModal, {
			props: {
				open: true,
				serverId: 42,
				filePath: '/var/log/huge.log',
				canWrite: true,
				onclose: vi.fn()
			}
		});

		const sizeErr = await screen.findByTestId('editor-load-error');
		expect(sizeErr.textContent).toContain('1 MiB');
	});

	it('handles 409 file_conflict with Reload and Overwrite actions', async () => {
		render(FileEditorModal, {
			props: {
				open: true,
				serverId: 42,
				filePath: '/etc/nginx/nginx.conf',
				canWrite: true,
				onclose: vi.fn()
			}
		});

		const textarea = (await screen.findByTestId('file-editor-textarea')) as HTMLTextAreaElement;
		await fireEvent.input(textarea, { target: { value: 'worker_processes 4;\n' } });

		vi.mocked(saveFileContent).mockRejectedValueOnce(
			new ApiError(409, 'file_conflict', 'Changed externally')
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));

		const conflictBanner = await screen.findByTestId('editor-conflict-banner');
		expect(conflictBanner.textContent).toContain('changed on the server');

		// Reload fetches latest content.
		vi.mocked(readFileContent).mockResolvedValueOnce(
			makeLoaded({
				content: 'worker_processes 8;\n',
				sha256: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
			})
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Reload' }));
		await waitFor(() =>
			expect((screen.getByTestId('file-editor-textarea') as HTMLTextAreaElement).value).toBe(
				'worker_processes 8;\n'
			)
		);

		// Edit again -> 409 -> Overwrite forces save with force=true.
		await fireEvent.input(screen.getByTestId('file-editor-textarea'), {
			target: { value: 'worker_processes 16;\n' }
		});
		vi.mocked(saveFileContent).mockRejectedValueOnce(
			new ApiError(409, 'file_conflict', 'Changed externally')
		);
		await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
		await screen.findByTestId('editor-conflict-banner');

		vi.mocked(saveFileContent).mockResolvedValueOnce(makeSaved());
		await fireEvent.click(screen.getByRole('button', { name: 'Overwrite' }));

		await waitFor(() =>
			expect(saveFileContent).toHaveBeenLastCalledWith(
				42,
				'/etc/nginx/nginx.conf',
				'worker_processes 16;\n',
				undefined,
				expect.objectContaining({ force: true })
			)
		);
	});

	it('prompts for confirmation before discarding unsaved changes', async () => {
		const onclose = vi.fn();
		render(FileEditorModal, {
			props: {
				open: true,
				serverId: 42,
				filePath: '/etc/nginx/nginx.conf',
				canWrite: true,
				onclose
			}
		});

		const textarea = await screen.findByTestId('file-editor-textarea');
		await fireEvent.input(textarea, { target: { value: 'dirty content' } });

		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		expect(await screen.findByTestId('editor-discard-confirm')).toBeTruthy();
		expect(onclose).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Keep editing' }));
		expect(screen.queryByTestId('editor-discard-confirm')).toBeNull();
		expect(onclose).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		expect(onclose).toHaveBeenCalledTimes(1);
	});
});
