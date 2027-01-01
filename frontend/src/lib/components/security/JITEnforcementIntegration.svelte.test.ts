import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import FileManager from '$lib/components/files/FileManager.svelte';
import RunbookEditorModal from '$lib/components/runbooks/RunbookEditorModal.svelte';
import RunbookExecuteModal from '$lib/components/runbooks/RunbookExecuteModal.svelte';
import { createDirectory, listFiles } from '$lib/files/client';
import { createRunbook, executeRunbook } from '$lib/runbooks/client';
import type { Runbook } from '$lib/runbooks/types';

vi.mock('$lib/files/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/files/client')>();
	return {
		...actual,
		listFiles: vi.fn(),
		createDirectory: vi.fn()
	};
});

vi.mock('$lib/runbooks/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runbooks/client')>();
	return {
		...actual,
		createRunbook: vi.fn(),
		executeRunbook: vi.fn()
	};
});

const approvalRunbook: Runbook = {
	id: 5,
	name: 'Restart Production App',
	description: 'Graceful restart',
	script: 'systemctl reload app',
	interpreter: 'sh',
	timeoutSeconds: 60,
	maxConcurrency: 2,
	defaultScopeType: 'all',
	defaultScopeId: null,
	parameters: [],
	mcp_allowed: false,
	require_approval: true,
	createdBy: 1,
	updatedBy: 1,
	createdAt: '2027-01-01T00:00:00Z',
	updatedAt: '2027-01-01T00:00:00Z'
};

beforeEach(() => {
	vi.mocked(listFiles).mockReset();
	vi.mocked(createDirectory).mockReset();
	vi.mocked(createRunbook).mockReset();
	vi.mocked(executeRunbook).mockReset();
});

describe('JIT & HITL Enforcement UI Integration', () => {
	it('displays JIT banner on SFTP 403 jit_approval_required and opens prefilled RequestJITModal', async () => {
		vi.mocked(listFiles).mockResolvedValueOnce({
			currentPath: '/etc/nginx',
			parentPath: '/etc',
			entries: [],
			truncated: false
		});
		vi.mocked(createDirectory).mockRejectedValueOnce(
			new ApiError(403, 'jit_approval_required', 'just-in-time approval is required for this server', undefined, {
				code: 'jit_approval_required',
				server_id: 42,
				capability: 'sftp_write',
				max_duration_minutes: 30
			})
		);

		render(FileManager, {
			props: { serverId: 42, serverName: 'prod-web', canWrite: true }
		});
		await waitFor(() => expect(listFiles).toHaveBeenCalled());

		await fireEvent.click(screen.getByRole('button', { name: /New folder/i }));
		const folderInput = await screen.findByLabelText(/Folder name/i);
		await fireEvent.input(folderInput, { target: { value: 'conf.d' } });
		await fireEvent.click(screen.getByRole('button', { name: /^Create folder$/i }));

		expect(await screen.findByTestId('files-jit-required-banner')).toHaveTextContent(
			'up to 30 minutes'
		);
		await fireEvent.click(screen.getByTestId('files-request-jit-btn'));
		expect(await screen.findByTestId('request-jit-modal')).toBeTruthy();
		expect((screen.getByTestId('jit-cap-sftp_write') as HTMLInputElement).checked).toBe(true);
	});

	it('renders pending approval banner with review deep-link on Runbook 202 pending_approval', async () => {
		vi.mocked(executeRunbook).mockResolvedValueOnce({
			status: 'pending_approval',
			approval: {
				id: 303,
				kind: 'runbook_exec',
				status: 'pending',
				requester_user_id: 2,
				target_server_ids: [42],
				capabilities: ['runbook'],
				reason: 'Planned config reload after cert update',
				payload_summary: { runbook_name: 'Restart Production App' },
				payload_digest: 'abc123',
				requested_duration_minutes: 0,
				pending_expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
				created_at: new Date().toISOString(),
				updated_at: new Date().toISOString()
			}
		});

		render(RunbookExecuteModal, {
			props: {
				runbook: approvalRunbook,
				onClose: vi.fn(),
				onExecuted: vi.fn()
			}
		});

		await fireEvent.input(screen.getByTestId('runbook-approval-reason'), {
			target: { value: 'Planned config reload after cert update' }
		});
		await fireEvent.click(screen.getByRole('button', { name: /Execute/i }));

		await waitFor(() => {
			expect(executeRunbook).toHaveBeenCalledWith(
				5,
				expect.objectContaining({
					scopeType: 'all',
					approval_reason: 'Planned config reload after cert update'
				})
			);
		});

		const link = await screen.findByTestId('runbook-pending-approval-link');
		expect(link).toHaveAttribute('href', '/security?tab=approvals&request=303');
	});

	it('submits require_approval toggle from RunbookEditorModal', async () => {
		vi.mocked(createRunbook).mockResolvedValueOnce(approvalRunbook);
		const onSuccess = vi.fn();

		render(RunbookEditorModal, {
			props: {
				modal: { kind: 'create' },
				isAdmin: true,
				onClose: vi.fn(),
				onSuccess
			}
		});

		await fireEvent.input(screen.getByLabelText('Runbook name'), {
			target: { value: 'Restart Production App' }
		});
		await fireEvent.input(screen.getByLabelText('Script'), {
			target: { value: 'systemctl reload app' }
		});
		await fireEvent.click(screen.getByTestId('runbook-require-approval'));
		await fireEvent.click(screen.getByRole('button', { name: 'Create runbook' }));

		await waitFor(() => {
			expect(createRunbook).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'Restart Production App',
					require_approval: true
				})
			);
		});
	});
});
