import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import RunbookEditorModal from './RunbookEditorModal.svelte';
import { createRunbook, updateRunbook } from '$lib/runbooks/client';
import type { Runbook } from '$lib/runbooks/types';

vi.mock('$lib/runbooks/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runbooks/client')>();
	return {
		...actual,
		createRunbook: vi.fn(),
		updateRunbook: vi.fn()
	};
});

const existingRunbook: Runbook = {
	id: 42,
	name: 'Reload Nginx',
	description: 'Graceful reload',
	script: 'systemctl reload nginx',
	interpreter: 'bash',
	timeoutSeconds: 60,
	maxConcurrency: 5,
	defaultScopeType: 'all',
	defaultScopeId: null,
	parameters: [],
	mcp_allowed: true,
	createdBy: 1,
	updatedBy: 1,
	createdAt: '2026-12-01T00:00:00Z',
	updatedAt: '2026-12-01T00:00:00Z'
};

beforeEach(() => {
	vi.mocked(createRunbook).mockReset();
	vi.mocked(updateRunbook).mockReset();
});

describe('RunbookEditorModal — Admin-only Allow MCP execution toggle', () => {
	it('shows Allow MCP execution toggle for admins (default false) and submits mcp_allowed: true when checked', async () => {
		vi.mocked(createRunbook).mockResolvedValueOnce({ ...existingRunbook, id: 50, name: 'Safe Check' });
		const onSuccess = vi.fn();

		render(RunbookEditorModal, {
			props: { modal: { kind: 'create' }, isAdmin: true, onClose: vi.fn(), onSuccess }
		});

		const toggle = screen.getByTestId('runbook-mcp-allowed') as HTMLInputElement;
		expect(toggle.checked).toBe(false);

		await fireEvent.input(screen.getByLabelText('Runbook name'), {
			target: { value: 'Safe Check' }
		});
		await fireEvent.input(screen.getByLabelText('Script'), {
			target: { value: 'echo ok' }
		});
		await fireEvent.click(toggle);
		expect(toggle.checked).toBe(true);

		await fireEvent.click(screen.getByRole('button', { name: 'Create runbook' }));

		await waitFor(() => {
			expect(vi.mocked(createRunbook)).toHaveBeenCalledWith(
				expect.objectContaining({
					name: 'Safe Check',
					mcp_allowed: true
				})
			);
		});
		expect(onSuccess).toHaveBeenCalledWith('Created runbook "Safe Check".');
	});

	it('hides editable toggle for non-admin callers, omits mcp_allowed from payload, and shows read-only badge on edit', async () => {
		vi.mocked(updateRunbook).mockResolvedValueOnce(existingRunbook);
		const onSuccess = vi.fn();

		render(RunbookEditorModal, {
			props: {
				modal: { kind: 'edit', runbook: existingRunbook },
				isAdmin: false,
				onClose: vi.fn(),
				onSuccess
			}
		});

		expect(screen.queryByTestId('runbook-mcp-allowed')).toBeNull();
		expect(screen.getByTestId('runbook-mcp-allowed-readonly')).toHaveTextContent('MCP Allowed');

		await fireEvent.click(screen.getByRole('button', { name: 'Save runbook' }));

		await waitFor(() => {
			expect(vi.mocked(updateRunbook)).toHaveBeenCalledTimes(1);
		});
		const sentPayload = vi.mocked(updateRunbook).mock.calls[0][1];
		expect('mcp_allowed' in sentPayload).toBe(false);
	});
});
