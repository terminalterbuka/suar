import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import McpAccessCard from './McpAccessCard.svelte';
import {
	createMCPToken,
	getMCPStatus,
	listMCPTokens,
	revokeMCPToken,
	updateMCPTokenPolicy
} from '$lib/mcp/client';
import type { MCPStatusResponse, MCPTokenRecord } from '$lib/mcp/types';

vi.mock('$lib/mcp/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/mcp/client')>();
	return {
		...actual,
		getMCPStatus: vi.fn(),
		listMCPTokens: vi.fn(),
		createMCPToken: vi.fn(),
		revokeMCPToken: vi.fn(),
		updateMCPTokenPolicy: vi.fn()
	};
});

const v2Status: MCPStatusResponse = {
	enabled: true,
	rate_limit_rpm: 60,
	available_scopes: [
		{
			scope: 'observability:read',
			label: 'Observability Read',
			description: 'Read-only fleet metrics and inventory',
			default: true,
			mutating: false
		},
		{
			scope: 'logs:read',
			label: 'Logs Read',
			description: 'Read bounded runtime logs',
			default: false,
			mutating: false
		},
		{
			scope: 'runbooks:execute',
			label: 'Execute MCP-Allowed Runbooks',
			description: 'Execute runbooks marked mcp_allowed = true',
			default: false,
			mutating: true
		}
	],
	available_tools: ['list_servers', 'get_runtime_logs', 'execute_runbook'],
	tool_details: [
		{
			name: 'list_servers',
			scope: 'observability:read',
			description: 'List servers',
			mutating: false
		},
		{
			name: 'get_runtime_logs',
			scope: 'logs:read',
			description: 'Fetch bounded runtime logs',
			mutating: false
		},
		{
			name: 'execute_runbook',
			scope: 'runbooks:execute',
			description: 'Execute opted-in runbook',
			mutating: true
		}
	]
};

const existingTokens: MCPTokenRecord[] = [
	{
		id: 5,
		user_id: 1,
		name: 'Legacy Read-Only',
		token_prefix: 'suar_mcp_legacy1',
		expires_at: '2027-01-01T00:00:00Z',
		created_at: '2026-12-01T00:00:00Z'
	},
	{
		id: 6,
		user_id: 1,
		name: 'Ops Automation',
		token_prefix: 'suar_mcp_ops1234',
		scopes: ['observability:read', 'runbooks:execute'],
		expires_at: '2027-01-01T00:00:00Z',
		created_at: '2026-12-10T00:00:00Z'
	}
];

beforeEach(() => {
	vi.mocked(getMCPStatus).mockReset().mockResolvedValue(v2Status);
	vi.mocked(listMCPTokens).mockReset().mockResolvedValue(existingTokens);
	vi.mocked(createMCPToken).mockReset();
	vi.mocked(revokeMCPToken).mockReset().mockResolvedValue(undefined);
	vi.mocked(updateMCPTokenPolicy).mockReset();
});

describe('McpAccessCard — v2 Granular Scope Matrix', () => {
	it('pre-selects observability:read only, filters tools by scope, enforces >= 1 scope, and submits selected scopes', async () => {
		vi.mocked(createMCPToken).mockResolvedValueOnce({
			token: 'suar_mcp_new_scoped_token_xyz',
			token_info: {
				id: 99,
				user_id: 1,
				name: 'AI Ops',
				token_prefix: 'suar_mcp_new_sco',
				scopes: ['observability:read', 'logs:read', 'runbooks:execute'],
				expires_at: '2027-01-25T00:00:00Z',
				created_at: '2026-12-26T00:00:00Z'
			}
		});

		render(McpAccessCard);
		const matrix = await screen.findByTestId('mcp-scope-matrix');

		// Default scope checked; opt-in scopes unchecked
		const obsCb = within(matrix).getByTestId('mcp-scope-checkbox-observability:read') as HTMLInputElement;
		const logsCb = within(matrix).getByTestId('mcp-scope-checkbox-logs:read') as HTMLInputElement;
		const rbCb = within(matrix).getByTestId('mcp-scope-checkbox-runbooks:execute') as HTMLInputElement;
		expect(obsCb.checked).toBe(true);
		expect(logsCb.checked).toBe(false);
		expect(rbCb.checked).toBe(false);

		// Badges and tool hints rendered
		expect(within(matrix).getByTestId('mcp-scope-option-observability:read')).toHaveTextContent(
			'Read-only · Default'
		);
		expect(within(matrix).getByTestId('mcp-scope-option-runbooks:execute')).toHaveTextContent(
			'Mutating / Opt-in'
		);
		expect(within(matrix).getByTestId('mcp-scope-option-logs:read')).toHaveTextContent(
			'get_runtime_logs'
		);
		expect(screen.queryByTestId('mcp-mutating-warning')).toBeNull();

		// Allowed tools list only shows tools from selected scopes (list_servers, not execute_runbook)
		const toolBoxes = screen.getByTestId('mcp-tool-checkboxes');
		expect(within(toolBoxes).getByText('List Servers')).toBeTruthy();
		expect(within(toolBoxes).queryByText('Execute Runbook')).toBeNull();

		// Legacy token (no scopes field) displays observability:read; scoped token displays both
		expect(screen.getByTestId('mcp-token-scopes-5')).toHaveTextContent('observability:read');
		expect(screen.getByTestId('mcp-token-scopes-6')).toHaveTextContent('runbooks:execute');

		// Unchecking all scopes blocks submit with inline validation
		await fireEvent.input(screen.getByLabelText('Token name'), { target: { value: 'AI Ops' } });
		await fireEvent.click(obsCb);
		await fireEvent.click(screen.getByRole('button', { name: 'Create MCP token' }));
		expect(screen.getByTestId('mcp-action-error')).toHaveTextContent(
			'Select at least one permission scope.'
		);
		expect(vi.mocked(createMCPToken)).not.toHaveBeenCalled();

		// Re-check observability:read + opt-in logs:read + mutating runbooks:execute
		await fireEvent.click(obsCb);
		await fireEvent.click(logsCb);
		await fireEvent.click(rbCb);

		// Mutating security warning appears & execute_runbook becomes visible in tool subset
		expect(screen.getByTestId('mcp-mutating-warning')).toHaveTextContent('Allow MCP execution');
		expect(within(screen.getByTestId('mcp-tool-checkboxes')).getByText('Execute Runbook')).toBeTruthy();

		await fireEvent.click(screen.getByRole('button', { name: 'Create MCP token' }));

		await waitFor(() => {
			expect(vi.mocked(createMCPToken)).toHaveBeenCalledWith({
				name: 'AI Ops',
				expires_in_days: 30,
				approval_mode: 'mutating_only',
				max_blast_radius: 5,
				scopes: ['observability:read', 'logs:read', 'runbooks:execute']
			});
		});

		const modal = screen.getByTestId('mcp-copy-once-modal');
		expect(within(modal).getByTestId('mcp-created-token-scopes')).toHaveTextContent(
			'runbooks:execute'
		);

		const docsLink = screen.getByTestId('mcp-docs-link');
		expect(docsLink).toHaveAttribute('href', 'https://suar.terminalterbuka.com/docs/mcp/');
		expect(docsLink).toHaveAttribute('target', '_blank');
		expect(docsLink).toHaveAttribute('rel', 'noopener noreferrer');
	});

	it('edits an existing token guardrail policy via PATCH /api/mcp/tokens/{id}', async () => {
		vi.mocked(updateMCPTokenPolicy).mockResolvedValueOnce({
			...existingTokens[1],
			approval_mode: 'all_exec',
			max_blast_radius: 3
		});

		render(McpAccessCard);
		await screen.findByTestId('mcp-token-row-6');

		await fireEvent.click(screen.getByTestId('mcp-edit-policy-6'));
		expect(await screen.findByTestId('mcp-policy-modal')).toBeTruthy();

		await fireEvent.change(screen.getByTestId('mcp-edit-approval-mode'), {
			target: { value: 'all_exec' }
		});
		await fireEvent.input(screen.getByTestId('mcp-edit-blast-radius'), {
			target: { value: '3' }
		});
		await fireEvent.click(screen.getByTestId('mcp-policy-save-btn'));

		await waitFor(() => {
			expect(updateMCPTokenPolicy).toHaveBeenCalledWith(6, {
				approval_mode: 'all_exec',
				max_blast_radius: 3
			});
		});
		expect(screen.getByTestId('mcp-token-guardrails-6')).toHaveTextContent('HITL: All Executions');
		expect(screen.getByTestId('mcp-token-guardrails-6')).toHaveTextContent('Max 3 servers');
	});

	it('restricts policy relaxation (none on mutating scope & blast radius > 5) when canRelaxPolicy is false', async () => {
		render(McpAccessCard, { props: { canRelaxPolicy: false } });
		const matrix = await screen.findByTestId('mcp-scope-matrix');
		await fireEvent.click(within(matrix).getByTestId('mcp-scope-checkbox-runbooks:execute'));

		const modeSelect = screen.getByTestId('mcp-create-approval-mode') as HTMLSelectElement;
		const optionValues = Array.from(modeSelect.options).map((o) => o.value);
		expect(optionValues).not.toContain('none');
		expect(modeSelect.value).toBe('mutating_only');

		const blastInput = screen.getByTestId('mcp-create-blast-radius') as HTMLInputElement;
		expect(blastInput.max).toBe('5');
		await fireEvent.input(screen.getByLabelText('Token name'), { target: { value: 'Op Tok' } });
		await fireEvent.input(blastInput, { target: { value: '12' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Create MCP token' }));
		expect(screen.getByTestId('mcp-action-error')).toHaveTextContent('between 1 and 5 servers');
		expect(vi.mocked(createMCPToken)).not.toHaveBeenCalled();
	});
});
