import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import RunbooksPage from './+page.svelte';
import { listGroups, listServers, listTags, type ServerResponse } from '$lib/api/client';
import {
	cancelRunbookRun,
	createRunbook,
	deleteRunbook,
	executeRunbook,
	getRunbookRun,
	listRunbookRuns,
	listRunbooks,
	updateRunbook
} from '$lib/runbooks/client';
import type {
	RunDetail,
	Runbook,
	RunbookRun,
	RunbookRunsListResponse,
	RunbooksListResponse
} from '$lib/runbooks/types';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin' as 'admin' | 'operator' | 'viewer',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'runbooks.read', 'runbooks.execute', 'runbooks.manage'],
		accessScope: undefined as 'all' | 'restricted' | undefined,
		allowedGroups: undefined as Array<{ id: number; name: string }> | undefined,
		allowedTags: undefined as Array<{ id: number; name: string }> | undefined
	}
}));

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('$app/state', () => ({
	page: {
		get data() {
			return { user: mocks.user };
		}
	}
}));
vi.mock('$lib/runbooks/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/runbooks/client')>();
	return {
		...actual,
		listRunbooks: vi.fn(),
		createRunbook: vi.fn(),
		updateRunbook: vi.fn(),
		deleteRunbook: vi.fn(),
		executeRunbook: vi.fn(),
		listRunbookRuns: vi.fn(),
		getRunbookRun: vi.fn(),
		cancelRunbookRun: vi.fn()
	};
});
vi.mock('$lib/api/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/api/client')>();
	return {
		...actual,
		listGroups: vi.fn(),
		listTags: vi.fn(),
		listServers: vi.fn()
	};
});

const sampleServers: ServerResponse[] = [
	{
		id: 101,
		name: 'prod-web-01',
		hostname: '10.0.1.10',
		port: 22,
		username: 'ops',
		authMethod: 'ssh_key',
		credentialStatus: 'ok',
		hostKeyStatus: 'trusted',
		hostKeyAddedAt: '2026-12-01T00:00:00Z',
		os: 'Ubuntu 24.04',
		kernel: '6.8.0',
		architecture: 'x86_64',
		remoteHostname: 'prod-web-01',
		status: 'reachable',
		lastTestedAt: '2026-12-10T10:00:00Z',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-10T10:00:00Z'
	},
	{
		id: 102,
		name: 'prod-web-02',
		hostname: '10.0.1.11',
		port: 22,
		username: 'ops',
		authMethod: 'ssh_key',
		credentialStatus: 'ok',
		hostKeyStatus: 'trusted',
		hostKeyAddedAt: '2026-12-01T00:00:00Z',
		os: 'Ubuntu 24.04',
		kernel: '6.8.0',
		architecture: 'x86_64',
		remoteHostname: 'prod-web-02',
		status: 'reachable',
		lastTestedAt: '2026-12-10T10:00:00Z',
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-10T10:00:00Z'
	}
];

const sampleRunbooks: Runbook[] = [
	{
		id: 1,
		name: 'Deploy Config Reload',
		description: 'Validates and reloads service configuration',
		script: 'echo "Reloading $SERVICE_NAME"',
		interpreter: 'bash',
		timeoutSeconds: 120,
		maxConcurrency: 4,
		defaultScopeType: 'all',
		defaultScopeId: null,
		parameters: [
			{
				name: 'SERVICE_NAME',
				label: 'Service Name',
				defaultValue: 'nginx',
				required: true,
				secret: false
			},
			{
				name: 'API_TOKEN',
				label: 'Deploy Token',
				defaultValue: '',
				required: true,
				secret: true
			}
		],
		createdBy: 1,
		updatedBy: 1,
		createdAt: '2026-12-01T00:00:00Z',
		updatedAt: '2026-12-01T00:00:00Z',
		lastRun: {
			id: 201,
			status: 'completed',
			startedAt: '2026-12-10T10:00:00Z',
			finishedAt: '2026-12-10T10:00:05Z',
			targetCount: 2,
			succeededCount: 2,
			failedCount: 0,
			canceledCount: 0
		}
	},
	{
		id: 2,
		name: 'Disk Cleanup',
		description: 'Prunes old journal logs',
		script: 'journalctl --vacuum-time=7d',
		interpreter: 'sh',
		timeoutSeconds: 60,
		maxConcurrency: 2,
		defaultScopeType: 'group',
		defaultScopeId: 7,
		parameters: [],
		createdBy: 1,
		updatedBy: 1,
		createdAt: '2026-12-02T00:00:00Z',
		updatedAt: '2026-12-02T00:00:00Z',
		lastRun: null
	}
];

const sampleRunbooksResponse: RunbooksListResponse = {
	items: sampleRunbooks,
	summary: {
		totalRunbooks: 2,
		activeRuns: 1,
		completed24h: 4,
		failedOrPartial24h: 1
	}
};

const sampleRuns: RunbookRun[] = [
	{
		id: 201,
		runbookId: 1,
		runbookName: 'Deploy Config Reload',
		scriptSnapshot: 'echo "Reloading $SERVICE_NAME"',
		interpreter: 'bash',
		timeoutSeconds: 120,
		maxConcurrency: 4,
		scopeType: 'all',
		scopeId: null,
		targetCount: 2,
		succeededCount: 2,
		failedCount: 0,
		canceledCount: 0,
		status: 'completed',
		parameterValues: {
			SERVICE_NAME: 'nginx',
			API_TOKEN: '[REDACTED]'
		},
		triggeredBy: 1,
		triggeredByUsername: 'admin',
		startedAt: '2026-12-10T10:00:00Z',
		finishedAt: '2026-12-10T10:00:05Z'
	},
	{
		id: 202,
		runbookId: 2,
		runbookName: 'Disk Cleanup',
		scriptSnapshot: 'journalctl --vacuum-time=7d',
		interpreter: 'sh',
		timeoutSeconds: 60,
		maxConcurrency: 2,
		scopeType: 'group',
		scopeId: 7,
		targetCount: 2,
		succeededCount: 1,
		failedCount: 0,
		canceledCount: 0,
		status: 'running',
		parameterValues: {},
		triggeredBy: 2,
		triggeredByUsername: 'operator',
		startedAt: '2026-12-10T10:15:00Z',
		finishedAt: null
	}
];

const sampleRunsResponse: RunbookRunsListResponse = {
	items: sampleRuns,
	pagination: {
		page: 1,
		pageSize: 20,
		total: 2,
		totalPages: 1
	}
};

const sampleRunDetail201: RunDetail = {
	run: sampleRuns[0],
	targets: [
		{
			id: 901,
			runId: 201,
			serverId: 101,
			serverName: 'prod-web-01',
			status: 'succeeded',
			exitCode: 0,
			output: 'nginx syntax is ok\nreloaded successfully\n',
			outputTruncated: false,
			errorMessage: '',
			startedAt: '2026-12-10T10:00:01Z',
			finishedAt: '2026-12-10T10:00:03Z'
		},
		{
			id: 902,
			runId: 201,
			serverId: 102,
			serverName: 'prod-web-02',
			status: 'succeeded',
			exitCode: 0,
			output: 'trimmed log output...',
			outputTruncated: true,
			errorMessage: '',
			startedAt: '2026-12-10T10:00:01Z',
			finishedAt: '2026-12-10T10:00:04Z'
		}
	]
};

beforeEach(() => {
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'runbooks.read', 'runbooks.execute', 'runbooks.manage'],
		accessScope: undefined,
		allowedGroups: undefined,
		allowedTags: undefined
	};
	vi.mocked(listRunbooks).mockReset().mockResolvedValue(sampleRunbooksResponse);
	vi.mocked(listRunbookRuns).mockReset().mockResolvedValue(sampleRunsResponse);
	vi.mocked(createRunbook).mockReset();
	vi.mocked(updateRunbook).mockReset();
	vi.mocked(deleteRunbook).mockReset().mockResolvedValue(undefined);
	vi.mocked(executeRunbook).mockReset();
	vi.mocked(getRunbookRun).mockReset().mockResolvedValue(sampleRunDetail201);
	vi.mocked(cancelRunbookRun).mockReset();
	vi.mocked(listGroups)
		.mockReset()
		.mockResolvedValue([{ id: 7, name: 'Web Tier', description: null, createdAt: '', updatedAt: '' }]);
	vi.mocked(listTags)
		.mockReset()
		.mockResolvedValue([{ id: 3, name: 'production', createdAt: '' }]);
	vi.mocked(listServers).mockReset().mockResolvedValue(sampleServers);

	Object.defineProperty(navigator, 'clipboard', {
		configurable: true,
		value: {
			writeText: vi.fn().mockResolvedValue(undefined)
		}
	});
});

describe('runbooks page', () => {
	it('renders access denied without calling APIs when runbooks.read is missing', () => {
		mocks.user = {
			...mocks.user,
			role: 'viewer',
			permissions: ['servers.read']
		};
		render(RunbooksPage);
		expect(screen.getByTestId('runbooks-access-denied')).toBeTruthy();
		expect(screen.getByText('Access denied')).toBeTruthy();
		expect(vi.mocked(listRunbooks)).not.toHaveBeenCalled();
		expect(vi.mocked(listRunbookRuns)).not.toHaveBeenCalled();
	});

	it('enforces RBAC across admin, operator, and viewer roles', async () => {
		// 1. Admin sees New Runbook, ActionMenu (Edit, Delete), Run, and Cancel
		const { unmount } = render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());
		expect(screen.getAllByRole('button', { name: /New Runbook/i }).length).toBeGreaterThan(0);
		expect(screen.getByRole('button', { name: 'Run Deploy Config Reload' })).toBeTruthy();
		const row1 = screen.getByTestId('runbook-row-1');
		await fireEvent.click(within(row1).getByTestId('runbook-actions-btn-1'));
		const menu = within(row1).getByRole('menu', { name: 'More actions for Deploy Config Reload' });
		expect(within(menu).getByRole('menuitem', { name: 'Edit' })).toBeTruthy();
		expect(within(menu).getByRole('menuitem', { name: 'Delete' })).toBeTruthy();
		await fireEvent.click(within(row1).getByTestId('runbook-actions-btn-1'));

		await fireEvent.click(screen.getByRole('tab', { name: /Execution History/i }));
		await waitFor(() => expect(screen.getByTestId('run-row-202')).toBeTruthy());
		expect(screen.getByRole('button', { name: 'Cancel run 202' })).toBeTruthy();
		unmount();

		// 2. Operator sees Run & Cancel only (no New Runbook or manage ActionMenu)
		mocks.user = {
			...mocks.user,
			username: 'operator',
			role: 'operator',
			permissions: ['servers.read', 'runbooks.read', 'runbooks.execute']
		};
		const opRender = render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());
		expect(screen.queryByRole('button', { name: /New Runbook/i })).toBeNull();
		expect(screen.queryByTestId('runbook-actions-btn-1')).toBeNull();
		expect(screen.getByRole('button', { name: 'Run Deploy Config Reload' })).toBeTruthy();

		await fireEvent.click(screen.getByRole('tab', { name: /Execution History/i }));
		await waitFor(() => expect(screen.getByTestId('run-row-202')).toBeTruthy());
		expect(screen.getByRole('button', { name: 'Cancel run 202' })).toBeTruthy();
		opRender.unmount();

		// 3. Viewer with runbooks.read is strictly read-only (no Actions column, Run, New, Edit, Delete, Cancel)
		mocks.user = {
			...mocks.user,
			username: 'viewer',
			role: 'viewer',
			permissions: ['servers.read', 'runbooks.read']
		};
		render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());
		expect(screen.queryByRole('button', { name: /New Runbook/i })).toBeNull();
		expect(screen.queryByRole('button', { name: /Run /i })).toBeNull();
		expect(screen.queryByTestId('runbook-actions-btn-1')).toBeNull();
		expect(screen.queryByRole('columnheader', { name: 'Actions' })).toBeNull();

		await fireEvent.click(screen.getByRole('tab', { name: /Execution History/i }));
		await waitFor(() => expect(screen.getByTestId('run-row-202')).toBeTruthy());
		expect(screen.queryByRole('button', { name: /Cancel run/i })).toBeNull();
		expect(screen.getByRole('button', { name: 'Inspect run 202' })).toBeTruthy();
	});

	it('renders calm restricted-scope empty state in execution history when no servers are assigned', async () => {
		mocks.user = {
			...mocks.user,
			username: 'restricted-viewer',
			role: 'viewer',
			permissions: ['servers.read', 'runbooks.read'],
			accessScope: 'restricted',
			allowedGroups: [],
			allowedTags: []
		};
		vi.mocked(listRunbooks).mockResolvedValueOnce({
			items: [],
			summary: { totalRunbooks: 0, activeRuns: 0, completed24h: 0, failedOrPartial24h: 0 }
		});
		vi.mocked(listRunbookRuns).mockResolvedValueOnce({
			items: [],
			pagination: { page: 1, pageSize: 20, total: 0, totalPages: 1 }
		});

		render(RunbooksPage);
		await waitFor(() => expect(screen.getByText('No runbooks saved yet')).toBeTruthy());
		expect(screen.queryByRole('button', { name: /New Runbook/i })).toBeNull();

		await fireEvent.click(screen.getByRole('tab', { name: /Execution History/i }));
		await waitFor(() => expect(screen.getByText('No servers assigned to your scope')).toBeTruthy());
		expect(
			screen.getByText('Runbook executions for assigned server groups or tags will appear here.')
		).toBeTruthy();
	});

	it('creates a runbook with dynamic parameter rows and deletes a runbook via RunbookEditorModal', async () => {
		const createdRunbook: Runbook = {
			id: 3,
			name: 'Cache Flush',
			description: 'Clears Redis keys',
			script: 'redis-cli FLUSHDB',
			interpreter: 'sh',
			timeoutSeconds: 45,
			maxConcurrency: 3,
			defaultScopeType: 'all',
			defaultScopeId: null,
			parameters: [
				{
					name: 'TARGET_ENV',
					label: 'Target Environment',
					defaultValue: 'staging',
					required: true,
					secret: false
				}
			],
			createdBy: 1,
			updatedBy: 1,
			createdAt: '2026-12-10T11:00:00Z',
			updatedAt: '2026-12-10T11:00:00Z',
			lastRun: null
		};
		vi.mocked(createRunbook).mockResolvedValue(createdRunbook);

		render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());

		const summarySection = screen.getByRole('region', { name: 'Runbooks summary' });
		expect(within(summarySection).getByText('Saved Runbooks')).toBeTruthy();
		expect(within(summarySection).getByText('Active Runs')).toBeTruthy();
		expect(within(summarySection).getByText('Completed (24h)')).toBeTruthy();
		expect(within(summarySection).getByText('Failed / Partial (24h)')).toBeTruthy();

		await fireEvent.click(screen.getAllByRole('button', { name: /New Runbook/i })[0]);
		const dialog = screen.getByRole('dialog');

		await fireEvent.input(within(dialog).getByLabelText('Runbook name'), {
			target: { value: 'Cache Flush' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Description'), {
			target: { value: 'Clears Redis keys' }
		});
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Interpreter' }));
		await fireEvent.click(screen.getByRole('option', { name: 'POSIX sh (sh)' }));
		await fireEvent.input(within(dialog).getByLabelText('Timeout (seconds)'), {
			target: { value: '45' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Max concurrency'), {
			target: { value: '3' }
		});

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Add parameter' }));
		await fireEvent.input(within(dialog).getByLabelText('Parameter 1 name'), {
			target: { value: 'target_env' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Parameter 1 label'), {
			target: { value: 'Target Environment' }
		});
		await fireEvent.input(within(dialog).getByLabelText('Parameter 1 default value'), {
			target: { value: 'staging' }
		});
		await fireEvent.click(within(dialog).getByLabelText('Parameter 1 required'));

		await fireEvent.input(within(dialog).getByLabelText('Script'), {
			target: { value: 'redis-cli FLUSHDB' }
		});

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Create runbook' }));

		await waitFor(() => {
			expect(vi.mocked(createRunbook)).toHaveBeenCalledWith({
				name: 'Cache Flush',
				description: 'Clears Redis keys',
				script: 'redis-cli FLUSHDB',
				interpreter: 'sh',
				timeoutSeconds: 45,
				maxConcurrency: 3,
				defaultScopeType: 'all',
				defaultScopeId: null,
				parameters: [
					{
						name: 'TARGET_ENV',
						label: 'Target Environment',
						defaultValue: 'staging',
						required: true,
						secret: false
					}
				],
				require_approval: false,
				mcp_allowed: false
			});
		});
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByTestId('runbooks-status-notice')).toHaveTextContent(
			'Created runbook "Cache Flush".'
		);

		// Delete Disk Cleanup via ActionMenu
		const row2 = screen.getByTestId('runbook-row-2');
		await fireEvent.click(within(row2).getByTestId('runbook-actions-btn-2'));
		await fireEvent.click(within(row2).getByRole('menuitem', { name: 'Delete' }));
		const deleteDialog = screen.getByRole('dialog');
		await fireEvent.click(within(deleteDialog).getByRole('button', { name: 'Delete' }));
		await waitFor(() => expect(vi.mocked(deleteRunbook)).toHaveBeenCalledWith(2));
	});

	it('executes a runbook with custom scope and secret parameter and opens live detail panel', async () => {
		const startedRun: RunbookRun = {
			id: 305,
			runbookId: 1,
			runbookName: 'Deploy Config Reload',
			scriptSnapshot: 'echo "Reloading $SERVICE_NAME"',
			interpreter: 'bash',
			timeoutSeconds: 120,
			maxConcurrency: 4,
			scopeType: 'custom',
			scopeId: null,
			targetCount: 1,
			succeededCount: 1,
			failedCount: 0,
			canceledCount: 0,
			status: 'completed',
			parameterValues: {
				SERVICE_NAME: 'nginx',
				API_TOKEN: '[REDACTED]'
			},
			triggeredBy: 1,
			triggeredByUsername: 'admin',
			startedAt: '2026-12-10T11:10:00Z',
			finishedAt: '2026-12-10T11:10:02Z'
		};
		const startedDetail: RunDetail = {
			run: startedRun,
			targets: [
				{
					id: 955,
					runId: 305,
					serverId: 101,
					serverName: 'prod-web-01',
					status: 'succeeded',
					exitCode: 0,
					output: 'Reloading nginx\n',
					outputTruncated: false,
					errorMessage: '',
					startedAt: '2026-12-10T11:10:00Z',
					finishedAt: '2026-12-10T11:10:02Z'
				}
			]
		};
		vi.mocked(executeRunbook).mockResolvedValue(startedDetail);

		render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('button', { name: 'Run Deploy Config Reload' }));
		const dialog = screen.getByRole('dialog');
		expect(within(dialog).getByTestId('execute-script-preview')).toHaveTextContent(
			'echo "Reloading $SERVICE_NAME"'
		);

		// Switch to Custom Servers scope
		await fireEvent.click(within(dialog).getByRole('combobox', { name: 'Target scope' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Custom Servers' }));
		await waitFor(() => expect(vi.mocked(listServers)).toHaveBeenCalled());
		expect(within(dialog).getByTestId('custom-scope-count')).toHaveTextContent('0 of 2 selected');

		await fireEvent.click(within(dialog).getByLabelText(/prod-web-01/));
		expect(within(dialog).getByTestId('custom-scope-count')).toHaveTextContent('1 of 2 selected');

		// Secret parameter renders as password input
		const secretInput = within(dialog).getByLabelText(/Deploy Token/) as HTMLInputElement;
		expect(secretInput.type).toBe('password');
		await fireEvent.input(secretInput, { target: { value: 's3cr3t-token' } });

		await fireEvent.click(within(dialog).getByRole('button', { name: 'Execute on Fleet' }));

		await waitFor(() => {
			expect(vi.mocked(executeRunbook)).toHaveBeenCalledWith(1, {
				scopeType: 'custom',
				serverIds: [101],
				parameters: {
					SERVICE_NAME: 'nginx',
					API_TOKEN: 's3cr3t-token'
				}
			});
		});

		expect(screen.queryByRole('dialog')).toBeNull();
		const panel = screen.getByTestId('runbook-run-detail-panel');
		expect(panel).toHaveTextContent('Run #305');
		expect(within(panel).getByTestId('run-applied-parameters')).toHaveTextContent(
			'API_TOKEN=[REDACTED]'
		);
		expect(within(panel).getByTestId('run-target-955')).toHaveTextContent('Reloading nginx');
	});

	it('filters execution history, inspects per-host stdout/exit code, copies output, and cancels running run', async () => {
		const canceledDetail: RunDetail = {
			run: {
				...sampleRuns[1],
				status: 'canceled',
				canceledCount: 1,
				finishedAt: '2026-12-10T10:15:20Z'
			},
			targets: []
		};
		vi.mocked(cancelRunbookRun).mockResolvedValue(canceledDetail);

		render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());

		await fireEvent.click(screen.getByRole('tab', { name: /Execution History/i }));
		await waitFor(() => expect(screen.getByTestId('run-row-201')).toBeTruthy());

		// Filter by status
		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by run status' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Completed' }));
		await waitFor(() => {
			expect(vi.mocked(listRunbookRuns)).toHaveBeenLastCalledWith(
				{ page: 1, pageSize: 20, status: 'completed' },
				undefined,
				expect.any(Object)
			);
		});

		// Inspect run 201
		await fireEvent.click(screen.getByRole('button', { name: 'Inspect run 201' }));
		await waitFor(() => expect(vi.mocked(getRunbookRun)).toHaveBeenCalledWith(201, undefined, expect.any(Object)));

		const panel = screen.getByTestId('runbook-run-detail-panel');
		const target1 = within(panel).getByTestId('run-target-901');
		expect(target1).toHaveTextContent('prod-web-01');
		expect(target1).toHaveTextContent('Exit Code: 0');
		expect(target1).toHaveTextContent('nginx syntax is ok');

		const target2 = within(panel).getByTestId('run-target-902');
		expect(target2).toHaveTextContent('Output truncated');

		// Copy output
		await fireEvent.click(within(target1).getByRole('button', { name: 'Copy output for prod-web-01' }));
		await waitFor(() => {
			expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
				'nginx syntax is ok\nreloaded successfully\n'
			);
		});

		// Cancel running run 202
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel run 202' }));
		await waitFor(() => expect(vi.mocked(cancelRunbookRun)).toHaveBeenCalledWith(202));
		expect(screen.getByTestId('runbooks-status-notice')).toHaveTextContent('Canceled run #202.');
	});

	it('renders MCP Allowed badge only on runbooks with mcp_allowed=true', async () => {
		vi.mocked(listRunbooks).mockResolvedValueOnce({
			items: [
				{ ...sampleRunbooks[0], mcp_allowed: true },
				{ ...sampleRunbooks[1], mcp_allowed: false }
			],
			summary: {
				totalRunbooks: 2,
				activeRuns: 0,
				completed24h: 0,
				failedOrPartial24h: 0
			}
		});

		render(RunbooksPage);
		await waitFor(() => expect(screen.getByTestId('runbook-row-1')).toBeTruthy());

		expect(screen.getByTestId('runbook-mcp-badge-1')).toHaveTextContent('MCP Allowed');
		expect(screen.queryByTestId('runbook-mcp-badge-2')).toBeNull();
	});
});
