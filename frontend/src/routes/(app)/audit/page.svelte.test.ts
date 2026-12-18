import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import AuditPage from './+page.svelte';
import { listAuditEvents } from '$lib/audit/client';
import type { AuditEventRecord, AuditEventsResponse } from '$lib/audit/types';
import { formatLocalTime, formatUtcTime } from '$lib/utils/datetime';

const mocks = vi.hoisted(() => ({
	user: {
		id: 1,
		username: 'admin',
		role: 'admin' as 'admin' | 'operator' | 'viewer',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'users.manage', 'audit.read']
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
vi.mock('$lib/audit/client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/audit/client')>();
	return {
		...actual,
		listAuditEvents: vi.fn()
	};
});

const sampleItems: AuditEventRecord[] = [
	{
		id: 101,
		userId: 1,
		username: 'admin',
		userRole: 'admin',
		action: 'users.create',
		resourceType: 'user',
		resourceId: 4,
		outcome: 'success',
		correlationId: 'corr-abc-101',
		metadata: { targetUsername: 'carol', assignedRole: 'viewer' },
		createdAt: '2026-12-10T10:15:00Z'
	},
	{
		id: 102,
		userId: 2,
		username: 'alice',
		userRole: 'operator',
		action: 'files.upload',
		resourceType: 'server',
		resourceId: 42,
		outcome: 'denied',
		correlationId: 'corr-xyz-102',
		source: 'web',
		metadata: { path: '/etc/shadow', reason: 'permission_denied' },
		createdAt: '2026-12-10T09:45:00Z'
	},
	{
		id: 103,
		userId: 1,
		username: 'admin',
		userRole: 'admin',
		action: 'mcp.tool.call',
		resourceType: 'mcp_tool',
		resourceId: 42,
		outcome: 'success',
		correlationId: 'corr-mcp-103',
		source: 'mcp',
		metadata: { mcp_token_prefix: 'suar_mcp_abc', tool: 'get_power_telemetry', server_id: 42 },
		createdAt: '2026-12-10T09:30:00Z'
	}
];

function makeResponse(overrides: Partial<AuditEventsResponse> = {}): AuditEventsResponse {
	return {
		items: sampleItems,
		pagination: {
			page: 1,
			pageSize: 25,
			total: 30,
			totalPages: 2
		},
		filters: {
			actions: ['users.create', 'files.upload', 'auth.login'],
			users: [
				{ id: 1, username: 'admin', role: 'admin' },
				{ id: 2, username: 'alice', role: 'operator' }
			]
		},
		...overrides
	};
}

beforeEach(() => {
	mocks.user = {
		id: 1,
		username: 'admin',
		role: 'admin',
		createdAt: '2026-01-01T00:00:00Z',
		permissions: ['servers.read', 'users.manage', 'audit.read']
	};
	vi.mocked(listAuditEvents).mockReset().mockResolvedValue(makeResponse());
});

describe('audit events page', () => {
	it('renders access denied without calling listAuditEvents when audit.read is missing', () => {
		mocks.user = {
			...mocks.user,
			role: 'operator',
			permissions: ['servers.read']
		};
		render(AuditPage);
		expect(screen.getByTestId('audit-access-denied')).toBeTruthy();
		expect(screen.getByText('Access denied')).toBeTruthy();
		expect(vi.mocked(listAuditEvents)).not.toHaveBeenCalled();
	});

	it('renders audit events table, filters, and pagination', async () => {
		render(AuditPage);
		await waitFor(() => expect(screen.getByTestId('audit-row-101')).toBeTruthy());

		expect(screen.getByRole('heading', { name: 'Audit Events' })).toBeTruthy();
		expect(screen.getByText('30 events')).toBeTruthy();
		expect(screen.getByText('Page 1 of 2')).toBeTruthy();
		expect(screen.getByTestId('audit-row-101')).toHaveTextContent('User created');
		expect(screen.getByTestId('audit-row-102')).toHaveTextContent('File uploaded');
		expect(within(screen.getByTestId('audit-row-103')).getByTestId('audit-source-mcp')).toHaveTextContent('MCP');
		expect(within(screen.getByTestId('audit-row-101')).queryByTestId('audit-source-mcp')).toBeNull();
	});

	it('applies search, action/category, actor, and time range filters and clears them', async () => {
		render(AuditPage);
		await waitFor(() => expect(screen.getByTestId('audit-row-101')).toBeTruthy());

		await fireEvent.input(screen.getByLabelText('Search audit events'), {
			target: { value: 'carol' }
		});
		await fireEvent.submit(screen.getByRole('search'));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ q: 'carol', page: 1 }),
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by action or category' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Users' }));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ action: 'users', page: 1 }),
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by actor' }));
		await fireEvent.click(screen.getByRole('option', { name: 'alice (operator)' }));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ userId: 2, page: 1 }),
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by time range' }));
		await fireEvent.click(screen.getByRole('option', { name: 'Last 24 hours' }));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ from: expect.any(String), page: 1 }),
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('combobox', { name: 'Filter by source' }));
		await fireEvent.click(screen.getByRole('option', { name: 'MCP' }));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ source: 'mcp', page: 1 }),
				undefined,
				expect.any(Object)
			);
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				{
					q: undefined,
					action: undefined,
					source: undefined,
					userId: undefined,
					from: undefined,
					page: 1,
					pageSize: 25
				},
				undefined,
				expect.any(Object)
			);
		});
	});

	it('paginates with Next button and opens side detail panel with formatted metadata, Raw JSON toggle, and Copy JSON', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		Object.defineProperty(navigator, 'clipboard', {
			configurable: true,
			value: { writeText }
		});

		render(AuditPage);
		await waitFor(() => expect(screen.getByTestId('audit-row-101')).toBeTruthy());

		await fireEvent.click(screen.getByTestId('audit-row-101'));
		const panel = screen.getByTestId('audit-detail-panel');
		expect(within(panel).getByText('User created')).toBeTruthy();
		expect(within(panel).getByText('users.create')).toBeTruthy();
		expect(within(panel).getByText('corr-abc-101')).toBeTruthy();
		const expectedTs = formatLocalTime('2026-12-10T10:15:00Z') ?? '2026-12-10T10:15:00Z';
		const tsEl = within(panel).getByText(expectedTs);
		expect(tsEl).toBeTruthy();
		expect(tsEl.getAttribute('title')).toBe(formatUtcTime('2026-12-10T10:15:00Z'));

		// Formatted metadata shown by default
		const formattedDl = within(panel).getByTestId('audit-metadata-formatted');
		expect(within(formattedDl).getByText('Target username')).toBeTruthy();
		expect(within(formattedDl).getByText('carol')).toBeTruthy();
		expect(within(formattedDl).getByText('Assigned role')).toBeTruthy();
		expect(within(formattedDl).getByText('viewer')).toBeTruthy();

		// Toggle to Raw JSON <pre>
		const toggleBtn = within(panel).getByTestId('audit-metadata-toggle');
		expect(toggleBtn.getAttribute('aria-pressed')).toBe('false');
		await fireEvent.click(toggleBtn);
		expect(toggleBtn.getAttribute('aria-pressed')).toBe('true');
		expect(within(panel).queryByTestId('audit-metadata-formatted')).toBeNull();
		expect(within(panel).getByText(/"targetUsername": "carol"/)).toBeTruthy();

		// Copy JSON copies formatted JSON string
		await fireEvent.click(within(panel).getByTestId('audit-metadata-copy'));
		await waitFor(() =>
			expect(writeText).toHaveBeenCalledWith(
				JSON.stringify(sampleItems[0].metadata, null, 2)
			)
		);
		expect(within(panel).getByText('Copied')).toBeTruthy();

		// Selecting another event resets Raw JSON toggle back to formatted view
		await fireEvent.click(screen.getByTestId('audit-row-102'));
		expect(toggleBtn.getAttribute('aria-pressed')).toBe('false');
		const nextDl = within(panel).getByTestId('audit-metadata-formatted');
		expect(within(nextDl).getByText('/etc/shadow')).toBeTruthy();

		await fireEvent.click(within(panel).getByRole('button', { name: 'Close detail panel' }));
		expect(screen.queryByTestId('audit-detail-panel')).toBeNull();

		await fireEvent.click(screen.getByRole('button', { name: 'Next' }));
		await waitFor(() => {
			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ page: 2, pageSize: 25 }),
				undefined,
				expect.any(Object)
			);
		});
	});

	it('renders XSS payloads in audit metadata safely as plain text without script injection', async () => {
		const xssPayload = '<script>window.__xss=1</script>';
		vi.mocked(listAuditEvents).mockResolvedValueOnce(
			makeResponse({
				items: [
					{
						...sampleItems[0],
						id: 999,
						metadata: { note: xssPayload }
					}
				]
			})
		);

		render(AuditPage);
		await waitFor(() => expect(screen.getByTestId('audit-row-999')).toBeTruthy());
		await fireEvent.click(screen.getByTestId('audit-row-999'));

		const panel = screen.getByTestId('audit-detail-panel');
		const formattedDl = within(panel).getByTestId('audit-metadata-formatted');
		expect(formattedDl.querySelector('script')).toBeNull();
		expect(within(formattedDl).getByText(xssPayload)).toBeTruthy();
	});

	it('keeps focus on audit search input during debounced search reloads', async () => {
		vi.useFakeTimers();
		try {
			render(AuditPage);
			await vi.waitFor(() => expect(screen.getByTestId('audit-row-101')).toBeTruthy());

			const searchInput = screen.getByLabelText('Search audit events') as HTMLInputElement;
			searchInput.focus();
			expect(document.activeElement).toBe(searchInput);

			fireEvent.input(searchInput, { target: { value: 'corr-1' } });
			await vi.advanceTimersByTimeAsync(250);

			expect(vi.mocked(listAuditEvents)).toHaveBeenLastCalledWith(
				expect.objectContaining({ q: 'corr-1', page: 1 }),
				undefined,
				expect.any(Object)
			);
			expect(screen.getByLabelText('Search audit events')).toBe(searchInput);
			expect(document.activeElement).toBe(searchInput);
			expect(searchInput.value).toBe('corr-1');
		} finally {
			vi.useRealTimers();
		}
	});
});
