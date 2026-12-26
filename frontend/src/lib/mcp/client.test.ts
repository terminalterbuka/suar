import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '$lib/api/client';
import { createMCPToken, getMCPStatus, listMCPTokens, revokeMCPToken } from './client';
import { formatMcpToolLabel, getMcpToolMetadata, isMutatingMcpScope } from './tools';

describe('MCP v2 API client & tool metadata helpers', () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('parses available_scopes and tool_details from GET /api/mcp/status', async () => {
		const fetchMock = vi.fn().mockResolvedValueOnce(
			new Response(
				JSON.stringify({
					enabled: true,
					rate_limit_rpm: 60,
					available_scopes: [
						{
							scope: 'observability:read',
							label: 'Observability Read',
							description: 'Read-only fleet metrics',
							default: true,
							mutating: false
						},
						{
							scope: 'runbooks:execute',
							label: 'Execute MCP-Allowed Runbooks',
							description: 'Run opted-in runbooks',
							default: false,
							mutating: true
						}
					],
					available_tools: ['list_servers', 'execute_runbook'],
					tool_details: [
						{
							name: 'list_servers',
							scope: 'observability:read',
							description: 'List servers',
							mutating: false
						},
						{
							name: 'execute_runbook',
							scope: 'runbooks:execute',
							description: 'Execute runbook',
							mutating: true
						}
					]
				}),
				{ status: 200, headers: { 'Content-Type': 'application/json' } }
			)
		);

		const st = await getMCPStatus(fetchMock);
		expect(st.enabled).toBe(true);
		expect(st.available_scopes).toHaveLength(2);
		expect(st.tool_details).toHaveLength(2);
		expect(st.tool_details?.[1].scope).toBe('runbooks:execute');
	});

	it('lists, creates with scopes, and revokes MCP tokens', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						tokens: [
							{
								id: 1,
								user_id: 1,
								name: 'Ops',
								token_prefix: 'suar_mcp_abc1234',
								scopes: ['observability:read', 'logs:read'],
								expires_at: '2027-01-01T00:00:00Z',
								created_at: '2026-12-01T00:00:00Z'
							}
						]
					}),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				)
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						token: 'suar_mcp_raw_token_123',
						token_info: {
							id: 2,
							user_id: 1,
							name: 'Deploy Agent',
							token_prefix: 'suar_mcp_raw_tok',
							scopes: ['observability:read', 'runbooks:execute'],
							expires_at: '2027-01-01T00:00:00Z',
							created_at: '2026-12-01T00:00:00Z'
						}
					}),
					{ status: 201, headers: { 'Content-Type': 'application/json' } }
				)
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ ok: true }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' }
				})
			);

		const list = await listMCPTokens(fetchMock);
		expect(list).toHaveLength(1);
		expect(list[0].scopes).toEqual(['observability:read', 'logs:read']);

		const created = await createMCPToken(
			{
				name: 'Deploy Agent',
				expires_in_days: 30,
				scopes: ['observability:read', 'runbooks:execute']
			},
			fetchMock
		);
		expect(created.token_info.scopes).toEqual(['observability:read', 'runbooks:execute']);
		expect(fetchMock).toHaveBeenNthCalledWith(
			2,
			'/api/mcp/tokens',
			expect.objectContaining({
				method: 'POST',
				body: JSON.stringify({
					name: 'Deploy Agent',
					expires_in_days: 30,
					scopes: ['observability:read', 'runbooks:execute']
				})
			})
		);

		await revokeMCPToken(2, fetchMock);
		expect(fetchMock).toHaveBeenNthCalledWith(
			3,
			'/api/mcp/tokens/2',
			expect.objectContaining({ method: 'DELETE' })
		);
	});

	it('throws ApiError on failed MCP API response and formats tool/scope metadata', async () => {
		const fetchMock = vi.fn().mockResolvedValueOnce(
			new Response(
				JSON.stringify({ error: { code: 'forbidden', message: 'insufficient permissions' } }),
				{ status: 403, headers: { 'Content-Type': 'application/json' } }
			)
		);
		await expect(
			createMCPToken({ name: 'x', expires_in_days: 7, scopes: ['alerts:manage'] }, fetchMock)
		).rejects.toBeInstanceOf(ApiError);

		expect(isMutatingMcpScope('observability:read')).toBe(false);
		expect(isMutatingMcpScope('logs:read')).toBe(false);
		expect(isMutatingMcpScope('alerts:manage')).toBe(true);
		expect(isMutatingMcpScope('maintenance:manage')).toBe(true);
		expect(isMutatingMcpScope('runbooks:execute')).toBe(true);
		expect(formatMcpToolLabel('execute_runbook')).toBe('Execute Runbook');
		expect(formatMcpToolLabel('custom_new_tool')).toBe('Custom New Tool');
		expect(getMcpToolMetadata('get_storage_health').label).toBe('Storage Health');
		expect(getMcpToolMetadata('unknown_tool').label).toBe('Unknown Tool');
	});
});
