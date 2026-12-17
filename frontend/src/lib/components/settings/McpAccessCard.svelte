<script lang="ts">
	import {
		AlertCircle,
		Bot,
		Check,
		Copy,
		KeyRound,
		Loader2,
		Plus,
		Terminal,
		Trash2,
		X
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import {
		createMCPToken,
		getMCPStatus,
		listMCPTokens,
		revokeMCPToken
	} from '$lib/mcp/client';
	import { formatMcpToolLabel, getMcpToolMetadata } from '$lib/mcp/tools';
	import type {
		CreateMCPTokenResponse,
		MCPStatusResponse,
		MCPTokenRecord
	} from '$lib/mcp/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';

	type ClientTab = 'claude' | 'cursor' | 'gemini';

	const EXPIRY_PRESETS = [7, 30, 90, 365] as const;

	let {
		reloadSignal = 0,
		onUnauthorized
	}: {
		reloadSignal?: number;
		onUnauthorized?: () => void;
	} = $props();

	let status = $state<MCPStatusResponse | null>(null);
	let tokens = $state<MCPTokenRecord[]>([]);
	let loading = $state(true);
	let loadError = $state<string | null>(null);

	let tokenName = $state('');
	let expiresInDays = $state(30);
	let selectedTools = $state<string[]>([]);
	let creating = $state(false);
	let revokingId = $state<number | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	let createdSecret = $state<CreateMCPTokenResponse | null>(null);
	let activeClientTab = $state<ClientTab>('claude');
	let tokenCopied = $state(false);
	let snippetCopied = $state(false);

	const mcpEndpointUrl = $derived.by(() => {
		if (typeof window !== 'undefined' && window.location?.origin) {
			return `${window.location.origin}/api/mcp`;
		}
		return 'https://suar.example.com/api/mcp';
	});

	const clientSnippet = $derived.by(() => {
		const rawToken = createdSecret?.token ?? '<YOUR_SUAR_MCP_TOKEN>';
		const url = mcpEndpointUrl;
		switch (activeClientTab) {
			case 'claude':
				return JSON.stringify(
					{
						mcpServers: {
							suar: {
								type: 'http',
								url,
								headers: {
									Authorization: `Bearer ${rawToken}`
								}
							}
						}
					},
					null,
					2
				);
			case 'cursor':
				return JSON.stringify(
					{
						mcpServers: {
							suar: {
								url,
								headers: {
									Authorization: `Bearer ${rawToken}`
								}
							}
						}
					},
					null,
					2
				);
			case 'gemini':
				return JSON.stringify(
					{
						mcpServers: {
							suar: {
								httpUrl: url,
								headers: {
									Authorization: `Bearer ${rawToken}`
								}
							}
						}
					},
					null,
					2
				);
		}
	});

	function errorMessage(err: unknown, fallback: string): string {
		if (err instanceof ApiError) {
			return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
		return fallback;
	}

	async function loadMCP(signal?: AbortSignal): Promise<void> {
		loading = true;
		loadError = null;
		try {
			const [st, list] = await Promise.all([
				getMCPStatus(undefined, signal ? { signal } : undefined),
				listMCPTokens(undefined, signal ? { signal } : undefined)
			]);
			if (signal?.aborted) return;
			status = st;
			tokens = list;
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				onUnauthorized?.();
				return;
			}
			loadError = errorMessage(err, 'Failed to load MCP access settings.');
		} finally {
			if (!signal?.aborted) {
				loading = false;
			}
		}
	}

	$effect(() => {
		void reloadSignal;
		const controller = new AbortController();
		void loadMCP(controller.signal);
		return () => controller.abort();
	});

	function toggleToolSelection(tool: string): void {
		if (selectedTools.includes(tool)) {
			selectedTools = selectedTools.filter((t) => t !== tool);
		} else {
			selectedTools = [...selectedTools, tool];
		}
	}

	async function handleCreateToken(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (creating || !status?.enabled) return;
		actionError = null;
		actionNotice = null;

		const name = tokenName.trim();
		if (!name) {
			actionError = 'Token name is required.';
			return;
		}
		const days = Number(expiresInDays);
		if (!Number.isInteger(days) || days < 1 || days > 365) {
			actionError = 'Expiration must be between 1 and 365 days.';
			return;
		}

		creating = true;
		try {
			const res = await createMCPToken({
				name,
				expires_in_days: days,
				...(selectedTools.length > 0 ? { allowed_tools: selectedTools } : {})
			});
			createdSecret = res;
			activeClientTab = 'claude';
			tokenCopied = false;
			snippetCopied = false;
			tokens = [res.token_info, ...tokens];
			tokenName = '';
			selectedTools = [];
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				onUnauthorized?.();
				return;
			}
			actionError = errorMessage(err, 'Unable to create MCP token.');
		} finally {
			creating = false;
		}
	}

	async function handleRevoke(tokenId: number): Promise<void> {
		if (revokingId !== null) return;
		actionError = null;
		actionNotice = null;
		revokingId = tokenId;
		try {
			await revokeMCPToken(tokenId);
			tokens = tokens.filter((t) => t.id !== tokenId);
			actionNotice = 'MCP token revoked.';
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				onUnauthorized?.();
				return;
			}
			actionError = errorMessage(err, 'Unable to revoke MCP token.');
		} finally {
			revokingId = null;
		}
	}

	async function copyText(text: string, target: 'token' | 'snippet'): Promise<void> {
		if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return;
		try {
			await navigator.clipboard.writeText(text);
			if (target === 'token') {
				tokenCopied = true;
			} else {
				snippetCopied = true;
			}
		} catch {
			// Ignore clipboard permission errors in restricted contexts.
		}
	}

	function closeSecretModal(): void {
		createdSecret = null;
		tokenCopied = false;
		snippetCopied = false;
	}
</script>

<section
	aria-labelledby="mcp-access-heading"
	data-testid="mcp-access-card"
	class="rounded-lg border border-border bg-card"
>
	<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
		<div class="flex items-center gap-2">
			<Bot class="size-4 text-muted-foreground" aria-hidden="true" />
			<h2 id="mcp-access-heading" class="text-sm font-semibold text-foreground">
				MCP Access
			</h2>
		</div>
		{#if status}
			<div class="flex items-center gap-2">
				{#if status.enabled}
					<Badge
						variant="secondary"
						data-testid="mcp-status-badge"
						class="bg-emerald-500/15 text-[11px] text-emerald-700 dark:text-emerald-300"
					>
						Enabled
					</Badge>
					<span class="text-xs tabular-nums text-muted-foreground">
						{status.rate_limit_rpm} req/min
					</span>
				{:else}
					<Badge variant="outline" data-testid="mcp-status-badge" class="text-[11px]">
						Disabled
					</Badge>
				{/if}
			</div>
		{:else if loading}
			<Badge variant="outline" class="text-[11px]">Loading</Badge>
		{/if}
	</div>

	<div class="space-y-4 px-4 py-4">
		{#if loadError}
			<div
				role="alert"
				data-testid="mcp-load-error"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{loadError}</span>
			</div>
		{/if}

		{#if actionError}
			<div
				role="alert"
				data-testid="mcp-action-error"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{actionError}</span>
			</div>
		{/if}

		{#if actionNotice}
			<div
				role="status"
				data-testid="mcp-action-notice"
				class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
			>
				<Check class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{actionNotice}</span>
			</div>
		{/if}

		{#if loading && !status}
			<div class="space-y-2 py-2" aria-label="Loading MCP settings">
				<div class="h-8 animate-pulse rounded bg-muted"></div>
				<div class="h-16 animate-pulse rounded bg-muted"></div>
			</div>
		{:else if status && !status.enabled}
			<div
				data-testid="mcp-disabled-guide"
				class="space-y-2 rounded-md border border-border bg-muted/20 p-3 text-xs"
			>
				<p class="font-medium text-foreground">Read-only MCP server is disabled</p>
				<p class="text-muted-foreground">
					Enable external AI client access (Claude Code, Cursor, Gemini CLI) by setting
					<code class="rounded bg-muted px-1 py-0.5 font-mono text-foreground"
						>SUAR_MCP_ENABLED=true</code
					>
					in your <code class="font-mono">.env</code> file and restarting Suar.
				</p>
			</div>
		{:else if status && status.enabled}
			<p class="text-xs text-muted-foreground">
				Issue read-only Bearer tokens (<code class="font-mono">suar_mcp_…</code>) for AI coding
				assistants. MCP queries PostgreSQL only and never opens SSH connections or accesses Vault
				secrets.
			</p>

			<form class="space-y-3 rounded-md border border-border bg-muted/20 p-3" onsubmit={handleCreateToken} novalidate>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="mcp-token-name" class="block text-xs font-medium text-foreground">
							Token name
						</label>
						<input
							id="mcp-token-name"
							type="text"
							maxlength={80}
							placeholder="e.g. Claude Code Laptop"
							bind:value={tokenName}
							disabled={creating}
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
					</div>

					<div class="space-y-1.5">
						<label for="mcp-token-expiry" class="block text-xs font-medium text-foreground">
							Expires in (days)
						</label>
						<div class="flex items-center gap-1.5">
							<input
								id="mcp-token-expiry"
								type="number"
								min={1}
								max={365}
								bind:value={expiresInDays}
								disabled={creating}
								class="h-8 w-20 rounded-md border border-input bg-background px-2 text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							/>
							<div class="flex flex-wrap gap-1">
								{#each EXPIRY_PRESETS as preset (preset)}
									<Button
										type="button"
										size="xs"
										variant={Number(expiresInDays) === preset ? 'secondary' : 'outline'}
										onclick={() => {
											expiresInDays = preset;
										}}
									>
										{preset}d
									</Button>
								{/each}
							</div>
						</div>
					</div>
				</div>

				{#if status.available_tools.length > 0}
					<div class="space-y-1.5">
						<div class="flex items-center justify-between text-xs">
							<span class="font-medium text-foreground">Allowed tools (optional subset)</span>
							<span class="text-[11px] text-muted-foreground">
								{selectedTools.length === 0
									? 'All permitted tools'
									: `${selectedTools.length} selected`}
							</span>
						</div>
						<div class="grid grid-cols-1 gap-2 sm:grid-cols-2" data-testid="mcp-tool-checkboxes">
							{#each status.available_tools as tool (tool)}
								{@const toolMeta = getMcpToolMetadata(tool)}
								<label
									title={tool}
									class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border/70 bg-background px-3 py-2 text-xs transition-colors hover:bg-muted/30"
								>
									<input
										type="checkbox"
										checked={selectedTools.includes(tool)}
										onchange={() => toggleToolSelection(tool)}
										disabled={creating}
										class="mt-0.5 size-3.5 shrink-0 accent-primary"
									/>
									<span class="min-w-0">
										<span class="block font-medium text-foreground">{toolMeta.label}</span>
										<span class="block text-[11px] text-muted-foreground">
											{toolMeta.description}
										</span>
									</span>
								</label>
							{/each}
						</div>
					</div>
				{/if}

				<div class="flex justify-end">
					<Button type="submit" size="sm" disabled={creating}>
						{#if creating}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						{:else}
							<Plus class="size-3.5" aria-hidden="true" />
						{/if}
						<span>Create MCP token</span>
					</Button>
				</div>
			</form>
		{/if}

		<!-- Active tokens list: always visible even when MCP is disabled so legacy tokens can be revoked -->
		<div class="space-y-2 border-t border-border pt-3">
			<div class="flex items-center justify-between">
				<h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
					Active MCP tokens
				</h3>
				<span class="text-xs tabular-nums text-muted-foreground">{tokens.length}</span>
			</div>

			{#if tokens.length === 0}
				<p class="text-xs text-muted-foreground" data-testid="mcp-tokens-empty">
					No active MCP tokens.
				</p>
			{:else}
				<div class="overflow-x-auto rounded-md border border-border">
					<table class="w-full text-left text-xs" data-testid="mcp-tokens-table">
						<thead class="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
							<tr>
								<th scope="col" class="px-3 py-2 font-medium">Name</th>
								<th scope="col" class="px-3 py-2 font-medium">Prefix</th>
								<th scope="col" class="hidden px-3 py-2 font-medium sm:table-cell">Expires</th>
								<th scope="col" class="hidden px-3 py-2 font-medium md:table-cell">Last used</th>
								<th scope="col" class="px-3 py-2 text-right font-medium">Action</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each tokens as tok (tok.id)}
								<tr data-testid={`mcp-token-row-${tok.id}`}>
									<td class="px-3 py-2 font-medium text-foreground">
										<div>{tok.name}</div>
										{#if tok.allowed_tools && tok.allowed_tools.length > 0}
											<div class="mt-1 flex flex-wrap gap-1" data-testid={`mcp-token-tools-${tok.id}`}>
												{#each tok.allowed_tools as tool (tool)}
													<Badge variant="outline" class="text-[10px] font-normal" title={tool}>
														{formatMcpToolLabel(tool)}
													</Badge>
												{/each}
											</div>
										{:else}
											<div class="mt-0.5 text-[11px] text-muted-foreground">
												All permitted tools
											</div>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-[11px] text-muted-foreground">
										{tok.token_prefix}…
									</td>
									<td
										class="hidden px-3 py-2 tabular-nums text-muted-foreground sm:table-cell"
										title={formatUtcTime(tok.expires_at) ?? undefined}
									>
										{formatAbsoluteTime(tok.expires_at) ?? tok.expires_at}
									</td>
									<td
										class="hidden px-3 py-2 tabular-nums text-muted-foreground md:table-cell"
										title={tok.last_used_at ? (formatUtcTime(tok.last_used_at) ?? undefined) : undefined}
									>
										{tok.last_used_at
											? (formatAbsoluteTime(tok.last_used_at) ?? tok.last_used_at)
											: 'Never'}
									</td>
									<td class="px-3 py-2 text-right">
										<Button
											type="button"
											variant="ghost"
											size="xs"
											class="text-destructive hover:bg-destructive/10 hover:text-destructive"
											disabled={revokingId === tok.id}
											onclick={() => handleRevoke(tok.id)}
										>
											{#if revokingId === tok.id}
												<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
											{:else}
												<Trash2 class="size-3.5" aria-hidden="true" />
											{/if}
											<span>Revoke</span>
										</Button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>
	</div>
</section>

{#if createdSecret}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="mcp-secret-modal-title"
		data-testid="mcp-copy-once-modal"
		class="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
	>
		<div class="w-full max-w-xl rounded-lg border border-border bg-card shadow-lg">
			<div class="flex items-center justify-between border-b border-border px-4 py-3">
				<div class="flex items-center gap-2">
					<KeyRound class="size-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
					<h3 id="mcp-secret-modal-title" class="text-sm font-semibold text-foreground">
						MCP Token Created — Copy Once
					</h3>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					aria-label="Close token modal"
					onclick={closeSecretModal}
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</div>

			<div class="space-y-4 px-4 py-4 text-xs">
				<p class="text-muted-foreground">
					Store this token now — for your security, Suar only stores its SHA-256 hash and will
					not display the token again after you close this window.
				</p>

				<div class="space-y-1.5">
					<span class="block font-medium text-foreground">Bearer Token</span>
					<div class="flex items-center gap-2">
						<code
							data-testid="mcp-created-token-value"
							class="min-w-0 flex-1 overflow-x-auto rounded-md border border-border bg-muted/40 px-2.5 py-2 font-mono text-[11px] text-foreground"
						>
							{createdSecret.token}
						</code>
						<Button
							type="button"
							variant="outline"
							size="sm"
							onclick={() => copyText(createdSecret?.token ?? '', 'token')}
						>
							{#if tokenCopied}
								<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<span>Copied</span>
							{:else}
								<Copy class="size-3.5" aria-hidden="true" />
								<span>Copy token</span>
							{/if}
						</Button>
					</div>
				</div>

				{#if createdSecret.token_info.allowed_tools && createdSecret.token_info.allowed_tools.length > 0}
					<div class="space-y-1.5" data-testid="mcp-created-token-tools">
						<span class="block font-medium text-foreground">Allowed Tools</span>
						<div class="flex flex-wrap gap-1.5">
							{#each createdSecret.token_info.allowed_tools as tool (tool)}
								<Badge variant="secondary" class="text-[11px] font-normal" title={tool}>
									{formatMcpToolLabel(tool)}
								</Badge>
							{/each}
						</div>
					</div>
				{/if}

				<div class="space-y-2 border-t border-border pt-3">
					<div class="flex items-center justify-between gap-2">
						<div class="flex items-center gap-1.5 font-medium text-foreground">
							<Terminal class="size-3.5 text-muted-foreground" aria-hidden="true" />
							<span>Client configuration</span>
						</div>
						<div class="flex items-center gap-1" role="tablist" aria-label="MCP client snippets">
							<Button
								type="button"
								size="xs"
								role="tab"
								aria-selected={activeClientTab === 'claude'}
								variant={activeClientTab === 'claude' ? 'secondary' : 'outline'}
								onclick={() => {
									activeClientTab = 'claude';
									snippetCopied = false;
								}}
							>
								Claude Code
							</Button>
							<Button
								type="button"
								size="xs"
								role="tab"
								aria-selected={activeClientTab === 'cursor'}
								variant={activeClientTab === 'cursor' ? 'secondary' : 'outline'}
								onclick={() => {
									activeClientTab = 'cursor';
									snippetCopied = false;
								}}
							>
								Cursor
							</Button>
							<Button
								type="button"
								size="xs"
								role="tab"
								aria-selected={activeClientTab === 'gemini'}
								variant={activeClientTab === 'gemini' ? 'secondary' : 'outline'}
								onclick={() => {
									activeClientTab = 'gemini';
									snippetCopied = false;
								}}
							>
								Gemini CLI
							</Button>
						</div>
					</div>

					<pre
						data-testid="mcp-client-snippet"
						class="max-h-60 overflow-auto rounded-md border border-border bg-muted/30 p-3 font-mono text-[11px] text-foreground"
					>{clientSnippet}</pre>

					<div class="flex items-center justify-end gap-2">
						<Button
							type="button"
							variant="outline"
							size="sm"
							onclick={() => copyText(clientSnippet, 'snippet')}
						>
							{#if snippetCopied}
								<Check class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<span>Snippet copied</span>
							{:else}
								<Copy class="size-3.5" aria-hidden="true" />
								<span>Copy JSON</span>
							{/if}
						</Button>
						<Button type="button" size="sm" onclick={closeSecretModal}>Done</Button>
					</div>
				</div>
			</div>
		</div>
	</div>
{/if}
