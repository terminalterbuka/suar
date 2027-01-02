<script lang="ts">
	import {
		AlertCircle,
		Bot,
		Check,
		Copy,
		ExternalLink,
		KeyRound,
		Loader2,
		Pencil,
		Plus,
		ShieldAlert,
		Terminal,
		Trash2
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import {
		createMCPToken,
		getMCPStatus,
		listMCPTokens,
		revokeMCPToken,
		updateMCPTokenPolicy
	} from '$lib/mcp/client';
	import {
		formatMcpToolLabel,
		getMcpToolMetadata,
		isMutatingMcpScope
	} from '$lib/mcp/tools';
	import type {
		CreateMCPTokenResponse,
		MCPApprovalMode,
		MCPScopeDescriptor,
		MCPStatusResponse,
		MCPTokenRecord,
		MCPToolDetail
	} from '$lib/mcp/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';
	import { DOCS_URLS } from '$lib/docs/links';

	type ClientTab = 'claude' | 'cursor' | 'gemini';

	const EXPIRY_PRESETS = [7, 30, 90, 365] as const;

	let {
		reloadSignal = 0,
		canRelaxPolicy = false,
		onUnauthorized
	}: {
		reloadSignal?: number;
		canRelaxPolicy?: boolean;
		onUnauthorized?: () => void;
	} = $props();

	let status = $state<MCPStatusResponse | null>(null);
	let tokens = $state<MCPTokenRecord[]>([]);
	let loading = $state(true);
	let loadError = $state<string | null>(null);

	let tokenName = $state('');
	let expiresInDays = $state(30);
	let selectedScopes = $state<string[]>(['observability:read']);
	let selectedTools = $state<string[]>([]);
	let approvalMode = $state<MCPApprovalMode>('none');
	let approvalModeTouched = $state(false);
	let maxBlastRadius = $state(5);
	let creating = $state(false);
	let revokingId = $state<number | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);

	let editingPolicyToken = $state<MCPTokenRecord | null>(null);
	let editApprovalMode = $state<MCPApprovalMode>('mutating_only');
	let editMaxBlastRadius = $state(5);
	let savingPolicy = $state(false);
	let editPolicyError = $state<string | null>(null);

	const APPROVAL_MODE_LABELS: Record<MCPApprovalMode, string> = {
		mutating_only: 'Mutating Only',
		all_exec: 'All Executions',
		none: 'None'
	};

	const APPROVAL_MODE_RANK: Record<MCPApprovalMode, number> = {
		none: 0,
		mutating_only: 1,
		all_exec: 2
	};

	function formatApprovalMode(mode?: MCPApprovalMode): string {
		return APPROVAL_MODE_LABELS[mode ?? 'none'] ?? 'None';
	}

	let createdSecret = $state<CreateMCPTokenResponse | null>(null);
	let activeClientTab = $state<ClientTab>('claude');
	let tokenCopied = $state(false);
	let snippetCopied = $state(false);

	const availableScopes = $derived<MCPScopeDescriptor[]>(status?.available_scopes ?? []);
	const hasScopeMatrix = $derived(availableScopes.length > 0);
	const toolDetailsByName = $derived.by(() => {
		const map = new Map<string, MCPToolDetail>();
		for (const td of status?.tool_details ?? []) {
			map.set(td.name, td);
		}
		return map;
	});
	const toolsByScope = $derived.by(() => {
		const map = new Map<string, MCPToolDetail[]>();
		for (const td of status?.tool_details ?? []) {
			const sc = td.scope || 'observability:read';
			const list = map.get(sc) ?? [];
			list.push(td);
			map.set(sc, list);
		}
		return map;
	});
	const filteredAvailableTools = $derived.by(() => {
		const all = status?.available_tools ?? [];
		if (!hasScopeMatrix) return all;
		const scopeSet = new Set(selectedScopes);
		return all.filter((name) => {
			const td = toolDetailsByName.get(name);
			if (!td?.scope) return scopeSet.has('observability:read');
			return scopeSet.has(td.scope);
		});
	});
	const hasMutatingScopeSelected = $derived(
		selectedScopes.some((sc) => {
			const desc = availableScopes.find((item) => item.scope === sc);
			return desc ? desc.mutating : isMutatingMcpScope(sc);
		})
	);
	const hasExecOrMutatingScopeSelected = $derived(
		hasMutatingScopeSelected || selectedScopes.includes('triage:run')
	);
	const maxAllowedBlastRadius = $derived(canRelaxPolicy ? 500 : 5);
	const canSelectNoneOnCreate = $derived(canRelaxPolicy || !hasExecOrMutatingScopeSelected);
	const editingCurrentRank = $derived(
		APPROVAL_MODE_RANK[editingPolicyToken?.approval_mode ?? 'none'] ?? 0
	);
	const editingTokenHasMutating = $derived(
		(editingPolicyToken?.scopes ?? []).some(
			(sc) => sc === 'triage:run' || isMutatingMcpScope(sc)
		)
	);
	function canSelectEditMode(mode: MCPApprovalMode): boolean {
		if (canRelaxPolicy) return true;
		if (mode === 'none' && editingTokenHasMutating) return false;
		return (APPROVAL_MODE_RANK[mode] ?? 0) >= editingCurrentRank;
	}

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
			if (err.status === 403 && (!err.message || /^HTTP \d+$/.test(err.message))) {
				return 'Only unrestricted administrators may relax MCP guardrail policies or raise max blast radius above 5.';
			}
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
			if (st.available_scopes && st.available_scopes.length > 0) {
				const defaults = st.available_scopes.filter((s) => s.default).map((s) => s.scope);
				selectedScopes = defaults.length > 0 ? defaults : [st.available_scopes[0].scope];
			} else {
				selectedScopes = ['observability:read'];
			}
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

	function toggleScopeSelection(scope: string): void {
		if (selectedScopes.includes(scope)) {
			selectedScopes = selectedScopes.filter((s) => s !== scope);
		} else {
			selectedScopes = [...selectedScopes, scope];
		}
		const hasWriteOrExec = selectedScopes.some(
			(sc) => sc === 'triage:run' || isMutatingMcpScope(sc)
		);
		if (!approvalModeTouched) {
			approvalMode = hasWriteOrExec ? 'mutating_only' : 'none';
		} else if (!canRelaxPolicy && hasWriteOrExec && approvalMode === 'none') {
			approvalMode = 'mutating_only';
		}
		// Drop any explicitly selected allowed_tools that no longer belong to an active scope.
		const nextSet = new Set(selectedScopes);
		selectedTools = selectedTools.filter((tool) => {
			const td = toolDetailsByName.get(tool);
			return nextSet.has(td?.scope || 'observability:read');
		});
	}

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
		if (hasScopeMatrix && selectedScopes.length === 0) {
			actionError = 'Select at least one permission scope.';
			return;
		}
		const blast = Number(maxBlastRadius);
		if (!Number.isInteger(blast) || blast < 1 || blast > maxAllowedBlastRadius) {
			actionError = `Max blast radius must be between 1 and ${maxAllowedBlastRadius} servers.`;
			return;
		}
		if (!canSelectNoneOnCreate && approvalMode === 'none') {
			actionError = 'Only unrestricted administrators may disable approval on mutating or execution tokens.';
			return;
		}

		creating = true;
		try {
			const res = await createMCPToken({
				name,
				expires_in_days: days,
				approval_mode: approvalMode,
				max_blast_radius: blast,
				...(hasScopeMatrix ? { scopes: [...selectedScopes] } : {}),
				...(selectedTools.length > 0 ? { allowed_tools: selectedTools } : {})
			});
			createdSecret = res;
			activeClientTab = 'claude';
			tokenCopied = false;
			snippetCopied = false;
			tokens = [res.token_info, ...tokens];
			tokenName = '';
			selectedTools = [];
			approvalMode = 'none';
			approvalModeTouched = false;
			maxBlastRadius = 5;
			if (availableScopes.length > 0) {
				const defaults = availableScopes.filter((s) => s.default).map((s) => s.scope);
				selectedScopes = defaults.length > 0 ? defaults : [availableScopes[0].scope];
			}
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

	function openPolicyEditor(tok: MCPTokenRecord): void {
		editingPolicyToken = tok;
		editApprovalMode = tok.approval_mode ?? 'none';
		editMaxBlastRadius = tok.max_blast_radius ?? 5;
		editPolicyError = null;
	}

	async function handleSavePolicy(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!editingPolicyToken || savingPolicy) return;
		editPolicyError = null;
		const blast = Number(editMaxBlastRadius);
		if (!Number.isInteger(blast) || blast < 1 || blast > maxAllowedBlastRadius) {
			editPolicyError = `Max blast radius must be between 1 and ${maxAllowedBlastRadius} servers.`;
			return;
		}
		if (!canSelectEditMode(editApprovalMode)) {
			editPolicyError = 'Only unrestricted administrators may relax an existing token approval policy.';
			return;
		}
		savingPolicy = true;
		try {
			const updated = await updateMCPTokenPolicy(editingPolicyToken.id, {
				approval_mode: editApprovalMode,
				max_blast_radius: blast
			});
			tokens = tokens.map((t) => (t.id === updated.id ? updated : t));
			actionNotice = `Updated guardrail policy for "${updated.name}".`;
			editingPolicyToken = null;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				onUnauthorized?.();
				return;
			}
			editPolicyError = errorMessage(err, 'Unable to update token guardrail policy.');
		} finally {
			savingPolicy = false;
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
			<a
				href={DOCS_URLS.mcp}
				target="_blank"
				rel="noopener noreferrer"
				data-testid="mcp-docs-link"
				class="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
			>
				<span>View docs</span>
				<ExternalLink class="size-3 shrink-0" aria-hidden="true" />
			</a>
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
				<p class="font-medium text-foreground">MCP Server v2 is disabled</p>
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
				Issue scoped Bearer tokens (<code class="font-mono">suar_mcp_…</code>) for AI coding
				assistants. Tokens default to least-privilege <code class="font-mono">observability:read</code>;
				every invocation is RBAC-enforced and fail-closed audited (<code class="font-mono">source=mcp</code>).
			</p>

			<form autocomplete="off" class="space-y-3 rounded-md border border-border bg-muted/20 p-3" onsubmit={handleCreateToken} novalidate>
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

				{#if hasScopeMatrix}
					<div class="space-y-2" data-testid="mcp-scope-matrix">
						<div class="flex items-center justify-between text-xs">
							<span class="font-medium text-foreground">Permission scopes</span>
							<span class="text-[11px] text-muted-foreground">
								{selectedScopes.length} selected
							</span>
						</div>

						<div class="space-y-2">
							{#each availableScopes as sc (sc.scope)}
								{@const scopeTools = toolsByScope.get(sc.scope) ?? []}
								<label
									data-testid={`mcp-scope-option-${sc.scope}`}
									class="flex cursor-pointer items-start gap-2.5 rounded-md border border-border/80 bg-background px-3 py-2.5 text-xs transition-colors hover:bg-muted/30"
								>
									<input
										type="checkbox"
										checked={selectedScopes.includes(sc.scope)}
										onchange={() => toggleScopeSelection(sc.scope)}
										disabled={creating}
										data-testid={`mcp-scope-checkbox-${sc.scope}`}
										class="mt-0.5 size-3.5 shrink-0 accent-primary"
									/>
									<div class="min-w-0 flex-1 space-y-1">
										<div class="flex flex-wrap items-center gap-1.5">
											<span class="font-medium text-foreground">{sc.label}</span>
											<code class="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-foreground">
												{sc.scope}
											</code>
											{#if sc.mutating}
												<Badge
													variant="outline"
													class="border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300"
												>
													Mutating / Opt-in
												</Badge>
											{:else}
												<Badge variant="secondary" class="text-[10px]">
													{sc.default ? 'Read-only · Default' : 'Read-only · Opt-in'}
												</Badge>
											{/if}
										</div>
										<p class="text-[11px] text-muted-foreground">{sc.description}</p>
										{#if scopeTools.length > 0}
											<p class="text-[10px] text-muted-foreground">
												Covers {scopeTools.length} {scopeTools.length === 1 ? 'tool' : 'tools'}:
												<span class="font-mono text-foreground/80">
													{scopeTools.map((t) => t.name).join(', ')}
												</span>
											</p>
										{/if}
									</div>
								</label>
							{/each}
						</div>

						{#if hasMutatingScopeSelected}
							<div
								data-testid="mcp-mutating-warning"
								class="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-900 dark:text-amber-200"
							>
								<ShieldAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
								<span>
									Opt-in mutating scopes remain bound by your Suar RBAC role and access scope, are fail-closed audited (<code class="font-mono">source=mcp</code>), and <code class="font-mono">runbooks:execute</code> only runs runbooks explicitly marked <strong>Allow MCP execution</strong>.
								</span>
							</div>
						{/if}
					</div>
				{/if}

				{#if filteredAvailableTools.length > 0}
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
							{#each filteredAvailableTools as tool (tool)}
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

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<label for="mcp-approval-mode" class="block text-xs font-medium text-foreground">
							Approval Mode
						</label>
						<select
							id="mcp-approval-mode"
							bind:value={approvalMode}
							onchange={() => (approvalModeTouched = true)}
							disabled={creating}
							data-testid="mcp-create-approval-mode"
							class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						>
							<option value="mutating_only">Mutating Only</option>
							<option value="all_exec">All Executions</option>
							{#if canSelectNoneOnCreate}
								<option value="none">None</option>
							{/if}
						</select>
					</div>

					<div class="space-y-1.5">
						<label for="mcp-max-blast-radius" class="block text-xs font-medium text-foreground">
							Max Blast Radius (servers)
						</label>
						<input
							id="mcp-max-blast-radius"
							type="number"
							min={1}
							max={maxAllowedBlastRadius}
							bind:value={maxBlastRadius}
							disabled={creating}
							data-testid="mcp-create-blast-radius"
							class="h-8 w-28 rounded-md border border-input bg-background px-2.5 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						/>
						{#if !canRelaxPolicy}
							<p class="text-[11px] text-muted-foreground">
								Limited to 1–5 servers; only unrestricted admins may relax guardrails.
							</p>
						{/if}
					</div>
				</div>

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
										<div class="mt-1 flex flex-wrap gap-1" data-testid={`mcp-token-scopes-${tok.id}`}>
											{#each (tok.scopes && tok.scopes.length > 0 ? tok.scopes : ['observability:read']) as sc (sc)}
												<Badge
													variant="outline"
													class="font-mono text-[10px] font-normal {isMutatingMcpScope(sc)
														? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
														: 'border-border bg-muted/40 text-muted-foreground'}"
												>
													{sc}
												</Badge>
											{/each}
										</div>
										<div class="mt-1 flex flex-wrap gap-1" data-testid={`mcp-token-guardrails-${tok.id}`}>
											<Badge
												variant="outline"
												class="text-[10px] font-normal {tok.approval_mode && tok.approval_mode !== 'none'
													? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
													: 'border-border bg-muted/40 text-muted-foreground'}"
											>
												HITL: {formatApprovalMode(tok.approval_mode)}
											</Badge>
											<Badge variant="outline" class="font-mono text-[10px] font-normal tabular-nums">
												Max {tok.max_blast_radius ?? 5} servers
											</Badge>
										</div>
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
										<div class="inline-flex items-center gap-1">
											<Button
												type="button"
												variant="ghost"
												size="xs"
												disabled={revokingId === tok.id}
												onclick={() => openPolicyEditor(tok)}
												data-testid={`mcp-edit-policy-${tok.id}`}
											>
												<Pencil class="size-3.5" aria-hidden="true" />
												<span>Policy</span>
											</Button>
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
										</div>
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
	<ModalShell
		open={true}
		title="MCP Token Created — Copy Once"
		titleId="mcp-secret-modal-title"
		size="lg"
		closeLabel="Close token modal"
		testId="mcp-copy-once-modal"
		onClose={closeSecretModal}
	>
		{#snippet headerIcon()}
			<KeyRound class="size-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
		{/snippet}
		<Card.Content class="space-y-4 px-5 py-4 text-xs">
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

				{#if createdSecret.token_info.scopes && createdSecret.token_info.scopes.length > 0}
					<div class="space-y-1.5" data-testid="mcp-created-token-scopes">
						<span class="block font-medium text-foreground">Granted Scopes</span>
						<div class="flex flex-wrap gap-1.5">
							{#each createdSecret.token_info.scopes as sc (sc)}
								<Badge
									variant="outline"
									class="font-mono text-[11px] font-normal {isMutatingMcpScope(sc)
										? 'border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300'
										: ''}"
								>
									{sc}
								</Badge>
							{/each}
						</div>
					</div>
				{/if}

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
			</Card.Content>
	</ModalShell>
{/if}

{#if editingPolicyToken}
	<ModalShell
		open={true}
		title={`Edit Guardrail Policy · ${editingPolicyToken.name}`}
		titleId="mcp-policy-modal-title"
		descriptionText="Configure human-in-the-loop approval mode and maximum target blast radius for this MCP token."
		size="md"
		busy={savingPolicy}
		testId="mcp-policy-modal"
		onClose={() => {
			if (!savingPolicy) editingPolicyToken = null;
		}}
	>
		<form autocomplete="off" onsubmit={handleSavePolicy} novalidate>
			<Card.Content class="space-y-4 px-5 py-4 text-xs">
				{#if editPolicyError}
					<div
						role="alert"
						data-testid="mcp-policy-error"
						class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive"
					>
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{editPolicyError}</span>
					</div>
				{/if}

				<div class="space-y-1.5">
					<label for="mcp-edit-approval-mode" class="block text-xs font-medium text-foreground">
						Approval Mode
					</label>
					<select
						id="mcp-edit-approval-mode"
						bind:value={editApprovalMode}
						disabled={savingPolicy}
						data-testid="mcp-edit-approval-mode"
						class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					>
						{#if canSelectEditMode('mutating_only')}
							<option value="mutating_only">Mutating Only</option>
						{/if}
						{#if canSelectEditMode('all_exec')}
							<option value="all_exec">All Executions</option>
						{/if}
						{#if canSelectEditMode('none')}
							<option value="none">None</option>
						{/if}
					</select>
				</div>

				<div class="space-y-1.5">
					<label for="mcp-edit-blast-radius" class="block text-xs font-medium text-foreground">
						Max Blast Radius (servers)
					</label>
					<input
						id="mcp-edit-blast-radius"
						type="number"
						min={1}
						max={maxAllowedBlastRadius}
						bind:value={editMaxBlastRadius}
						disabled={savingPolicy}
						data-testid="mcp-edit-blast-radius"
						class="h-8 w-32 rounded-md border border-input bg-background px-2.5 font-mono text-xs tabular-nums text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
					/>
					<p class="text-[11px] text-muted-foreground">
						Tool calls targeting more servers than this limit are immediately rejected with blast_radius_exceeded.
					</p>
				</div>
			</Card.Content>

			<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
				<Button
					type="button"
					variant="outline"
					size="sm"
					disabled={savingPolicy}
					onclick={() => (editingPolicyToken = null)}
				>
					Cancel
				</Button>
				<Button type="submit" size="sm" disabled={savingPolicy} data-testid="mcp-policy-save-btn">
					{#if savingPolicy}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
						Saving…
					{:else}
						Save Policy
					{/if}
				</Button>
			</Card.Footer>
		</form>
	</ModalShell>
{/if}
