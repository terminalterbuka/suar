<script lang="ts" module>
	import type { Runbook } from '$lib/runbooks/types';

	export type RunbookEditorModalState =
		| { kind: 'create' }
		| { kind: 'edit'; runbook: Runbook };
</script>

<script lang="ts">
	import { AlertCircle, Bot, Loader2, Plus, Trash2 } from '@lucide/svelte';
	import { listGroups, listServers, listTags } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import { createRunbook, formatRunbookApiError, updateRunbook } from '$lib/runbooks/client';
	import type {
		ParameterDef,
		RunbookDefaultScopeType,
		RunbookInput,
		RunbookInterpreter
	} from '$lib/runbooks/types';

	type ParamDraft = ParameterDef & { uid: number };

	let {
		modal,
		isAdmin = false,
		onClose,
		onSuccess
	}: {
		modal: RunbookEditorModalState | null;
		isAdmin?: boolean;
		onClose: () => void;
		onSuccess: (notice: string) => Promise<void> | void;
	} = $props();

	const INTERPRETER_OPTIONS: SelectOption[] = [
		{ value: 'sh', label: 'POSIX sh (sh)' },
		{ value: 'bash', label: 'Bash (bash)' }
	];

	const SCOPE_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All Servers' },
		{ value: 'group', label: 'Group' },
		{ value: 'tag', label: 'Tag' },
		{ value: 'server', label: 'Server' }
	];

	const PARAM_NAME_RE = /^[A-Z][A-Z0-9_]*$/;

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let nextParamUid = 1;

	let name = $state('');
	let description = $state('');
	let interpreter = $state<RunbookInterpreter>('bash');
	let defaultScopeType = $state<RunbookDefaultScopeType>('all');
	let defaultScopeIdValue = $state('');
	let timeoutSeconds = $state<string | number>('60');
	let maxConcurrency = $state<string | number>('5');
	let parameters = $state<ParamDraft[]>([]);
	let script = $state('');
	let mcpAllowed = $state(false);
	let requireApproval = $state(false);

	let scopeOptions = $state<SelectOption[]>([]);
	let scopeLoading = $state(false);
	let scopeError = $state<string | null>(null);
	let scopeLoadSeq = 0;

	async function loadScopeTargets(type: RunbookDefaultScopeType): Promise<void> {
		if (type === 'all') {
			scopeOptions = [];
			scopeLoading = false;
			scopeError = null;
			return;
		}
		const seq = ++scopeLoadSeq;
		scopeLoading = true;
		scopeError = null;
		try {
			if (type === 'group') {
				const groups = await listGroups();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = groups.map((g) => ({ value: String(g.id), label: g.name }));
			} else if (type === 'tag') {
				const tags = await listTags();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = tags.map((t) => ({ value: String(t.id), label: t.name }));
			} else {
				const servers = await listServers();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = servers.map((s) => ({
					value: String(s.id),
					label: `${s.name} (${s.hostname})`
				}));
			}
		} catch (err) {
			if (seq !== scopeLoadSeq) return;
			scopeOptions = [];
			scopeError = formatRunbookApiError(err, 'Unable to load scope targets.');
		} finally {
			if (seq === scopeLoadSeq) {
				scopeLoading = false;
			}
		}
	}

	$effect(() => {
		if (!modal) return;
		errorMsg = null;
		busy = false;
		if (modal.kind === 'create') {
			name = '';
			description = '';
			interpreter = 'bash';
			defaultScopeType = 'all';
			defaultScopeIdValue = '';
			timeoutSeconds = '60';
			maxConcurrency = '5';
			parameters = [];
			script = '';
			mcpAllowed = false;
			requireApproval = false;
			scopeOptions = [];
			scopeLoading = false;
			scopeError = null;
		} else {
			const rb = modal.runbook;
			name = rb.name;
			description = rb.description;
			interpreter = rb.interpreter;
			defaultScopeType = rb.defaultScopeType;
			defaultScopeIdValue =
				rb.defaultScopeId !== null && rb.defaultScopeId !== undefined
					? String(rb.defaultScopeId)
					: '';
			timeoutSeconds = String(rb.timeoutSeconds);
			maxConcurrency = String(rb.maxConcurrency);
			parameters = (rb.parameters ?? []).map((p) => ({
				name: p.name,
				label: p.label,
				defaultValue: p.defaultValue,
				required: p.required,
				secret: p.secret,
				uid: nextParamUid++
			}));
			script = rb.script;
			mcpAllowed = Boolean(rb.mcp_allowed);
			requireApproval = Boolean(rb.require_approval);
			void loadScopeTargets(rb.defaultScopeType);
		}
	});

	const isEdit = $derived(modal?.kind === 'edit');
	const title = $derived(isEdit ? 'Edit runbook' : 'New runbook');
	const scopeTargetLabel = $derived(
		defaultScopeType === 'group' ? 'Group' : defaultScopeType === 'tag' ? 'Tag' : 'Server'
	);

	function handleScopeTypeChange(next: string): void {
		const nextType = next as RunbookDefaultScopeType;
		if (nextType === defaultScopeType) return;
		defaultScopeType = nextType;
		defaultScopeIdValue = '';
		void loadScopeTargets(nextType);
	}

	function addParameter(): void {
		parameters = [
			...parameters,
			{
				uid: nextParamUid++,
				name: '',
				label: '',
				defaultValue: '',
				required: false,
				secret: false
			}
		];
	}

	function removeParameter(uid: number): void {
		parameters = parameters.filter((p) => p.uid !== uid);
	}

	function updateParamName(uid: number, raw: string): void {
		const normalized = raw.toUpperCase().replace(/[^A-Z0-9_]/g, '');
		parameters = parameters.map((p) => (p.uid === uid ? { ...p, name: normalized } : p));
	}

	function toTrimmedString(value: unknown): string {
		if (value === null || value === undefined) return '';
		return String(value).trim();
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!modal || busy) return;
		errorMsg = null;

		const cleanName = name.trim();
		if (!cleanName) {
			errorMsg = 'Runbook name is required.';
			return;
		}

		if (!script.trim()) {
			errorMsg = 'Script body is required.';
			return;
		}

		const timeoutRaw = toTrimmedString(timeoutSeconds);
		const timeoutNum = timeoutRaw ? Number(timeoutRaw) : Number.NaN;
		if (!Number.isInteger(timeoutNum) || timeoutNum < 5 || timeoutNum > 3600) {
			errorMsg = 'Timeout must be an integer between 5 and 3600 seconds.';
			return;
		}

		const concRaw = toTrimmedString(maxConcurrency);
		const concNum = concRaw ? Number(concRaw) : Number.NaN;
		if (!Number.isInteger(concNum) || concNum < 1 || concNum > 20) {
			errorMsg = 'Max concurrency must be an integer between 1 and 20.';
			return;
		}

		let parsedScopeId: number | null = null;
		if (defaultScopeType !== 'all') {
			const num = Number(defaultScopeIdValue);
			if (!defaultScopeIdValue || !Number.isInteger(num) || num <= 0) {
				errorMsg = `Please select a default ${scopeTargetLabel.toLowerCase()}.`;
				return;
			}
			parsedScopeId = num;
		}

		const seenParamNames = new Set<string>();
		const cleanedParams: ParameterDef[] = [];
		for (let i = 0; i < parameters.length; i++) {
			const draft = parameters[i];
			const pName = draft.name.trim();
			if (!pName) {
				errorMsg = `Parameter #${i + 1} requires a name.`;
				return;
			}
			if (!PARAM_NAME_RE.test(pName)) {
				errorMsg = `Parameter "${pName}" must start with A–Z and contain only A–Z, 0–9, or _.`;
				return;
			}
			if (seenParamNames.has(pName)) {
				errorMsg = `Duplicate parameter name "${pName}".`;
				return;
			}
			seenParamNames.add(pName);
			cleanedParams.push({
				name: pName,
				label: draft.label.trim() || pName,
				defaultValue: draft.defaultValue,
				required: draft.required,
				secret: draft.secret
			});
		}

		const payload: RunbookInput = {
			name: cleanName,
			description: description.trim(),
			script,
			interpreter,
			timeoutSeconds: timeoutNum,
			maxConcurrency: concNum,
			defaultScopeType,
			defaultScopeId: parsedScopeId,
			parameters: cleanedParams,
			require_approval: requireApproval,
			...(isAdmin ? { mcp_allowed: mcpAllowed } : {})
		};

		busy = true;
		try {
			if (modal.kind === 'create') {
				const created = await createRunbook(payload);
				await onSuccess(`Created runbook "${created.name}".`);
			} else {
				const updated = await updateRunbook(modal.runbook.id, payload);
				await onSuccess(`Updated runbook "${updated.name}".`);
			}
		} catch (err) {
			errorMsg = formatRunbookApiError(err, 'Unable to save runbook.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:window
	onkeydown={(event) => {
		if (modal && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if modal}
	<ModalShell
		open={true}
		{title}
		titleId="runbook-editor-modal-title"
		descriptionText="Define a reusable shell runbook, execution limits, default fleet scope, and parameters."
		size="xl"
		{busy}
		{onClose}
	>
			<form autocomplete="off" onsubmit={handleSubmit} novalidate>
				<Card.Content class="max-h-[76vh] space-y-4 overflow-y-auto px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="runbook-editor-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="runbook-name" class="block text-xs font-medium text-foreground">
								Runbook name
							</label>
							<input
								id="runbook-name"
								type="text"
								autocomplete="off"
								placeholder="Restart Nginx gracefully"
								bind:value={name}
								disabled={busy}
								class={inputClass}
							/>
						</div>

						<div class="space-y-1.5">
							<label for="runbook-interpreter" class="block text-xs font-medium text-foreground">
								Interpreter
							</label>
							<Select
								id="runbook-interpreter"
								aria-label="Interpreter"
								class="w-full"
								options={INTERPRETER_OPTIONS}
								value={interpreter}
								disabled={busy}
								onchange={(val) => (interpreter = val as RunbookInterpreter)}
							/>
						</div>
					</div>

					<div class="space-y-1.5">
						<label for="runbook-description" class="block text-xs font-medium text-foreground">
							Description
						</label>
						<input
							id="runbook-description"
							type="text"
							autocomplete="off"
							placeholder="Validates configuration and reloads nginx across web hosts"
							bind:value={description}
							disabled={busy}
							class={inputClass}
						/>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="runbook-timeout" class="block text-xs font-medium text-foreground">
								Timeout (seconds)
							</label>
							<input
								id="runbook-timeout"
								type="number"
								min="5"
								max="3600"
								step="1"
								bind:value={timeoutSeconds}
								disabled={busy}
								class="{inputClass} tabular-nums"
							/>
						</div>

						<div class="space-y-1.5">
							<label for="runbook-concurrency" class="block text-xs font-medium text-foreground">
								Max concurrency
							</label>
							<input
								id="runbook-concurrency"
								type="number"
								min="1"
								max="20"
								step="1"
								bind:value={maxConcurrency}
								disabled={busy}
								class="{inputClass} tabular-nums"
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="space-y-1.5">
							<label for="runbook-default-scope" class="block text-xs font-medium text-foreground">
								Default scope
							</label>
							<Select
								id="runbook-default-scope"
								aria-label="Default scope"
								class="w-full"
								options={SCOPE_TYPE_OPTIONS}
								value={defaultScopeType}
								disabled={busy}
								onchange={handleScopeTypeChange}
							/>
						</div>

						{#if defaultScopeType !== 'all'}
							<div class="space-y-1.5">
								<label for="runbook-default-scope-target" class="block text-xs font-medium text-foreground">
									Default {scopeTargetLabel.toLowerCase()}
								</label>
								{#if scopeLoading}
									<div class="flex h-8 items-center gap-2 rounded-md border border-input bg-muted/30 px-2.5 text-xs text-muted-foreground">
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
										<span>Loading options…</span>
									</div>
								{:else if scopeError}
									<div class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive">
										<span class="truncate">{scopeError}</span>
										<button
											type="button"
											class="shrink-0 underline"
											onclick={() => loadScopeTargets(defaultScopeType)}
										>
											Retry
										</button>
									</div>
								{:else}
									<Select
										id="runbook-default-scope-target"
										aria-label={scopeTargetLabel}
										class="w-full"
										placeholder={scopeOptions.length === 0
											? `No ${scopeTargetLabel.toLowerCase()}s available`
											: `Select ${scopeTargetLabel.toLowerCase()}…`}
										options={scopeOptions}
										value={defaultScopeIdValue}
										disabled={busy || scopeOptions.length === 0}
										onchange={(val) => (defaultScopeIdValue = val)}
									/>
								{/if}
							</div>
						{/if}
					</div>

					<div class="space-y-2">
						<div class="flex items-center justify-between gap-2">
							<div>
								<span class="block text-xs font-medium text-foreground">Parameters</span>
								<p class="text-[11px] text-muted-foreground">
									Injected as environment variables during execution (uppercase identifiers).
								</p>
							</div>
							<Button
								type="button"
								variant="outline"
								size="xs"
								class="h-7 px-2.5 text-xs"
								onclick={addParameter}
								disabled={busy}
							>
								<Plus class="size-3.5" aria-hidden="true" />
								<span>Add parameter</span>
							</Button>
						</div>

						{#if parameters.length === 0}
							<p class="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
								No parameters defined. Click "Add parameter" to expose runtime inputs.
							</p>
						{:else}
							<div class="space-y-2">
								{#each parameters as param, idx (param.uid)}
									<div
										data-testid={`param-row-${idx}`}
										class="space-y-2 rounded-md border border-border bg-muted/20 p-2.5"
									>
										<div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
											<div>
												<label
													for={`param-name-${param.uid}`}
													class="mb-1 block text-[11px] font-medium text-muted-foreground"
												>
													Identifier
												</label>
												<input
													id={`param-name-${param.uid}`}
													aria-label={`Parameter ${idx + 1} name`}
													type="text"
													autocomplete="off"
													placeholder="SERVICE_NAME"
													value={param.name}
													oninput={(e) => updateParamName(param.uid, e.currentTarget.value)}
													disabled={busy}
													class="{inputClass} font-mono uppercase"
												/>
											</div>
											<div>
												<label
													for={`param-label-${param.uid}`}
													class="mb-1 block text-[11px] font-medium text-muted-foreground"
												>
													Label
												</label>
												<input
													id={`param-label-${param.uid}`}
													aria-label={`Parameter ${idx + 1} label`}
													type="text"
													autocomplete="off"
													placeholder="Service name"
													bind:value={param.label}
													disabled={busy}
													class={inputClass}
												/>
											</div>
											<div>
												<label
													for={`param-default-${param.uid}`}
													class="mb-1 block text-[11px] font-medium text-muted-foreground"
												>
													Default value
												</label>
												<input
													id={`param-default-${param.uid}`}
													aria-label={`Parameter ${idx + 1} default value`}
													type={param.secret ? 'password' : 'text'}
													autocomplete={param.secret ? 'new-password' : 'off'}
													placeholder="Optional default"
													bind:value={param.defaultValue}
													disabled={busy}
													class={inputClass}
												/>
											</div>
										</div>
										<div class="flex flex-wrap items-center justify-between gap-2">
											<div class="flex items-center gap-4">
												<label class="flex items-center gap-1.5 text-xs text-foreground">
													<input
														type="checkbox"
														aria-label={`Parameter ${idx + 1} required`}
														bind:checked={param.required}
														disabled={busy}
														class="size-3.5 rounded border border-input accent-primary"
													/>
													<span>Required</span>
												</label>
												<label class="flex items-center gap-1.5 text-xs text-foreground">
													<input
														type="checkbox"
														aria-label={`Parameter ${idx + 1} secret`}
														bind:checked={param.secret}
														disabled={busy}
														class="size-3.5 rounded border border-input accent-primary"
													/>
													<span>Secret</span>
												</label>
											</div>
											<Button
												type="button"
												variant="ghost"
												size="xs"
												class="h-6 px-2 text-xs text-destructive hover:text-destructive"
												aria-label={`Remove parameter ${idx + 1}`}
												onclick={() => removeParameter(param.uid)}
												disabled={busy}
											>
												<Trash2 class="size-3" aria-hidden="true" />
												<span>Remove</span>
											</Button>
										</div>
									</div>
								{/each}
							</div>
						{/if}
					</div>

					<div class="space-y-1.5">
						<label for="runbook-script" class="block text-xs font-medium text-foreground">
							Script
						</label>
						<textarea
							id="runbook-script"
							rows="8"
							placeholder="#!/usr/bin/env bash&#10;set -euo pipefail&#10;systemctl status nginx --no-pager"
							bind:value={script}
							disabled={busy}
							spellcheck="false"
							class="w-full rounded-md border border-input bg-surface-code p-3 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						></textarea>
					</div>

					<div class="space-y-1 rounded-md border border-border bg-muted/20 p-3">
						<label class="flex items-center gap-2 text-xs font-medium text-foreground">
							<input
								type="checkbox"
								bind:checked={requireApproval}
								disabled={busy}
								data-testid="runbook-require-approval"
								class="size-3.5 rounded border border-input accent-primary"
							/>
							<span>Require Human Approval</span>
						</label>
						<p class="text-[11px] text-muted-foreground">
							Queues an approval request locked to this script's SHA-256 digest before executing over SSH. Another administrator must approve before any server runs it.
						</p>
					</div>

					{#if isAdmin}
						<div class="space-y-1 rounded-md border border-border bg-muted/20 p-3">
							<label class="flex items-center gap-2 text-xs font-medium text-foreground">
								<input
									type="checkbox"
									bind:checked={mcpAllowed}
									disabled={busy}
									data-testid="runbook-mcp-allowed"
									class="size-3.5 rounded border border-input accent-primary"
								/>
								<span>Allow MCP execution</span>
							</label>
							<p class="text-[11px] text-muted-foreground">
								Allows MCP tokens with the <code class="font-mono">runbooks:execute</code> scope to trigger this runbook. Disabled by default.
							</p>
						</div>
					{:else if isEdit && modal?.kind === 'edit' && modal.runbook.mcp_allowed}
						<div class="flex items-center gap-2 rounded-md border border-border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
							<Bot class="size-3.5 shrink-0 text-foreground" aria-hidden="true" />
							<Badge variant="secondary" data-testid="runbook-mcp-allowed-readonly" class="text-[10px]">
								MCP Allowed
							</Badge>
							<span>Only administrators can modify MCP execution eligibility.</span>
						</div>
					{/if}
				</Card.Content>

				<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3.5 [.border-t]:pt-3.5">
					<Button type="button" variant="outline" size="sm" onclick={onClose} disabled={busy}>
						Cancel
					</Button>
					<Button type="submit" size="sm" disabled={busy}>
						{#if busy}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
						{/if}
						<span>{isEdit ? 'Save runbook' : 'Create runbook'}</span>
					</Button>
				</Card.Footer>
			</form>
	</ModalShell>
{/if}
