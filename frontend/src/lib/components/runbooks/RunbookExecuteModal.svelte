<script lang="ts">
	import { AlertCircle, Loader2, Play, X } from '@lucide/svelte';
	import { listGroups, listServers, listTags, type ServerResponse } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { Select, type SelectOption } from '$lib/components/ui/select';
	import { executeRunbook, formatRunbookApiError } from '$lib/runbooks/client';
	import type {
		ExecuteRunbookInput,
		RunDetail,
		Runbook,
		RunbookExecuteScopeType
	} from '$lib/runbooks/types';

	let {
		runbook,
		onClose,
		onExecuted
	}: {
		runbook: Runbook | null;
		onClose: () => void;
		onExecuted: (detail: RunDetail) => Promise<void> | void;
	} = $props();

	const EXECUTE_SCOPE_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All Servers' },
		{ value: 'group', label: 'Group' },
		{ value: 'tag', label: 'Tag' },
		{ value: 'server', label: 'Server' },
		{ value: 'custom', label: 'Custom Servers' }
	];

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	let scopeType = $state<RunbookExecuteScopeType>('all');
	let scopeIdValue = $state('');
	let selectedServerIds = $state<number[]>([]);
	let paramValues = $state<Record<string, string>>({});

	let scopeOptions = $state<SelectOption[]>([]);
	let customServers = $state<ServerResponse[]>([]);
	let scopeLoading = $state(false);
	let scopeError = $state<string | null>(null);
	let scopeLoadSeq = 0;

	async function loadScopeData(type: RunbookExecuteScopeType): Promise<void> {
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
			} else if (type === 'server') {
				const servers = await listServers();
				if (seq !== scopeLoadSeq) return;
				scopeOptions = servers.map((s) => ({
					value: String(s.id),
					label: `${s.name} (${s.hostname})`
				}));
			} else {
				const servers = await listServers();
				if (seq !== scopeLoadSeq) return;
				customServers = servers;
			}
		} catch (err) {
			if (seq !== scopeLoadSeq) return;
			scopeOptions = [];
			customServers = [];
			scopeError = formatRunbookApiError(err, 'Unable to load target options.');
		} finally {
			if (seq === scopeLoadSeq) {
				scopeLoading = false;
			}
		}
	}

	$effect(() => {
		if (!runbook) return;
		errorMsg = null;
		busy = false;
		scopeType = runbook.defaultScopeType;
		scopeIdValue =
			runbook.defaultScopeId !== null && runbook.defaultScopeId !== undefined
				? String(runbook.defaultScopeId)
				: '';
		selectedServerIds = [];
		const initialParams: Record<string, string> = {};
		for (const p of runbook.parameters ?? []) {
			initialParams[p.name] = p.defaultValue ?? '';
		}
		paramValues = initialParams;
		scopeOptions = [];
		customServers = [];
		scopeError = null;
		void loadScopeData(runbook.defaultScopeType);
	});

	const scopeTargetLabel = $derived(
		scopeType === 'group' ? 'Group' : scopeType === 'tag' ? 'Tag' : 'Server'
	);

	function handleScopeTypeChange(next: string): void {
		const nextType = next as RunbookExecuteScopeType;
		if (nextType === scopeType) return;
		scopeType = nextType;
		scopeIdValue = '';
		selectedServerIds = [];
		void loadScopeData(nextType);
	}

	function toggleCustomServer(serverId: number): void {
		if (selectedServerIds.includes(serverId)) {
			selectedServerIds = selectedServerIds.filter((id) => id !== serverId);
		} else {
			selectedServerIds = [...selectedServerIds, serverId];
		}
	}

	function setParamValue(name: string, value: string): void {
		paramValues = { ...paramValues, [name]: value };
	}

	async function handleSubmit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!runbook || busy) return;
		errorMsg = null;

		const payload: ExecuteRunbookInput = { scopeType };

		if (scopeType === 'group' || scopeType === 'tag' || scopeType === 'server') {
			const num = Number(scopeIdValue);
			if (!scopeIdValue || !Number.isInteger(num) || num <= 0) {
				errorMsg = `Please select a ${scopeTargetLabel.toLowerCase()}.`;
				return;
			}
			payload.scopeId = num;
		} else if (scopeType === 'custom') {
			if (selectedServerIds.length === 0) {
				errorMsg = 'Please select at least one server.';
				return;
			}
			payload.serverIds = [...selectedServerIds];
		}

		const params = runbook.parameters ?? [];
		if (params.length > 0) {
			const resolved: Record<string, string> = {};
			for (const param of params) {
				const val = paramValues[param.name] ?? '';
				if (param.required && !val.trim()) {
					errorMsg = `Parameter "${param.label || param.name}" is required.`;
					return;
				}
				resolved[param.name] = val;
			}
			payload.parameters = resolved;
		}

		busy = true;
		try {
			const detail = await executeRunbook(runbook.id, payload);
			await onExecuted(detail);
		} catch (err) {
			errorMsg = formatRunbookApiError(err, 'Unable to execute runbook.');
		} finally {
			busy = false;
		}
	}

	const inputClass =
		'h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:window
	onkeydown={(event) => {
		if (runbook && event.key === 'Escape' && !busy) {
			onClose();
		}
	}}
/>

{#if runbook}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="runbook-execute-modal-title"
		class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs dark:bg-black/70"
	>
		<Card.Root class="w-full max-w-2xl gap-0 py-0 shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-4 border-b border-border px-5 py-4">
				<div class="min-w-0">
					<Card.Title id="runbook-execute-modal-title" class="truncate text-base">
						Execute: {runbook.name}
					</Card.Title>
					<Card.Description class="mt-0.5 text-xs">
						{runbook.description || `Runs with ${runbook.interpreter}, ${runbook.timeoutSeconds}s timeout, max ${runbook.maxConcurrency} concurrent.`}
					</Card.Description>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={onClose}
					disabled={busy}
					aria-label="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			<form onsubmit={handleSubmit} novalidate>
				<Card.Content class="max-h-[76vh] space-y-4 overflow-y-auto px-5 py-4">
					{#if errorMsg}
						<div
							role="alert"
							data-testid="runbook-execute-error"
							class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{errorMsg}</span>
						</div>
					{/if}

					<div class="space-y-1.5">
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs font-medium text-foreground">Script preview</span>
							<div class="flex items-center gap-1.5">
								<Badge variant="outline" class="font-mono text-[10px]">
									{runbook.interpreter}
								</Badge>
								<Badge variant="secondary" class="text-[10px] tabular-nums">
									{runbook.maxConcurrency}x · {runbook.timeoutSeconds}s
								</Badge>
							</div>
						</div>
						<pre
							data-testid="execute-script-preview"
							class="max-h-44 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs text-foreground"
						>{runbook.script}</pre>
					</div>

					<div class="space-y-2.5">
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<div class="space-y-1.5">
								<label for="execute-scope-type" class="block text-xs font-medium text-foreground">
									Target scope
								</label>
								<Select
									id="execute-scope-type"
									aria-label="Target scope"
									class="w-full"
									options={EXECUTE_SCOPE_OPTIONS}
									value={scopeType}
									disabled={busy}
									onchange={handleScopeTypeChange}
								/>
							</div>

							{#if scopeType === 'group' || scopeType === 'tag' || scopeType === 'server'}
								<div class="space-y-1.5">
									<label for="execute-scope-target" class="block text-xs font-medium text-foreground">
										{scopeTargetLabel}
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
												onclick={() => loadScopeData(scopeType)}
											>
												Retry
											</button>
										</div>
									{:else}
										<Select
											id="execute-scope-target"
											aria-label={scopeTargetLabel}
											class="w-full"
											placeholder={scopeOptions.length === 0
												? `No ${scopeTargetLabel.toLowerCase()}s available`
												: `Select ${scopeTargetLabel.toLowerCase()}…`}
											options={scopeOptions}
											value={scopeIdValue}
											disabled={busy || scopeOptions.length === 0}
											onchange={(val) => (scopeIdValue = val)}
										/>
									{/if}
								</div>
							{/if}
						</div>

						{#if scopeType === 'custom'}
							<div class="space-y-1.5">
								<div class="flex items-center justify-between gap-2">
									<span class="text-xs font-medium text-foreground">Select servers</span>
									<span
										data-testid="custom-scope-count"
										class="text-xs tabular-nums text-muted-foreground"
									>
										{selectedServerIds.length} of {customServers.length} selected
									</span>
								</div>
								{#if scopeLoading}
									<div class="flex h-16 items-center justify-center gap-2 rounded-md border border-border bg-muted/20 text-xs text-muted-foreground">
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
										<span>Loading servers…</span>
									</div>
								{:else if scopeError}
									<div class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
										<span>{scopeError}</span>
										<button
											type="button"
											class="shrink-0 underline"
											onclick={() => loadScopeData('custom')}
										>
											Retry
										</button>
									</div>
								{:else if customServers.length === 0}
									<p class="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
										No servers registered in the fleet.
									</p>
								{:else}
									<div class="max-h-40 space-y-1 overflow-y-auto rounded-md border border-border bg-muted/20 p-2">
										{#each customServers as srv (srv.id)}
											<label class="flex cursor-pointer items-center justify-between gap-2 rounded px-2 py-1 text-xs hover:bg-muted/50">
												<span class="flex items-center gap-2">
													<input
														type="checkbox"
														checked={selectedServerIds.includes(srv.id)}
														onchange={() => toggleCustomServer(srv.id)}
														disabled={busy}
														class="size-3.5 rounded border border-input accent-primary"
													/>
													<span class="font-medium text-foreground">{srv.name}</span>
												</span>
												<span class="font-mono text-[11px] text-muted-foreground">
													{srv.hostname}
												</span>
											</label>
										{/each}
									</div>
								{/if}
							</div>
						{/if}
					</div>

					{#if (runbook.parameters ?? []).length > 0}
						<div class="space-y-2.5 border-t border-border pt-3">
							<span class="block text-xs font-medium text-foreground">Parameters</span>
							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
								{#each runbook.parameters as param (param.name)}
									<div class="space-y-1">
										<div class="flex items-center justify-between gap-2">
											<label
												for={`exec-param-${param.name}`}
												class="block text-xs font-medium text-foreground"
											>
												{param.label || param.name}
												{#if param.required}
													<span class="text-destructive" aria-hidden="true">*</span>
												{/if}
											</label>
											<div class="flex items-center gap-1">
												<span class="font-mono text-[10px] text-muted-foreground">
													{param.name}
												</span>
												{#if param.secret}
													<Badge variant="outline" class="text-[10px]">Secret</Badge>
												{/if}
											</div>
										</div>
										<input
											id={`exec-param-${param.name}`}
											type={param.secret ? 'password' : 'text'}
											autocomplete="off"
											required={param.required}
											value={paramValues[param.name] ?? ''}
											oninput={(e) => setParamValue(param.name, e.currentTarget.value)}
											disabled={busy}
											class={inputClass}
										/>
									</div>
								{/each}
							</div>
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
						{:else}
							<Play class="size-3.5" aria-hidden="true" />
						{/if}
						<span>Execute on Fleet</span>
					</Button>
				</Card.Footer>
			</form>
		</Card.Root>
	</div>
{/if}
