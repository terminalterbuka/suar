<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import {
		AlertCircle,
		AlertTriangle,
		CheckCircle2,
		Clock,
		Info,
		Loader2,
		Play,
		RefreshCw,
		ShieldAlert
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatDurationMs } from '$lib/fleet/format';
	import {
		DEFAULT_TRIAGE_CHECKS,
		TRIAGE_WINDOW_OPTIONS,
		formatTriageApiError,
		formatTriageCheckLabel,
		formatTriageStatus,
		formatTriageWindow,
		listServerTriageRuns,
		listTriageChecks,
		runServerTriage,
		triageStatusBadgeClass
	} from '$lib/triage/client';
	import type { TriageCheckDescriptor, TriageCheckResult, TriageRun } from '$lib/triage/types';
	import { formatLocalTime, formatUtcTime } from '$lib/utils/datetime';

	let {
		serverId,
		canRun,
		refreshSignal = 0
	}: {
		serverId: number;
		canRun: boolean;
		refreshSignal?: number;
	} = $props();

	let checks = $state<TriageCheckDescriptor[]>(DEFAULT_TRIAGE_CHECKS);
	let selectedChecks = $state<string[]>(DEFAULT_TRIAGE_CHECKS.map((c) => c.id));
	let windowHours = $state<number>(24);

	let runs = $state<TriageRun[]>([]);
	let totalRuns = $state(0);
	let selectedRunId = $state<number | null>(null);

	let loading = $state(true);
	let running = $state(false);
	let loadError = $state<string | null>(null);
	let runError = $state<string | null>(null);
	let manualReloadTick = $state(0);

	let lastServerId: number | null = null;
	let lastRefreshSignal = 0;
	let loadSeq = 0;
	let destroyed = false;

	const selectedRun = $derived(runs.find((r) => r.id === selectedRunId) ?? runs[0] ?? null);

	$effect(() => {
		const currentServerId = serverId;
		const currentRefreshSignal = refreshSignal;
		void manualReloadTick;

		const serverChanged = lastServerId !== currentServerId;
		if (serverChanged) {
			lastServerId = currentServerId;
			runs = [];
			totalRuns = 0;
			selectedRunId = null;
			loadError = null;
			runError = null;
		}
		const isBackground =
			!serverChanged && currentRefreshSignal > 0 && currentRefreshSignal !== lastRefreshSignal;
		lastRefreshSignal = currentRefreshSignal;

		if (!Number.isFinite(currentServerId) || currentServerId <= 0) {
			loading = false;
			return;
		}

		const seq = ++loadSeq;
		const controller = new AbortController();
		if (untrack(() => runs.length) === 0) {
			loading = true;
		}
		loadError = null;

		const reqOptions = { signal: controller.signal, background: isBackground };

		Promise.all([
			listTriageChecks(fetch, reqOptions).catch(() => DEFAULT_TRIAGE_CHECKS),
			listServerTriageRuns(currentServerId, { limit: 20, offset: 0 }, fetch, reqOptions)
		])
			.then(([fetchedChecks, page]) => {
				if (destroyed || controller.signal.aborted || seq !== loadSeq) return;
				const nextChecks = fetchedChecks.length > 0 ? fetchedChecks : DEFAULT_TRIAGE_CHECKS;
				checks = nextChecks;
				const availableIds = new Set(nextChecks.map((c) => c.id));
				const filtered = untrack(() => selectedChecks).filter((id) => availableIds.has(id));
				if (filtered.length === 0) {
					selectedChecks = nextChecks.map((c) => c.id);
				}
				const items = page.items ?? [];
				runs = items;
				totalRuns = page.total ?? items.length;
				const currentSelectedRunId = untrack(() => selectedRunId);
				if (items.length > 0 && (!currentSelectedRunId || !items.some((r) => r.id === currentSelectedRunId))) {
					selectedRunId = items[0].id;
				}
				loading = false;
			})
			.catch((err) => {
				if (destroyed || controller.signal.aborted || seq !== loadSeq) return;
				if (err instanceof ApiError && err.code === 'aborted') return;
				loadError = formatTriageApiError(err, 'Unable to load diagnostics triage history.');
				loading = false;
			});

		return () => {
			controller.abort();
		};
	});

	function toggleCheck(checkId: string) {
		if (selectedChecks.includes(checkId)) {
			selectedChecks = selectedChecks.filter((id) => id !== checkId);
		} else {
			selectedChecks = [...selectedChecks, checkId];
		}
	}

	async function handleRunTriage() {
		if (!canRun || running || selectedChecks.length === 0 || !Number.isFinite(serverId)) return;
		const startedFor = serverId;
		running = true;
		runError = null;
		try {
			const run = await runServerTriage(serverId, {
				checks: [...selectedChecks],
				windowHours
			});
			if (destroyed || startedFor !== serverId) return;
			runs = [run, ...runs.filter((r) => r.id !== run.id)];
			totalRuns = Math.max(totalRuns + 1, runs.length);
			selectedRunId = run.id;
		} catch (err) {
			if (destroyed || startedFor !== serverId) return;
			runError = formatTriageApiError(err, 'Diagnostics triage run failed.');
		} finally {
			if (!destroyed) {
				running = false;
			}
		}
	}

	function formatDetailValue(value: unknown): string {
		if (value === null || value === undefined) return '—';
		if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
			return String(value);
		}
		if (Array.isArray(value)) {
			return value.map((item) => (typeof item === 'string' ? item : JSON.stringify(item))).join('\n');
		}
		try {
			return JSON.stringify(value, null, 2);
		} catch {
			return String(value);
		}
	}

	function detailEntries(result: TriageCheckResult): Array<{ key: string; text: string }> {
		if (!result.details || typeof result.details !== 'object') return [];
		return Object.entries(result.details)
			.filter(([, val]) => val !== null && val !== undefined && !(Array.isArray(val) && val.length === 0))
			.map(([key, val]) => ({ key, text: formatDetailValue(val) }));
	}

	onDestroy(() => {
		destroyed = true;
	});
</script>

<div class="space-y-4" data-testid="diagnostics-triage-panel">
	<div class="flex flex-col gap-3 rounded-lg border border-border bg-muted/20 p-3.5">
		<div class="flex flex-wrap items-start justify-between gap-3">
			<div class="space-y-1">
				<h3 class="text-xs font-semibold text-foreground">On-Demand Diagnostics &amp; Triage</h3>
				<p class="text-[11px] text-muted-foreground">
					Run read-only SSH diagnostic checks to inspect kernel errors, auth bursts, and failed systemd units.
				</p>
			</div>

			<div class="flex flex-wrap items-center gap-2">
				<div
					role="group"
					aria-label="Triage time window"
					class="inline-flex items-center rounded-md border border-border bg-muted/50 p-0.5"
				>
					{#each TRIAGE_WINDOW_OPTIONS as opt (opt.value)}
						{@const active = windowHours === opt.value}
						<button
							type="button"
							aria-pressed={active}
							disabled={running}
							onclick={() => (windowHours = opt.value)}
							class={`rounded-xs px-2 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring ${
								active
									? 'bg-background text-foreground shadow-xs'
									: 'text-muted-foreground hover:text-foreground'
							}`}
						>
							{opt.label}
						</button>
					{/each}
				</div>

				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={() => (manualReloadTick += 1)}
					disabled={loading || running}
					aria-label="Reload triage history"
				>
					<RefreshCw class={`size-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
					<span>Refresh</span>
				</Button>

				{#if canRun}
					<Button
						type="button"
						size="sm"
						onclick={handleRunTriage}
						disabled={running || selectedChecks.length === 0}
						data-testid="run-triage-now-btn"
					>
						{#if running}
							<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
							<span>Running triage…</span>
						{:else}
							<Play class="size-3.5" aria-hidden="true" />
							<span>Run Triage Now</span>
						{/if}
					</Button>
				{/if}
			</div>
		</div>

		<div class="grid grid-cols-1 gap-2 sm:grid-cols-3" role="group" aria-label="Triage checks">
			{#each checks as check (check.id)}
				{@const checked = selectedChecks.includes(check.id)}
				<label
					class={`flex cursor-pointer items-start gap-2 rounded-md border px-2.5 py-2 text-xs transition-colors ${
						checked
							? 'border-primary/40 bg-background text-foreground'
							: 'border-border bg-background/50 text-muted-foreground'
					}`}
				>
					<input
						type="checkbox"
						checked={checked}
						disabled={running}
						onchange={() => toggleCheck(check.id)}
						class="mt-0.5 size-3.5 shrink-0 rounded border border-input accent-primary"
					/>
					<span class="min-w-0 space-y-0.5">
						<span class="block font-medium text-foreground">{check.label}</span>
						{#if check.description}
							<span class="block text-[11px] leading-snug text-muted-foreground">
								{check.description}
							</span>
						{/if}
					</span>
				</label>
			{/each}
		</div>

		{#if runError}
			<div
				role="alert"
				data-testid="triage-run-error"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{runError}</span>
			</div>
		{/if}
	</div>

	{#if loadError}
		<div
			role="alert"
			data-testid="triage-load-error"
			class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{loadError}</span>
			</div>
			<Button type="button" variant="outline" size="xs" onclick={() => (manualReloadTick += 1)}>
				Retry
			</Button>
		</div>
	{/if}

	{#if loading && runs.length === 0}
		<div
			class="flex items-center justify-center gap-2 rounded-lg border border-border bg-card py-10 text-xs text-muted-foreground"
			aria-busy="true"
			data-testid="triage-loading"
		>
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading diagnostics history…</span>
		</div>
	{:else if runs.length === 0}
		<div
			class="flex items-start gap-2.5 rounded-lg border border-border bg-muted/20 px-4 py-6 text-xs text-muted-foreground"
			data-testid="triage-empty-state"
		>
			<Info class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
			<div class="space-y-1">
				<p class="font-medium text-foreground">No triage runs recorded for this server yet.</p>
				<p>
					{#if canRun}
						Select one or more checks above and click <span class="font-medium text-foreground">Run Triage Now</span> to inspect this host.
					{:else}
						Diagnostic runs executed by operators or scheduled triage policies will appear here.
					{/if}
				</p>
			</div>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-4 lg:grid-cols-12">
			<div class="space-y-2 lg:col-span-5">
				<div class="flex items-center justify-between px-0.5">
					<h4 class="text-xs font-semibold text-foreground">
						Run History ({totalRuns})
					</h4>
				</div>
				<ul class="space-y-1.5" data-testid="triage-run-history">
					{#each runs as run (run.id)}
						{@const isSelected = selectedRun?.id === run.id}
						<li>
							<button
								type="button"
								onclick={() => (selectedRunId = run.id)}
								aria-pressed={isSelected}
								data-testid={`triage-run-item-${run.id}`}
								class={`w-full rounded-md border px-3 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
									isSelected
										? 'border-primary/50 bg-primary/5'
										: 'border-border bg-card hover:bg-muted/30'
								}`}
							>
								<div class="flex flex-wrap items-center justify-between gap-2">
									<div class="flex items-center gap-1.5">
										<Badge
											variant="outline"
											class={`text-[10px] ${triageStatusBadgeClass(run.overallStatus)}`}
										>
											{formatTriageStatus(run.overallStatus)}
										</Badge>
										<span class="rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground capitalize">
											{run.triggerSource}
										</span>
										<span class="font-mono text-[10px] text-muted-foreground">
											{formatTriageWindow(run.windowHours)}
										</span>
									</div>
									<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
										{formatDurationMs(run.durationMs) ?? `${run.durationMs} ms`}
									</span>
								</div>

								{#if run.summaryText}
									<p class="mt-1.5 line-clamp-2 text-xs text-foreground">
										{run.summaryText}
									</p>
								{/if}

								<div class="mt-1.5 flex items-center gap-1.5 text-[11px] text-muted-foreground">
									<Clock class="size-3 shrink-0" aria-hidden="true" />
									<time
										datetime={run.completedAt}
										title={formatUtcTime(run.completedAt) ?? run.completedAt}
									>
										{formatLocalTime(run.completedAt) ?? run.completedAt}
									</time>
								</div>
							</button>
						</li>
					{/each}
				</ul>
			</div>

			<div class="lg:col-span-7">
				{#if selectedRun}
					<div
						class="space-y-3 rounded-lg border border-border bg-card p-3.5"
						data-testid="triage-run-detail"
					>
						<div class="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
							<div class="space-y-0.5">
								<div class="flex flex-wrap items-center gap-2">
									<h4 class="text-xs font-semibold text-foreground">
										Run #{selectedRun.id}
									</h4>
									<Badge
										variant="outline"
										class={`text-[11px] ${triageStatusBadgeClass(selectedRun.overallStatus)}`}
									>
										{formatTriageStatus(selectedRun.overallStatus)}
									</Badge>
									<span class="text-[11px] text-muted-foreground capitalize">
										{selectedRun.triggerSource} · {formatTriageWindow(selectedRun.windowHours)} window
									</span>
								</div>
								<p class="text-[11px] text-muted-foreground">
									Completed:
									<time
										datetime={selectedRun.completedAt}
										title={formatUtcTime(selectedRun.completedAt) ?? selectedRun.completedAt}
									>
										{formatLocalTime(selectedRun.completedAt) ?? selectedRun.completedAt}
									</time>
									· Duration {formatDurationMs(selectedRun.durationMs) ?? `${selectedRun.durationMs} ms`}
								</p>
							</div>
						</div>

						{#if selectedRun.results.length === 0}
							<p class="py-4 text-xs text-muted-foreground">No per-check results stored for this run.</p>
						{:else}
							<div class="space-y-2.5">
								{#each selectedRun.results as result (result.checkId)}
									{@const entries = detailEntries(result)}
									<article
										class="rounded-md border border-border bg-muted/15 p-3"
										data-testid={`triage-check-result-${result.checkId}`}
									>
										<div class="flex flex-wrap items-center justify-between gap-2">
											<div class="flex items-center gap-2">
												{#if result.status === 'clean'}
													<CheckCircle2 class="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
												{:else if result.status === 'critical'}
													<AlertCircle class="size-3.5 text-destructive" aria-hidden="true" />
												{:else if result.status === 'restricted'}
													<ShieldAlert class="size-3.5 text-amber-700 dark:text-amber-300" aria-hidden="true" />
												{:else}
													<AlertTriangle class="size-3.5 text-amber-700 dark:text-amber-300" aria-hidden="true" />
												{/if}
												<span class="text-xs font-semibold text-foreground">
													{result.label || formatTriageCheckLabel(result.checkId)}
												</span>
												<span class="font-mono text-[10px] text-muted-foreground">
													{result.checkId}
												</span>
											</div>

											<div class="flex items-center gap-1.5 tabular-nums">
												<span class="text-[11px] text-muted-foreground">
													{result.findingsCount} {result.findingsCount === 1 ? 'finding' : 'findings'}
												</span>
												<span class="font-mono text-[11px] text-muted-foreground">
													{formatDurationMs(result.durationMs) ?? `${result.durationMs} ms`}
												</span>
												<Badge
													variant="outline"
													class={`text-[10px] ${triageStatusBadgeClass(result.status)}`}
												>
													{formatTriageStatus(result.status)}
												</Badge>
											</div>
										</div>

										<p class="mt-1.5 text-xs text-foreground">{result.summary}</p>

										{#if result.hint}
											<div
												class="mt-2 flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-900 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-200"
												data-testid="triage-check-hint"
											>
												<ShieldAlert class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
												<div>
													<span class="font-semibold">Hint:</span>
													<span>{result.hint}</span>
												</div>
											</div>
										{/if}

										{#if entries.length > 0}
											<div class="mt-2 space-y-1.5 border-t border-border/70 pt-2">
												{#each entries as entry (entry.key)}
													<div>
														<div class="font-mono text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
															{entry.key}
														</div>
														<pre class="mt-0.5 max-h-36 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap text-foreground">{entry.text}</pre>
													</div>
												{/each}
											</div>
										{/if}
									</article>
								{/each}
							</div>
						{/if}
					</div>
				{/if}
			</div>
		</div>
	{/if}
</div>
