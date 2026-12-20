<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertCircle,
		Ban,
		Check,
		ChevronDown,
		ChevronRight,
		Copy,
		Loader2,
		X
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import {
		formatAbsoluteTime,
		formatDurationMs,
		formatDurationSeconds,
		formatUtcTime,
		parseTimestamp
	} from '$lib/fleet/format';
	import {
		cancelRunbookRun,
		formatRunStatus,
		formatRunbookApiError,
		formatRunbookScope,
		formatTargetStatus,
		formatTriggerType,
		getRunbookRun
	} from '$lib/runbooks/client';
	import type {
		RunDetail,
		RunbookRun,
		RunbookRunStatus,
		RunbookTargetStatus
	} from '$lib/runbooks/types';

	const POLL_INTERVAL_MS = 2000;

	let {
		runId,
		initialDetail = null,
		canExecuteRunbooks = false,
		onClose,
		onRunUpdated
	}: {
		runId: number | null;
		initialDetail?: RunDetail | null;
		canExecuteRunbooks?: boolean;
		onClose: () => void;
		onRunUpdated?: (run: RunbookRun) => void;
	} = $props();

	let detail = $state<RunDetail | null>(null);
	let loading = $state(false);
	let errorMsg = $state<string | null>(null);
	let canceling = $state(false);
	let collapsedTargets = $state<Record<number, boolean>>({});
	let copiedTargetId = $state<number | null>(null);

	let pollTimer: ReturnType<typeof setTimeout> | null = null;
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let requestController: AbortController | null = null;
	let activeSeq = 0;
	let destroyed = false;

	function clearPollTimer(): void {
		if (pollTimer !== null) {
			clearTimeout(pollTimer);
			pollTimer = null;
		}
	}

	function cancelActiveRequests(): void {
		clearPollTimer();
		requestController?.abort();
		requestController = null;
	}

	function schedulePoll(targetRunId: number, seq: number): void {
		clearPollTimer();
		if (destroyed) return;
		pollTimer = setTimeout(() => {
			pollTimer = null;
			void fetchDetail(targetRunId, seq, true);
		}, POLL_INTERVAL_MS);
	}

	async function fetchDetail(targetRunId: number, seq: number, isPoll: boolean): Promise<void> {
		if (destroyed || seq !== activeSeq) return;
		requestController?.abort();
		const controller = new AbortController();
		requestController = controller;

		if (!isPoll) {
			loading = true;
			errorMsg = null;
		}

		try {
			const res = await getRunbookRun(targetRunId, undefined, {
				signal: controller.signal,
				background: isPoll
			});
			if (destroyed || seq !== activeSeq) return;
			detail = res;
			errorMsg = null;
			onRunUpdated?.(res.run);
			if (res.run.status === 'running') {
				schedulePoll(targetRunId, seq);
			} else {
				clearPollTimer();
			}
		} catch (err) {
			if (destroyed || seq !== activeSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			errorMsg = formatRunbookApiError(err, 'Failed to load run details.');
			clearPollTimer();
		} finally {
			if (!destroyed && seq === activeSeq) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const id = runId;
		cancelActiveRequests();
		const seq = ++activeSeq;
		canceling = false;
		collapsedTargets = {};
		copiedTargetId = null;

		if (id === null) {
			detail = null;
			loading = false;
			errorMsg = null;
			return;
		}

		if (initialDetail && initialDetail.run.id === id) {
			detail = initialDetail;
			loading = false;
			errorMsg = null;
			if (initialDetail.run.status === 'running') {
				schedulePoll(id, seq);
			}
			return;
		}

		detail = null;
		void fetchDetail(id, seq, false);

		return () => {
			cancelActiveRequests();
			activeSeq++;
		};
	});

	async function handleCancel(): Promise<void> {
		if (!detail || !canExecuteRunbooks || detail.run.status !== 'running' || canceling) return;
		canceling = true;
		errorMsg = null;
		try {
			const updated = await cancelRunbookRun(detail.run.id);
			if (destroyed || detail?.run.id !== updated.run.id) return;
			detail = updated;
			onRunUpdated?.(updated.run);
			if (updated.run.status !== 'running') {
				clearPollTimer();
			}
		} catch (err) {
			if (!destroyed) {
				errorMsg = formatRunbookApiError(err, 'Unable to cancel runbook run.');
			}
		} finally {
			if (!destroyed) {
				canceling = false;
			}
		}
	}

	async function copyTargetOutput(targetId: number, output: string): Promise<void> {
		try {
			await navigator.clipboard?.writeText(output);
			copiedTargetId = targetId;
			if (copyTimer !== null) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				copyTimer = null;
				if (!destroyed && copiedTargetId === targetId) {
					copiedTargetId = null;
				}
			}, 1500);
		} catch {
			// Clipboard unavailable in restricted context.
		}
	}

	function toggleTarget(targetId: number): void {
		collapsedTargets = {
			...collapsedTargets,
			[targetId]: !collapsedTargets[targetId]
		};
	}

	function computeDurationLabel(startedAt: string | null, finishedAt: string | null): string | null {
		const start = parseTimestamp(startedAt);
		const end = parseTimestamp(finishedAt);
		if (!start || !end) return null;
		const ms = Math.max(0, end.getTime() - start.getTime());
		if (ms < 60_000) return formatDurationMs(ms);
		return formatDurationSeconds(ms / 1000);
	}

	function runStatusBadgeClass(status: RunbookRunStatus | string): string {
		switch (status) {
			case 'completed':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
			case 'running':
				return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:border-sky-400/30 dark:bg-sky-500/15 dark:text-sky-300';
			case 'partial_failed':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
			case 'failed':
				return 'border-destructive/30';
			default:
				return 'border-border bg-muted/60 text-muted-foreground';
		}
	}

	function targetStatusBadgeClass(status: RunbookTargetStatus | string): string {
		switch (status) {
			case 'succeeded':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/30 dark:bg-emerald-500/15 dark:text-emerald-300';
			case 'running':
				return 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:border-sky-400/30 dark:bg-sky-500/15 dark:text-sky-300';
			case 'failed':
			case 'timed_out':
				return 'border-destructive/30';
			case 'skipped':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300';
			default:
				return 'border-border bg-muted/60 text-muted-foreground';
		}
	}

	onDestroy(() => {
		destroyed = true;
		activeSeq++;
		cancelActiveRequests();
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	});
</script>

{#if runId !== null}
	<aside
		data-testid="runbook-run-detail-panel"
		aria-label="Run execution details"
		class="flex flex-col rounded-lg border border-border bg-card"
	>
		<div class="flex items-start justify-between gap-3 border-b border-border px-4 py-3">
			<div class="min-w-0 space-y-1">
				{#if detail}
					<div class="flex flex-wrap items-center gap-2">
						<h2 class="truncate text-sm font-semibold text-foreground">
							{detail.run.runbookName}
						</h2>
						<Badge
							variant={detail.run.status === 'failed' ? 'destructive' : 'outline'}
							class="text-[11px] {runStatusBadgeClass(detail.run.status)}"
						>
							{#if detail.run.status === 'running'}
								<Loader2 class="mr-1 size-3 animate-spin" aria-hidden="true" />
							{/if}
							{formatRunStatus(detail.run.status)}
						</Badge>
					</div>
					<p class="text-xs tabular-nums text-muted-foreground">
						Run #{detail.run.id} · {formatTriggerType(detail.run.triggerType)} · Triggered by {detail.run.triggeredByUsername || 'System'}
					</p>
					{#if detail.run.scheduledFor}
						<p class="text-[11px] text-muted-foreground" title={formatUtcTime(detail.run.scheduledFor) ?? undefined}>
							Scheduled for: {formatAbsoluteTime(detail.run.scheduledFor) ?? detail.run.scheduledFor}
						</p>
					{/if}
					{#if detail.run.skipReason}
						<p class="mt-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-800 dark:text-amber-300">
							{detail.run.skipReason}
						</p>
					{/if}
				{:else}
					<h2 class="text-sm font-semibold text-foreground">Run #{runId}</h2>
					<p class="text-xs text-muted-foreground">Loading execution telemetry…</p>
				{/if}
			</div>

			<div class="flex shrink-0 items-center gap-1.5">
				{#if detail && detail.run.status === 'running' && canExecuteRunbooks}
					<Button
						type="button"
						variant="destructive"
						size="xs"
						class="h-7 px-2.5 text-xs"
						onclick={handleCancel}
						disabled={canceling}
					>
						{#if canceling}
							<Loader2 class="size-3 animate-spin" aria-hidden="true" />
						{:else}
							<Ban class="size-3" aria-hidden="true" />
						{/if}
						<span>Cancel</span>
					</Button>
				{/if}
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={onClose}
					aria-label="Close run details"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</div>
		</div>

		<div class="space-y-4 px-4 py-4">
			{#if errorMsg}
				<div
					role="alert"
					data-testid="run-detail-error"
					class="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
				>
					<div class="flex items-center gap-2">
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{errorMsg}</span>
					</div>
					<Button
						type="button"
						variant="outline"
						size="xs"
						onclick={() => {
							const seq = ++activeSeq;
							void fetchDetail(runId, seq, false);
						}}
					>
						Retry
					</Button>
				</div>
			{/if}

			{#if loading && !detail}
				<div
					role="status"
					aria-live="polite"
					aria-busy="true"
					class="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground"
				>
					<Loader2 class="size-4 animate-spin" aria-hidden="true" />
					<span>Loading run details…</span>
				</div>
			{:else if detail}
				{@const run = detail.run}
				{@const runDuration = computeDurationLabel(run.startedAt, run.finishedAt)}
				{@const paramEntries = Object.entries(run.parameterValues ?? {})}

				<div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
					<div class="rounded-md border border-border bg-muted/20 px-3 py-2">
						<div class="text-[11px] text-muted-foreground">Targets</div>
						<div class="text-sm font-semibold tabular-nums text-foreground" data-testid="run-count-targets">
							{run.targetCount}
						</div>
					</div>
					<div class="rounded-md border border-border bg-muted/20 px-3 py-2">
						<div class="text-[11px] text-muted-foreground">Succeeded</div>
						<div class="text-sm font-semibold tabular-nums text-emerald-700 dark:text-emerald-300" data-testid="run-count-succeeded">
							{run.succeededCount}
						</div>
					</div>
					<div class="rounded-md border border-border bg-muted/20 px-3 py-2">
						<div class="text-[11px] text-muted-foreground">Failed</div>
						<div
							class="text-sm font-semibold tabular-nums {run.failedCount > 0 ? 'text-destructive' : 'text-foreground'}"
							data-testid="run-count-failed"
						>
							{run.failedCount}
						</div>
					</div>
					<div class="rounded-md border border-border bg-muted/20 px-3 py-2">
						<div class="text-[11px] text-muted-foreground">Canceled</div>
						<div class="text-sm font-semibold tabular-nums text-muted-foreground" data-testid="run-count-canceled">
							{run.canceledCount}
						</div>
					</div>
				</div>

				<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
					<dt class="text-muted-foreground">Interpreter</dt>
					<dd class="font-mono text-foreground">{run.interpreter}</dd>

					<dt class="text-muted-foreground">Scope</dt>
					<dd class="text-foreground">{formatRunbookScope(run.scopeType, run.scopeId)}</dd>

					<dt class="text-muted-foreground">Limits</dt>
					<dd class="tabular-nums text-foreground">
						{run.maxConcurrency} concurrent · {run.timeoutSeconds}s timeout
					</dd>

					<dt class="text-muted-foreground">Started</dt>
					<dd class="font-mono tabular-nums text-foreground" title={formatUtcTime(run.startedAt) ?? undefined}>
						{formatAbsoluteTime(run.startedAt) ?? run.startedAt}
					</dd>

					{#if run.finishedAt}
						<dt class="text-muted-foreground">Finished</dt>
						<dd class="font-mono tabular-nums text-foreground" title={formatUtcTime(run.finishedAt) ?? undefined}>
							{formatAbsoluteTime(run.finishedAt) ?? run.finishedAt}
							{#if runDuration}
								<span class="text-muted-foreground">({runDuration})</span>
							{/if}
						</dd>
					{/if}
				</dl>

				{#if paramEntries.length > 0}
					<div class="space-y-1.5 border-t border-border pt-3">
						<h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
							Applied Parameters
						</h3>
						<div class="flex flex-wrap gap-1.5" data-testid="run-applied-parameters">
							{#each paramEntries as [key, val] (key)}
								<Badge
									variant={val === '[REDACTED]' ? 'secondary' : 'outline'}
									class="font-mono text-[11px]"
								>
									{key}={val}
								</Badge>
							{/each}
						</div>
					</div>
				{/if}

				<div class="space-y-2.5 border-t border-border pt-3">
					<h3 class="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
						Per-Host Output ({detail.targets.length})
					</h3>

					{#if detail.targets.length === 0}
						<p class="rounded-md border border-border bg-muted/20 px-3 py-3 text-xs text-muted-foreground">
							No target hosts recorded for this run.
						</p>
					{:else}
						<div class="space-y-2.5">
							{#each detail.targets as target (target.id)}
								{@const isCollapsed = Boolean(collapsedTargets[target.id])}
								{@const targetDuration = computeDurationLabel(target.startedAt, target.finishedAt)}
								{@const isCopied = copiedTargetId === target.id}
								<div
									data-testid={`run-target-${target.id}`}
									class="overflow-hidden rounded-md border border-border bg-background"
								>
									<div class="flex flex-wrap items-center justify-between gap-2 bg-muted/30 px-3 py-2">
										<div class="flex min-w-0 items-center gap-2">
											<button
												type="button"
												onclick={() => toggleTarget(target.id)}
												aria-expanded={!isCollapsed}
												aria-label={`Toggle output for ${target.serverName}`}
												class="inline-flex items-center gap-1 text-left text-xs font-medium text-foreground hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
											>
												{#if isCollapsed}
													<ChevronRight class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
												{:else}
													<ChevronDown class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
												{/if}
												<span class="truncate">{target.serverName}</span>
											</button>

											<Badge
												variant={target.status === 'failed' || target.status === 'timed_out'
													? 'destructive'
													: 'outline'}
												class="text-[10px] {targetStatusBadgeClass(target.status)}"
											>
												{formatTargetStatus(target.status)}
											</Badge>

											{#if target.outputTruncated}
												<Badge
													variant="outline"
													class="border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-800 dark:border-amber-400/30 dark:bg-amber-500/15 dark:text-amber-300"
												>
													Output truncated
												</Badge>
											{/if}
										</div>

										<div class="flex items-center gap-2 text-[11px] tabular-nums text-muted-foreground">
											<span>
												Exit Code:
												<strong class="font-mono text-foreground">
													{target.exitCode !== null ? target.exitCode : '—'}
												</strong>
											</span>
											{#if targetDuration}
												<span>· {targetDuration}</span>
											{/if}
											<Button
												type="button"
												variant="outline"
												size="xs"
												class="h-6 px-2 text-[11px]"
												disabled={!target.output}
												aria-label={`Copy output for ${target.serverName}`}
												onclick={() => copyTargetOutput(target.id, target.output)}
											>
												{#if isCopied}
													<Check class="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
													<span>Copied</span>
												{:else}
													<Copy class="size-3" aria-hidden="true" />
													<span>Copy Output</span>
												{/if}
											</Button>
										</div>
									</div>

									{#if !isCollapsed}
										<div class="space-y-2 border-t border-border p-3">
											{#if target.errorMessage}
												<div
													role="alert"
													class="rounded border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-xs text-destructive"
												>
													{target.errorMessage}
												</div>
											{/if}

											{#if target.output}
												<pre
													class="max-h-64 overflow-auto rounded-md border border-border bg-surface-code p-2.5 font-mono text-xs text-foreground"
												>{target.output}</pre>
											{:else}
												<p class="text-xs text-muted-foreground">
													{target.status === 'pending' || target.status === 'running'
														? 'Waiting for host output…'
														: 'No output captured.'}
												</p>
											{/if}
										</div>
									{/if}
								</div>
							{/each}
						</div>
					{/if}
				</div>
			{/if}
		</div>
	</aside>
{/if}
