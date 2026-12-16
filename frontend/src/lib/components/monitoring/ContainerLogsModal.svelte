<script lang="ts">
	import { onDestroy } from 'svelte';
	import { AlertCircle, AlertTriangle, Check, Copy, Loader2, RefreshCw, X } from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { Select } from '$lib/components/ui/select';
	import { getContainerLogs } from '$lib/runtime/client';
	import type { ContainerLogsResponse, ContainerRuntime } from '$lib/runtime/types';

	let {
		open = false,
		serverId,
		runtime,
		container,
		containerName = '',
		onClose
	}: {
		open?: boolean;
		serverId: number;
		runtime: ContainerRuntime;
		container: string;
		containerName?: string;
		onClose: () => void;
	} = $props();

	const TAIL_OPTIONS = [
		{ value: '100', label: '100 lines' },
		{ value: '200', label: '200 lines' },
		{ value: '500', label: '500 lines' }
	];

	let tail = $state<number>(200);
	let reloadTick = $state(0);
	let logs = $state<ContainerLogsResponse | null>(null);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let copied = $state(false);

	let requestSeq = 0;
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let lastTargetKey = '';

	function clearCopyTimer(): void {
		if (copyTimer !== null) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	$effect(() => {
		if (!open || !container || !Number.isFinite(serverId) || serverId <= 0) {
			requestSeq++;
			loading = false;
			return;
		}

		const targetKey = `${serverId}:${runtime}:${container}`;
		if (lastTargetKey !== targetKey) {
			lastTargetKey = targetKey;
			logs = null;
			error = null;
			copied = false;
			clearCopyTimer();
		}

		const currentTail = tail;
		void reloadTick;

		const seq = ++requestSeq;
		const controller = new AbortController();
		loading = true;
		error = null;

		getContainerLogs(serverId, runtime, container, currentTail, fetch, {
			signal: controller.signal
		})
			.then((res) => {
				if (controller.signal.aborted || seq !== requestSeq) return;
				logs = res;
				loading = false;
			})
			.catch((err) => {
				if (controller.signal.aborted || seq !== requestSeq) return;
				if (err instanceof ApiError && err.code === 'aborted') return;
				error =
					err instanceof Error && err.message
						? err.message
						: 'Unable to load container logs.';
				loading = false;
			});

		return () => {
			controller.abort();
		};
	});

	function handleWindowKeydown(event: KeyboardEvent): void {
		if (!open) return;
		if (event.key === 'Escape') {
			event.preventDefault();
			onClose();
		}
	}

	function handleRefresh(): void {
		reloadTick += 1;
	}

	async function handleCopy(): Promise<void> {
		const lines = logs?.lines ?? [];
		if (lines.length === 0) return;
		try {
			await navigator.clipboard?.writeText(lines.join('\n'));
			copied = true;
			clearCopyTimer();
			copyTimer = setTimeout(() => {
				copied = false;
				copyTimer = null;
			}, 2000);
		} catch {
			error = 'Unable to copy logs to clipboard.';
		}
	}

	onDestroy(() => {
		clearCopyTimer();
	});

	const lines = $derived(logs?.lines ?? []);
	const runtimeLabel = $derived(runtime === 'docker' ? 'Docker' : 'Podman');
	const headingTitle = $derived(containerName || container);
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if open}
	<div
		role="dialog"
		aria-modal="true"
		aria-labelledby="container-logs-modal-title"
		data-testid="container-logs-modal"
		class="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
	>
		<Card.Root class="flex max-h-[85vh] w-full max-w-4xl flex-col shadow-lg">
			<Card.Header class="flex flex-row items-start justify-between gap-3 border-b pb-3">
				<div class="min-w-0 space-y-1">
					<div class="flex flex-wrap items-center gap-2">
						<Card.Title id="container-logs-modal-title" class="truncate text-base">
							Container logs: <span class="font-mono">{headingTitle}</span>
						</Card.Title>
						<Badge variant="secondary" class="text-[11px]">{runtimeLabel}</Badge>
						{#if logs?.truncated}
							<Badge
								variant="outline"
								data-testid="container-logs-truncated-badge"
								class="border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-800 dark:border-amber-400/40 dark:bg-amber-500/15 dark:text-amber-300"
							>
								Truncated
							</Badge>
						{/if}
					</div>
					<Card.Description class="font-mono text-xs text-muted-foreground">
						Target: {container}
					</Card.Description>
				</div>
				<Button
					type="button"
					variant="ghost"
					size="icon-sm"
					onclick={onClose}
					aria-label="Close"
					title="Close"
				>
					<X class="size-4" aria-hidden="true" />
				</Button>
			</Card.Header>

			<div class="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-6 py-2.5">
				<div class="flex items-center gap-2">
					<label for="container-logs-tail" class="text-xs font-medium text-muted-foreground">
						Tail
					</label>
					<Select
						id="container-logs-tail"
						aria-label="Tail"
						options={TAIL_OPTIONS}
						value={String(tail)}
						onchange={(value) => {
							const parsed = Number(value);
							if (Number.isFinite(parsed) && parsed > 0) {
								tail = parsed;
							}
						}}
					/>
					<span class="text-xs tabular-nums text-muted-foreground" data-testid="container-logs-line-count">
						{lines.length} {lines.length === 1 ? 'line' : 'lines'}
					</span>
				</div>

				<div class="flex items-center gap-2">
					<Button
						type="button"
						variant="outline"
						size="xs"
						onclick={handleCopy}
						disabled={lines.length === 0}
					>
						{#if copied}
							<Check class="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
							<span>Copied</span>
						{:else}
							<Copy class="size-3" aria-hidden="true" />
							<span>Copy</span>
						{/if}
					</Button>
					<Button
						type="button"
						variant="outline"
						size="xs"
						onclick={handleRefresh}
						disabled={loading}
					>
						{#if loading}
							<Loader2 class="size-3 animate-spin" aria-hidden="true" />
						{:else}
							<RefreshCw class="size-3" aria-hidden="true" />
						{/if}
						<span>Refresh</span>
					</Button>
				</div>
			</div>

			<Card.Content class="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden pt-4 pb-5">
				{#if logs?.truncated}
					<div
						role="status"
						data-testid="container-logs-truncated-banner"
						class="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-900 dark:border-amber-400/40 dark:bg-amber-500/15 dark:text-amber-200"
					>
						<AlertTriangle class="size-4 shrink-0 text-orange-600 dark:text-amber-400" aria-hidden="true" />
						<span>
							Log output was truncated to the tail limit ({logs.tail} lines) or server byte cap.
						</span>
					</div>
				{/if}

				{#if error}
					<div
						role="alert"
						class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
					>
						<div class="flex items-center gap-2">
							<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
							<span>{error}</span>
						</div>
						<Button type="button" variant="outline" size="xs" onclick={handleRefresh}>
							Retry
						</Button>
					</div>
				{/if}

				<div
					data-testid="container-logs-viewport"
					class="min-h-[16rem] flex-1 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs leading-5 text-foreground tabular-nums"
				>
					{#if loading && !logs}
						<div class="flex h-full min-h-[12rem] items-center justify-center gap-2 text-muted-foreground">
							<Loader2 class="size-4 animate-spin" aria-hidden="true" />
							<span>Loading container logs…</span>
						</div>
					{:else if lines.length === 0}
						<div class="flex h-full min-h-[12rem] items-center justify-center text-muted-foreground">
							No log lines returned for this container.
						</div>
					{:else}
						<div class="space-y-0.5">
							{#each lines as line, idx (idx)}
								<div class="whitespace-pre-wrap break-words [overflow-wrap:anywhere]">
									{line}
								</div>
							{/each}
						</div>
					{/if}
				</div>
			</Card.Content>
		</Card.Root>
	</div>
{/if}
