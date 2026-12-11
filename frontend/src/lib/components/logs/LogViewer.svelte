<script lang="ts">
	import { goto } from '$app/navigation';
	import { onDestroy, tick } from 'svelte';
	import {
		AlertCircle,
		ArrowDown,
		Check,
		Copy,
		Play,
		RefreshCw,
		RotateCw,
		Search,
		Square,
		Trash2,
		WrapText
	} from '@lucide/svelte';
	import { ApiError, type Capability } from '$lib/api/client';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Select } from '$lib/components/ui/select';
	import { getLogSnapshot, listLogTargets } from '$lib/logs/client';
	import {
		appendBoundedLines,
		createLogStream,
		DEFAULT_MAX_LOG_LINES,
		type LogStreamHandle
	} from '$lib/logs/stream';
	import type {
		LogLine,
		LogPriority,
		LogSincePreset,
		LogSnapshotParams,
		LogSource,
		LogTarget,
		LogUnavailableReason
	} from '$lib/logs/types';

	let {
		serverId,
		capabilities = [],
		initialUnit = ''
	}: {
		serverId: number;
		capabilities?: Capability[];
		initialUnit?: string;
	} = $props();

	const SOURCE_LABELS: Record<LogSource, string> = {
		journald: 'Systemd Journal',
		docker: 'Docker',
		podman: 'Podman'
	};

	const SINCE_OPTIONS: Array<{ value: '' | LogSincePreset; label: string }> = [
		{ value: '', label: 'Any time' },
		{ value: '15m', label: 'Last 15m' },
		{ value: '1h', label: 'Last 1h' },
		{ value: '6h', label: 'Last 6h' },
		{ value: '24h', label: 'Last 24h' },
		{ value: '7d', label: 'Last 7d' }
	];

	const PRIORITY_OPTIONS: Array<{ value: '' | LogPriority; label: string }> = [
		{ value: '', label: 'All priorities' },
		{ value: 'emerg', label: 'emerg' },
		{ value: 'alert', label: 'alert' },
		{ value: 'crit', label: 'crit' },
		{ value: 'err', label: 'err' },
		{ value: 'warning', label: 'warning' },
		{ value: 'notice', label: 'notice' },
		{ value: 'info', label: 'info' },
		{ value: 'debug', label: 'debug' }
	];

	const LINE_OPTIONS = [100, 200, 500] as const;

	let source = $state<LogSource>('journald');
	let selectedTarget = $state('');
	let lineCount = $state<number>(200);
	let since = $state<'' | LogSincePreset>('');
	let priority = $state<'' | LogPriority>('');

	let targets = $state<LogTarget[]>([]);
	let targetsTruncated = $state(false);
	let targetsLoading = $state(false);
	let snapshotLoading = $state(false);

	let lines = $state<LogLine[]>([]);
	let droppedCount = $state(0);
	let truncated = $state(false);
	let fetchedAt = $state<string | null>(null);

	let unavailableState = $state<{ reason: LogUnavailableReason; message: string } | null>(null);
	let errorMessage = $state<string | null>(null);
	let streamNotice = $state<string | null>(null);

	let following = $state(false);
	let streamReady = $state(false);
	let streamHandle: LogStreamHandle | null = null;

	let filterText = $state('');
	let wrapLines = $state(true);
	let pinnedToBottom = $state(true);
	let copied = $state(false);

	let viewportEl = $state<HTMLDivElement | null>(null);

	let targetsController: AbortController | null = null;
	let snapshotController: AbortController | null = null;
	let targetsSeq = 0;
	let snapshotSeq = 0;
	let copyTimer: ReturnType<typeof setTimeout> | null = null;
	let lastLoadedKey: string | null = null;
	const normalizedInitialUnit = $derived(initialUnit.trim());

	function findCapabilityForSource(src: LogSource): Capability | undefined {
		const names =
			src === 'journald' ? ['journalctl', 'systemctl', 'systemd'] : [src];
		for (const name of names) {
			const match = capabilities.find((c) => c.capability === name);
			if (match) return match;
		}
		return undefined;
	}

	const activeCapability = $derived(findCapabilityForSource(source));

	const capabilityHint = $derived.by(() => {
		const cap = activeCapability;
		if (!cap) return null;
		return {
			name: cap.capability,
			available: cap.available,
			label: cap.available ? `${cap.capability} detected` : `${cap.capability} missing`
		};
	});

	const targetRequired = $derived(source === 'docker' || source === 'podman');
	const canFetchLogs = $derived(!unavailableState && (!targetRequired || selectedTarget !== ''));

	const filteredLines = $derived.by(() => {
		const needle = filterText.trim().toLowerCase();
		if (!needle) return lines;
		return lines.filter((line) => line.text.toLowerCase().includes(needle));
	});

	function formatUnavailableReason(reason: LogUnavailableReason): string {
		switch (reason) {
			case 'not_installed':
				return 'Not installed';
			case 'not_running':
				return 'Not running';
			case 'permission_denied':
				return 'Permission denied';
			case 'unavailable':
				return 'Unavailable';
			default:
				return 'Unavailable';
		}
	}

	function defaultUnavailableMessage(src: LogSource, reason: LogUnavailableReason): string {
		const label = SOURCE_LABELS[src];
		switch (reason) {
			case 'not_installed':
				return `${label} is not installed on this server.`;
			case 'not_running':
				return `${label} is installed, but its service or daemon is not running.`;
			case 'permission_denied':
				return `The configured SSH user does not have permission to read ${label} logs.`;
			default:
				return `${label} logs are currently unavailable on this server.`;
		}
	}

	function formatTargetOption(target: LogTarget): string {
		const base = target.name || target.id;
		return target.state ? `${base} (${target.state})` : base;
	}

	function currentParams(): LogSnapshotParams {
		return {
			source,
			target: selectedTarget || undefined,
			lines: lineCount,
			since: since || undefined,
			priority: source === 'journald' && priority ? priority : undefined
		};
	}

	function abortTargets(): void {
		targetsSeq++;
		targetsController?.abort();
		targetsController = null;
	}

	function abortSnapshot(): void {
		snapshotSeq++;
		snapshotController?.abort();
		snapshotController = null;
	}

	function stopFollow(): void {
		if (streamHandle) {
			streamHandle.stop();
			streamHandle = null;
		}
		following = false;
		streamReady = false;
	}

	function formatError(err: unknown, fallback: string): string {
		if (err instanceof ApiError) {
			return err.message || fallback;
		}
		return fallback;
	}

	async function loadTargets(): Promise<void> {
		const seq = ++targetsSeq;
		targetsController?.abort();
		const controller = new AbortController();
		targetsController = controller;

		abortSnapshot();
		stopFollow();

		targetsLoading = true;
		errorMessage = null;
		streamNotice = null;
		unavailableState = null;

		const requestedSource = source;
		try {
			const res = await listLogTargets(serverId, requestedSource, undefined, {
				signal: controller.signal
			});
			if (seq !== targetsSeq) return;

			targets = res.targets ?? [];
			targetsTruncated = Boolean(res.truncated);

			if (!res.available) {
				selectedTarget = '';
				lines = [];
				droppedCount = 0;
				truncated = false;
				fetchedAt = null;
				unavailableState = {
					reason: res.unavailableReason || 'unavailable',
					message: res.message || defaultUnavailableMessage(requestedSource, res.unavailableReason)
				};
				return;
			}

			if (requestedSource === 'journald') {
				const preservedInitial =
					normalizedInitialUnit !== '' && selectedTarget === normalizedInitialUnit;
				const stillValid =
					preservedInitial ||
					(selectedTarget !== '' && targets.some((t) => t.id === selectedTarget));
				if (!stillValid) selectedTarget = '';
				await loadSnapshot();
			} else {
				const stillValid = selectedTarget !== '' && targets.some((t) => t.id === selectedTarget);
				if (!stillValid) {
					selectedTarget = targets[0]?.id ?? '';
				}
				if (selectedTarget) {
					await loadSnapshot();
				} else {
					lines = [];
					droppedCount = 0;
					truncated = false;
					fetchedAt = null;
				}
			}
		} catch (err) {
			if (seq !== targetsSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			errorMessage = formatError(err, 'Unable to load log targets.');
		} finally {
			if (seq === targetsSeq) {
				targetsLoading = false;
			}
		}
	}

	async function loadSnapshot(): Promise<void> {
		if (!canFetchLogs) return;

		const seq = ++snapshotSeq;
		snapshotController?.abort();
		const controller = new AbortController();
		snapshotController = controller;

		snapshotLoading = true;
		errorMessage = null;
		streamNotice = null;

		const params = currentParams();
		try {
			const res = await getLogSnapshot(serverId, params, undefined, {
				signal: controller.signal
			});
			if (seq !== snapshotSeq) return;

			if (!res.available) {
				lines = [];
				droppedCount = 0;
				truncated = false;
				fetchedAt = null;
				unavailableState = {
					reason: res.unavailableReason || 'unavailable',
					message: res.message || defaultUnavailableMessage(params.source, res.unavailableReason)
				};
				return;
			}

			unavailableState = null;
			lines = res.lines ?? [];
			droppedCount = 0;
			truncated = Boolean(res.truncated);
			fetchedAt = res.fetchedAt || null;
			pinnedToBottom = true;
		} catch (err) {
			if (seq !== snapshotSeq) return;
			if (err instanceof ApiError && err.code === 'aborted') return;
			if (err instanceof ApiError && err.status === 401) {
				await goto('/login?reason=expired');
				return;
			}
			errorMessage = formatError(err, 'Unable to fetch log snapshot.');
		} finally {
			if (seq === snapshotSeq) {
				snapshotLoading = false;
			}
		}
	}

	function startFollow(): void {
		if (!canFetchLogs || following) return;
		abortSnapshot();
		snapshotLoading = false;
		errorMessage = null;
		streamNotice = null;
		following = true;
		streamReady = false;
		pinnedToBottom = true;

		streamHandle = createLogStream(serverId, currentParams(), {
			onReady: () => {
				streamReady = true;
			},
			onLines: (incoming) => {
				const next = appendBoundedLines(lines, incoming, droppedCount, DEFAULT_MAX_LOG_LINES);
				lines = next.lines;
				droppedCount = next.droppedCount;
			},
			onError: (frame) => {
				errorMessage = frame.message || 'Log stream error.';
				stopFollow();
			},
			onEnd: (frame) => {
				following = false;
				streamReady = false;
				streamHandle = null;
				streamNotice = frame.reason ? `Stream ended (${frame.reason}).` : 'Stream ended.';
			},
			onClose: (info) => {
				following = false;
				streamReady = false;
				streamHandle = null;
				if (info.fallbackMessage) {
					errorMessage = info.fallbackMessage;
				}
			}
		});
	}

	function toggleFollow(): void {
		if (following) {
			stopFollow();
		} else {
			startFollow();
		}
	}

	function handleSourceChange(nextSource: LogSource): void {
		if (nextSource === source) return;
		stopFollow();
		abortTargets();
		abortSnapshot();
		source = nextSource;
		selectedTarget = '';
		targets = [];
		lines = [];
		droppedCount = 0;
		truncated = false;
		fetchedAt = null;
		if (nextSource !== 'journald') {
			priority = '';
		}
		void loadTargets();
	}

	function handleTargetChange(nextTarget: string): void {
		stopFollow();
		abortSnapshot();
		selectedTarget = nextTarget;
		lines = [];
		droppedCount = 0;
		truncated = false;
		fetchedAt = null;
		if (!targetRequired || selectedTarget !== '') {
			void loadSnapshot();
		}
	}

	function handleFilterControlChange(): void {
		stopFollow();
		if (canFetchLogs) {
			void loadSnapshot();
		}
	}

	function handleViewportScroll(): void {
		if (!viewportEl) return;
		const distanceFromBottom =
			viewportEl.scrollHeight - viewportEl.scrollTop - viewportEl.clientHeight;
		pinnedToBottom = distanceFromBottom <= 24;
	}

	function jumpToLatest(): void {
		pinnedToBottom = true;
		if (viewportEl) {
			viewportEl.scrollTop = viewportEl.scrollHeight;
		}
	}

	function formatLineForCopy(line: LogLine): string {
		const prefix = line.timestamp ? `${line.timestamp} ` : '';
		const stream = line.stream === 'stderr' ? '[stderr] ' : '';
		return `${prefix}${stream}${line.text}`;
	}

	async function copyLogs(): Promise<void> {
		if (filteredLines.length === 0) return;
		const payload = filteredLines.map(formatLineForCopy).join('\n');
		try {
			await navigator.clipboard?.writeText(payload);
			copied = true;
			if (copyTimer) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				copied = false;
				copyTimer = null;
			}, 2000);
		} catch {
			errorMessage = 'Unable to copy logs to clipboard.';
		}
	}

	function clearLines(): void {
		lines = [];
		droppedCount = 0;
		truncated = false;
		fetchedAt = null;
	}

	const journaldTargetOptions = $derived.by(() => {
		const opts = [
			{ value: '', label: 'All system logs' },
			...targets.map((target) => ({ value: target.id, label: formatTargetOption(target) }))
		];
		if (
			selectedTarget !== '' &&
			!targets.some((target) => target.id === selectedTarget)
		) {
			opts.push({ value: selectedTarget, label: selectedTarget });
		}
		return opts;
	});

	$effect(() => {
		const id = serverId;
		const unit = normalizedInitialUnit;
		const loadKey = `${id}::${unit}`;
		if (lastLoadedKey === loadKey) return;
		lastLoadedKey = loadKey;
		stopFollow();
		abortTargets();
		abortSnapshot();
		if (unit) {
			source = 'journald';
			selectedTarget = unit;
		} else {
			selectedTarget = '';
		}
		targets = [];
		lines = [];
		droppedCount = 0;
		truncated = false;
		fetchedAt = null;
		void loadTargets();
	});

	$effect(() => {
		void filteredLines.length;
		if (!pinnedToBottom || !viewportEl) return;
		const el = viewportEl;
		void tick().then(() => {
			if (pinnedToBottom && viewportEl === el) {
				el.scrollTop = el.scrollHeight;
			}
		});
	});

	onDestroy(() => {
		stopFollow();
		abortTargets();
		abortSnapshot();
		if (copyTimer) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	});
</script>

<div class="flex min-h-0 flex-1 flex-col gap-3" data-testid="log-viewer">
	<!-- Source, target, and query controls -->
	<div class="flex flex-col gap-3 rounded-lg border border-border bg-card p-3">
		<div class="flex flex-wrap items-center gap-2">
			<div class="flex items-center gap-1.5">
				<label for="log-source" class="text-xs font-medium text-muted-foreground">Source</label>
				<Select
					id="log-source"
					options={[
						{ value: 'journald', label: 'Systemd Journal' },
						{ value: 'docker', label: 'Docker' },
						{ value: 'podman', label: 'Podman' }
					]}
					value={source}
					onchange={(value) => handleSourceChange(value as LogSource)}
				/>
			</div>

			{#if capabilityHint}
				<Badge
					variant={capabilityHint.available ? 'secondary' : 'outline'}
					class="text-[11px]"
					data-testid="source-capability-badge"
				>
					{capabilityHint.label}
				</Badge>
			{/if}

			<div class="flex items-center gap-1.5">
				<label for="log-target" class="text-xs font-medium text-muted-foreground">Target</label>
				<Select
					id="log-target"
					class="min-w-[9rem] max-w-[16rem]"
					options={source === 'journald'
						? journaldTargetOptions
						: targets.length === 0
							? [{ value: '', label: 'No containers found' }]
							: targets.map((target) => ({ value: target.id, label: formatTargetOption(target) }))}
					value={selectedTarget}
					disabled={targetsLoading || Boolean(unavailableState)}
					onchange={(value) => handleTargetChange(value)}
				/>
				<Button
					variant="outline"
					size="icon-sm"
					onclick={() => void loadTargets()}
					disabled={targetsLoading}
					aria-label="Reload targets"
					title="Reload targets"
				>
					<RotateCw class="size-3.5 {targetsLoading ? 'animate-spin' : ''}" aria-hidden="true" />
				</Button>
			</div>

			{#if targetsTruncated}
				<Badge variant="outline" class="text-[11px]">Target list truncated</Badge>
			{/if}

			{#if following}
				<Badge
					variant="outline"
					class="ml-auto gap-1.5 border-border bg-background text-[11px]"
					data-testid="log-live-badge"
				>
					<span
						class="inline-block size-2 rounded-full {streamReady ? 'bg-emerald-500' : 'bg-amber-500'}"
						aria-hidden="true"
					></span>
					<span>{streamReady ? 'Live' : 'Connecting…'}</span>
				</Badge>
			{/if}
		</div>

		<div class="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5">
			<div class="flex flex-wrap items-center gap-2">
				<div class="flex items-center gap-1.5">
					<label for="log-lines" class="text-xs font-medium text-muted-foreground">Lines</label>
					<Select
						id="log-lines"
						options={LINE_OPTIONS.map((count) => ({ value: String(count), label: String(count) }))}
						value={String(lineCount)}
						onchange={(value) => {
							lineCount = Number(value);
							handleFilterControlChange();
						}}
					/>
				</div>

				<div class="flex items-center gap-1.5">
					<label for="log-since" class="text-xs font-medium text-muted-foreground">Since</label>
					<Select
						id="log-since"
						options={SINCE_OPTIONS.map((opt) => ({ value: opt.value, label: opt.label }))}
						value={since}
						onchange={(value) => {
							since = value as '' | LogSincePreset;
							handleFilterControlChange();
						}}
					/>
				</div>

				{#if source === 'journald'}
					<div class="flex items-center gap-1.5">
						<label for="log-priority" class="text-xs font-medium text-muted-foreground">
							Priority
						</label>
						<Select
							id="log-priority"
							options={PRIORITY_OPTIONS.map((opt) => ({ value: opt.value, label: opt.label }))}
							value={priority}
							onchange={(value) => {
								priority = value as '' | LogPriority;
								handleFilterControlChange();
							}}
						/>
					</div>
				{/if}
			</div>

			<div class="flex shrink-0 items-center gap-2">
				<Button
					variant="outline"
					size="sm"
					onclick={() => void loadSnapshot()}
					disabled={!canFetchLogs || following || snapshotLoading || targetsLoading}
				>
					<RefreshCw class="size-3.5 {snapshotLoading ? 'animate-spin' : ''}" aria-hidden="true" />
					<span>Refresh</span>
				</Button>

				<Button
					variant={following ? 'destructive' : 'default'}
					size="sm"
					onclick={toggleFollow}
					disabled={!following && (!canFetchLogs || targetsLoading)}
				>
					{#if following}
						<Square class="size-3.5" aria-hidden="true" />
						<span>Stop</span>
					{:else}
						<Play class="size-3.5" aria-hidden="true" />
						<span>Follow</span>
					{/if}
				</Button>
			</div>
		</div>
	</div>

	{#if errorMessage}
		<div
			role="alert"
			class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
		>
			<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
			<span>{errorMessage}</span>
		</div>
	{/if}

	{#if streamNotice}
		<div
			role="status"
			class="rounded-md border bg-muted/30 px-3 py-2 text-xs text-muted-foreground"
		>
			{streamNotice}
		</div>
	{/if}

	{#if unavailableState}
		<div
			role="status"
			data-testid="log-source-unavailable"
			class="flex flex-col items-start gap-2 rounded-md border bg-muted/20 p-6 text-sm"
		>
			<div class="flex items-center gap-2">
				<span class="font-medium text-foreground">{SOURCE_LABELS[source]} unavailable</span>
				<Badge variant="outline" class="text-[11px]">
					{formatUnavailableReason(unavailableState.reason)}
				</Badge>
			</div>
			<p class="text-xs text-muted-foreground">{unavailableState.message}</p>
		</div>
	{:else if targetRequired && !targetsLoading && targets.length === 0}
		<div
			role="status"
			data-testid="log-no-targets"
			class="rounded-md border bg-muted/20 p-6 text-center text-xs text-muted-foreground"
		>
			No containers found for {SOURCE_LABELS[source]}. Start a container or reload targets.
		</div>
	{:else}
		<!-- Viewport filter & output utilities -->
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="relative min-w-[14rem] flex-1 max-w-sm">
				<Search
					class="pointer-events-none absolute left-2.5 top-2 size-3.5 text-muted-foreground"
					aria-hidden="true"
				/>
				<input
					type="search"
					aria-label="Filter logs"
					placeholder="Filter displayed lines…"
					bind:value={filterText}
					class="h-8 w-full rounded-md border border-input bg-background pl-8 pr-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				/>
			</div>

			<div class="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
				<span class="tabular-nums" data-testid="log-line-count">
					{#if filterText.trim()}
						{filteredLines.length} / {lines.length} lines
					{:else}
						{lines.length} lines
					{/if}
				</span>

				{#if truncated}
					<Badge variant="outline" class="text-[11px]" title="Snapshot capped by server limit">
						Truncated
					</Badge>
				{/if}

				{#if droppedCount > 0}
					<Badge
						variant="outline"
						class="tabular-nums text-[11px]"
						data-testid="log-dropped-count"
					>
						{droppedCount} older lines trimmed
					</Badge>
				{/if}

				<Button
					variant={wrapLines ? 'secondary' : 'outline'}
					size="xs"
					aria-pressed={wrapLines}
					onclick={() => (wrapLines = !wrapLines)}
				>
					<WrapText class="size-3" aria-hidden="true" />
					<span>Wrap lines</span>
				</Button>

				<Button
					variant="outline"
					size="xs"
					onclick={() => void copyLogs()}
					disabled={filteredLines.length === 0}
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
					variant="outline"
					size="xs"
					onclick={clearLines}
					disabled={lines.length === 0}
				>
					<Trash2 class="size-3" aria-hidden="true" />
					<span>Clear</span>
				</Button>
			</div>
		</div>

		<!-- Log output viewport -->
		<div class="relative">
			<div
				bind:this={viewportEl}
				onscroll={handleViewportScroll}
				data-testid="log-viewport"
				class="h-[calc(100svh-18.5rem)] min-h-[420px] overflow-y-auto rounded-lg border border-border bg-surface-code py-2 font-mono text-xs tabular-nums {wrapLines
					? 'overflow-x-hidden'
					: 'overflow-x-auto'}"
			>
				{#if snapshotLoading && lines.length === 0}
					<div class="flex h-full items-center justify-center text-xs text-muted-foreground">
						Loading logs…
					</div>
				{:else if lines.length === 0}
					<div class="flex h-full items-center justify-center text-xs text-muted-foreground">
						No log lines returned for the selected filters.
					</div>
				{:else if filteredLines.length === 0}
					<div class="flex h-full items-center justify-center text-xs text-muted-foreground">
						No lines match "{filterText}".
					</div>
				{:else}
					<div class="min-w-full">
						{#each filteredLines as line, idx (idx)}
							<div
								data-testid="log-line"
								class="flex items-baseline gap-2 px-3 py-0.5 leading-5 hover:bg-muted/50"
							>
								{#if line.timestamp}
									<span class="shrink-0 select-none text-muted-foreground">{line.timestamp}</span>
								{/if}
								{#if line.stream === 'stderr'}
									<span
										class="shrink-0 rounded bg-destructive/10 px-1 text-[10px] font-medium text-destructive"
									>
										stderr
									</span>
								{/if}
								<span class={wrapLines ? 'min-w-0 whitespace-pre-wrap break-words [overflow-wrap:anywhere]' : 'whitespace-pre'}>
									{line.text}
								</span>
							</div>
						{/each}
					</div>
				{/if}
			</div>

			{#if !pinnedToBottom && filteredLines.length > 0}
				<div class="pointer-events-none absolute right-4 bottom-3">
					<Button
						variant="secondary"
						size="xs"
						class="pointer-events-auto border shadow-sm"
						onclick={jumpToLatest}
					>
						<ArrowDown class="size-3" aria-hidden="true" />
						<span>Jump to latest</span>
					</Button>
				</div>
			{/if}
		</div>

		{#if fetchedAt}
			<div class="text-right text-[11px] tabular-nums text-muted-foreground">
				Snapshot fetched {new Date(fetchedAt).toLocaleString()}
			</div>
		{/if}
	{/if}
</div>
