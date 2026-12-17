<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Check, Copy, X } from '@lucide/svelte';
	import { formatAuditAction, formatAuditMetadataEntries } from '$lib/audit/format';
	import type { AuditEventRecord } from '$lib/audit/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAbsoluteTime, formatUtcTime } from '$lib/fleet/format';

	let {
		event,
		onClose
	}: {
		event: AuditEventRecord;
		onClose: () => void;
	} = $props();

	const formattedTimestamp = $derived(formatAbsoluteTime(event.createdAt) ?? event.createdAt);
	const formattedMetadata = $derived(
		event.metadata !== null ? JSON.stringify(event.metadata, null, 2) : null
	);
	const metadataEntries = $derived(formatAuditMetadataEntries(event.metadata));

	let showRawJson = $state(false);
	let copied = $state(false);
	let lastEventId: number | null = null;
	let copyResetTimer: ReturnType<typeof setTimeout> | null = null;

	$effect(() => {
		const id = event.id;
		if (lastEventId !== id) {
			lastEventId = id;
			showRawJson = false;
			copied = false;
			if (copyResetTimer) {
				clearTimeout(copyResetTimer);
				copyResetTimer = null;
			}
		}
	});

	async function copyMetadataJson(): Promise<void> {
		if (
			formattedMetadata === null ||
			typeof navigator === 'undefined' ||
			!navigator.clipboard?.writeText
		) {
			return;
		}
		try {
			await navigator.clipboard.writeText(formattedMetadata);
			copied = true;
			if (copyResetTimer) clearTimeout(copyResetTimer);
			copyResetTimer = setTimeout(() => {
				copied = false;
				copyResetTimer = null;
			}, 2000);
		} catch {
			copied = false;
		}
	}

	onDestroy(() => {
		if (copyResetTimer) {
			clearTimeout(copyResetTimer);
		}
	});

	function outcomeVariant(outcome: string): 'secondary' | 'destructive' | 'outline' {
		const normalized = outcome.toLowerCase();
		if (normalized === 'success' || normalized === 'ok' || normalized === 'allowed') {
			return 'secondary';
		}
		if (
			normalized === 'failure' ||
			normalized === 'failed' ||
			normalized === 'denied' ||
			normalized === 'error'
		) {
			return 'destructive';
		}
		return 'outline';
	}
</script>

<aside
	data-testid="audit-detail-panel"
	aria-label="Audit event details"
	class="rounded-lg border border-border bg-card xl:col-span-4"
>
	<div class="flex items-start justify-between gap-3 border-b border-border px-4 py-3">
		<div class="min-w-0 space-y-1">
			<div class="flex flex-wrap items-center gap-2">
				<h2 class="truncate text-sm font-semibold text-foreground">{formatAuditAction(event.action)}</h2>
				<Badge variant={outcomeVariant(event.outcome)} class="text-[11px]">
					{event.outcome}
				</Badge>
			</div>
			<p class="text-xs tabular-nums text-muted-foreground">Event #{event.id}</p>
		</div>
		<Button
			type="button"
			variant="ghost"
			size="icon-sm"
			onclick={onClose}
			aria-label="Close detail panel"
		>
			<X class="size-4" aria-hidden="true" />
		</Button>
	</div>

	<div class="space-y-4 px-4 py-4">
		<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2.5 text-xs">
			<dt class="text-muted-foreground">Action code</dt>
			<dd class="font-mono text-foreground">{event.action}</dd>
			<dt class="text-muted-foreground">Timestamp</dt>
			<dd class="font-mono tabular-nums text-foreground" title={formatUtcTime(event.createdAt) ?? undefined}>
				{formattedTimestamp}
			</dd>

			<dt class="text-muted-foreground">Actor</dt>
			<dd class="flex flex-wrap items-center gap-1.5 text-foreground">
				<span class="font-mono">{event.username ?? 'System'}</span>
				{#if event.userRole}
					<Badge variant="outline" class="text-[10px] capitalize">{event.userRole}</Badge>
				{/if}
			</dd>

			<dt class="text-muted-foreground">Resource</dt>
			<dd class="font-mono text-foreground">
				{event.resourceType}{event.resourceId !== null ? ` #${event.resourceId}` : ''}
			</dd>

			<dt class="text-muted-foreground">Outcome</dt>
			<dd class="text-foreground">{event.outcome}</dd>

			<dt class="text-muted-foreground">Source</dt>
			<dd class="text-foreground">
				{#if event.source === 'mcp'}
					<Badge
						variant="secondary"
						class="bg-sky-500/15 text-[10px] font-semibold uppercase tracking-wide text-sky-700 dark:text-sky-300"
					>
						MCP
					</Badge>
				{:else}
					<span class="capitalize">{event.source ?? 'web'}</span>
				{/if}
			</dd>

			<dt class="text-muted-foreground">Correlation ID</dt>
			<dd class="font-mono break-all text-foreground">{event.correlationId || '—'}</dd>
		</dl>

		<div class="space-y-2 border-t border-border pt-3">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
					Metadata
				</h3>
				{#if formattedMetadata !== null}
					<div class="flex items-center gap-1.5">
						{#if metadataEntries.length > 0}
							<Button
								type="button"
								variant={showRawJson ? 'secondary' : 'outline'}
								size="xs"
								data-testid="audit-metadata-toggle"
								aria-pressed={showRawJson}
								onclick={() => {
									showRawJson = !showRawJson;
								}}
							>
								Raw JSON
							</Button>
						{/if}
						<Button
							type="button"
							variant="outline"
							size="xs"
							data-testid="audit-metadata-copy"
							onclick={copyMetadataJson}
						>
							{#if copied}
								<Check class="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
								<span>Copied</span>
							{:else}
								<Copy class="size-3" aria-hidden="true" />
								<span>Copy JSON</span>
							{/if}
						</Button>
					</div>
				{/if}
			</div>
			{#if formattedMetadata !== null}
				{#if showRawJson}
					<pre
						class="max-h-80 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs text-foreground"
					>{formattedMetadata}</pre>
				{:else if metadataEntries.length > 0}
					<dl
						data-testid="audit-metadata-formatted"
						class="divide-y divide-border rounded-md border border-border bg-muted/20 text-xs"
					>
						{#each metadataEntries as entry (entry.key)}
							<div class="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-3 gap-y-1 px-3 py-2">
								<dt class="font-medium text-muted-foreground">{entry.label}</dt>
								<dd class="font-mono break-all text-foreground tabular-nums">{entry.value}</dd>
							</div>
						{/each}
					</dl>
				{:else}
					<p class="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
						No metadata recorded.
					</p>
				{/if}
			{:else}
				<p class="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
					No metadata recorded.
				</p>
			{/if}
		</div>
	</div>
</aside>
