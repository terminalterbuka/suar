<script lang="ts">
	import { X } from '@lucide/svelte';
	import { formatAuditAction } from '$lib/audit/format';
	import type { AuditEventRecord } from '$lib/audit/types';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAbsoluteTime } from '$lib/fleet/format';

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
			<dd class="font-mono tabular-nums text-foreground">{formattedTimestamp}</dd>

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

			<dt class="text-muted-foreground">Correlation ID</dt>
			<dd class="font-mono break-all text-foreground">{event.correlationId || '—'}</dd>
		</dl>

		<div class="space-y-1.5 border-t border-border pt-3">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
				Metadata
			</h3>
			{#if formattedMetadata !== null}
				<pre
					class="max-h-80 overflow-auto rounded-md border border-border bg-surface-code p-3 font-mono text-xs text-foreground"
				>{formattedMetadata}</pre>
			{:else}
				<p class="rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
					No metadata recorded.
				</p>
			{/if}
		</div>
	</div>
</aside>
