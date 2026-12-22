<script lang="ts">
	import { BellOff } from '@lucide/svelte';
	import type { AlertSnooze } from '$lib/api/snooze';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';

	interface Props {
		snoozes: AlertSnooze[];
		canManage?: boolean;
		busyId?: number | null;
		onUnsnooze: (id: number) => void;
		onOpenSnooze?: () => void;
	}

	let { snoozes, canManage = false, busyId = null, onUnsnooze, onOpenSnooze }: Props = $props();
</script>

<section
	class="rounded-lg border border-border bg-card p-4"
	data-testid="active-snoozes-panel"
	aria-label="Active alert snoozes"
>
	<div class="mb-3 flex items-center justify-between gap-2">
		<div class="flex items-center gap-2">
			<BellOff class="size-4 text-muted-foreground" aria-hidden="true" />
			<h2 class="text-sm font-semibold text-foreground">Active Snoozes</h2>
			<Badge variant="outline" class="px-1.5 py-0 text-[11px]">{snoozes.length}</Badge>
		</div>
		{#if canManage && onOpenSnooze}
			<Button type="button" variant="outline" size="sm" data-testid="alerts-open-snooze-btn" onclick={onOpenSnooze}>
				Snooze
			</Button>
		{/if}
	</div>

	{#if snoozes.length === 0}
		<p class="text-xs text-muted-foreground" data-testid="active-snoozes-empty">
			No active alert snoozes.
		</p>
	{:else}
		<div class="divide-y divide-border">
			{#each snoozes as snooze (snooze.id)}
				<div
					class="flex flex-wrap items-center justify-between gap-2 py-2"
					data-testid={`active-snooze-row-${snooze.id}`}
				>
					<div class="min-w-0 space-y-0.5">
						<div class="flex flex-wrap items-center gap-2">
							<span class="truncate text-sm font-medium text-foreground">
								{snooze.targetName || `#${snooze.targetId}`}
							</span>
							<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase">
								{snooze.scopeType}
							</Badge>
							<span class="text-xs text-muted-foreground">
								{snooze.expiresAt ? `Until ${new Date(snooze.expiresAt).toLocaleString()}` : 'Until cleared'}
							</span>
						</div>
						{#if snooze.reason}
							<p class="truncate text-xs text-muted-foreground">{snooze.reason}</p>
						{/if}
					</div>
					{#if canManage}
						<Button
							type="button"
							variant="outline"
							size="sm"
							disabled={busyId === snooze.id}
							data-testid={`active-snooze-unsnooze-${snooze.id}`}
							onclick={() => onUnsnooze(snooze.id)}
						>
							Unsnooze
						</Button>
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</section>
