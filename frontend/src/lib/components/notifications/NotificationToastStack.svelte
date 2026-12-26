<script lang="ts">
	import { goto } from '$app/navigation';
	import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from '@lucide/svelte';
	import type { InAppNotification } from '$lib/api/notifications';
	import {
		isSafeInternalLink,
		notificationsStore,
		type NotificationsStore
	} from '$lib/stores/notifications.svelte';

	interface Props {
		compact?: boolean;
		store?: NotificationsStore;
	}

	let { compact = false, store = notificationsStore }: Props = $props();

	const visibleToasts = $derived(store.toasts.slice(0, compact ? 1 : 3));

	function isAlertRole(n: InAppNotification): boolean {
		return n.kind === 'alert.firing' || n.severity === 'critical';
	}

	function accentBorderClass(n: InAppNotification): string {
		if (n.severity === 'critical') return 'border-l-destructive';
		if (n.severity === 'warning') return 'border-l-amber-500';
		if (n.severity === 'resolved') return 'border-l-emerald-500';
		return 'border-l-border';
	}

	async function handleOpen(n: InAppNotification) {
		store.dismissToast(n.id);
		if (n.id > store.lastReadId) {
			void store.markReadUpTo(n.id);
		}
		if (isSafeInternalLink(n.linkPath)) {
			await goto(n.linkPath);
		}
	}
</script>

{#if visibleToasts.length > 0}
	<div
		class="pointer-events-none fixed right-4 bottom-4 flex w-[340px] max-w-[calc(100vw-2rem)] flex-col gap-2 {compact
			? 'z-50'
			: 'z-40'}"
		data-testid="notification-toast-stack"
		data-compact={compact ? 'true' : 'false'}
	>
		{#each visibleToasts as entry (entry.notification.id)}
			{@const n = entry.notification}
			<div
				role={isAlertRole(n) ? 'alert' : 'status'}
				aria-live={isAlertRole(n) ? 'assertive' : 'polite'}
				data-testid="notification-toast"
				onmouseenter={() => store.pauseToast(n.id)}
				onmouseleave={() => store.resumeToast(n.id)}
				onfocusin={() => store.pauseToast(n.id)}
				onfocusout={() => store.resumeToast(n.id)}
				class="pointer-events-auto flex items-start gap-2.5 rounded-lg border border-border border-l-4 bg-popover p-3 text-popover-foreground shadow-lg {accentBorderClass(
					n
				)}"
			>
				<span class="mt-0.5 shrink-0" aria-hidden="true">
					{#if n.severity === 'critical'}
						<AlertCircle class="size-4 text-destructive" />
					{:else if n.severity === 'warning'}
						<AlertTriangle class="size-4 text-amber-500" />
					{:else if n.severity === 'resolved'}
						<CheckCircle2 class="size-4 text-emerald-500" />
					{:else}
						<Info class="size-4 text-muted-foreground" />
					{/if}
				</span>

				<button
					type="button"
					class="min-w-0 flex-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-xs"
					data-testid="notification-toast-open"
					onclick={() => void handleOpen(n)}
				>
					<span class="block truncate text-xs font-semibold text-foreground">{n.title}</span>
					{#if n.body}
						<span class="mt-0.5 block line-clamp-2 text-xs text-muted-foreground">{n.body}</span>
					{/if}
				</button>

				<button
					type="button"
					aria-label="Dismiss notification"
					data-testid="notification-toast-dismiss"
					onclick={() => store.dismissToast(n.id)}
					class="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				>
					<X class="size-3.5" aria-hidden="true" />
				</button>
			</div>
		{/each}
	</div>
{/if}
