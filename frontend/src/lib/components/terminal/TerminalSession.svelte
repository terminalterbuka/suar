<script lang="ts">
	import { RotateCw, Unplug } from '@lucide/svelte';
	import type { TerminalStatus } from '$lib/terminal/client';
	import type { TerminalConnectionStatus } from '$lib/terminal/workspace';
	import TerminalView from '$lib/terminal/TerminalView.svelte';

	interface Props {
		serverId: number;
		serverName?: string;
		active?: boolean;
		autoConnect?: boolean;
		showHeader?: boolean;
		onStatusChange?: (status: TerminalConnectionStatus, detail?: string) => void;
	}

	let {
		serverId,
		serverName,
		active = true,
		autoConnect = true,
		showHeader = false,
		onStatusChange
	}: Props = $props();

	let status = $state<TerminalConnectionStatus>('connecting');
	let focusNonce = $state(0);
	let mountKey = $state(0);
	let connected = $state(true);

	function mapStatus(next: TerminalStatus): TerminalConnectionStatus {
		if (next === 'open') return 'connected';
		if (next === 'connecting') return 'connecting';
		return 'disconnected';
	}

	function handleStatus(next: TerminalStatus) {
		const mapped = mapStatus(next);
		status = mapped;
		onStatusChange?.(mapped);
	}

	export function focus() {
		focusNonce += 1;
	}

	export function fit() {
		// Re-trigger active layout sync on next frame when visible.
		if (active && typeof window !== 'undefined') {
			window.dispatchEvent(new Event('resize'));
		}
	}

	export function reconnect() {
		connected = true;
		mountKey += 1;
		status = 'connecting';
		onStatusChange?.('connecting');
	}

	export function disconnect() {
		connected = false;
		status = 'disconnected';
		onStatusChange?.('disconnected');
	}
</script>

<div
	class="flex h-full min-h-0 w-full flex-col overflow-hidden rounded-lg border border-border bg-card"
	data-testid="terminal-session"
	data-server-id={serverId}
	data-status={status}
	data-active={active ? 'true' : 'false'}
>
	{#if showHeader}
		<div class="flex items-center justify-between gap-2 border-b border-border px-3 py-1.5 text-xs">
			<div class="flex min-w-0 items-center gap-2">
				<span
					class="size-2 shrink-0 rounded-full {status === 'connected'
						? 'bg-emerald-500'
						: status === 'connecting'
							? 'bg-amber-500'
							: status === 'error'
								? 'bg-destructive'
								: 'bg-muted-foreground/50'}"
					aria-hidden="true"
				></span>
				<span class="truncate font-medium text-foreground">
					{serverName ?? `Server #${serverId}`}
				</span>
				<span class="text-muted-foreground capitalize">{status}</span>
			</div>
			<div class="flex items-center gap-1">
				<button
					type="button"
					class="inline-flex h-6 items-center gap-1 rounded px-2 text-xs text-muted-foreground hover:bg-muted hover:text-foreground"
					data-testid="terminal-session-reconnect"
					onclick={reconnect}
				>
					<RotateCw class="size-3" aria-hidden="true" />
					<span>Reconnect</span>
				</button>
				{#if connected && (status === 'connected' || status === 'connecting')}
					<button
						type="button"
						class="inline-flex h-6 items-center gap-1 rounded px-2 text-xs text-muted-foreground hover:bg-muted hover:text-foreground"
						data-testid="terminal-session-disconnect"
						onclick={disconnect}
					>
						<Unplug class="size-3" aria-hidden="true" />
						<span>Disconnect</span>
					</button>
				{/if}
			</div>
		</div>
	{/if}

	<div class="min-h-0 flex-1">
		{#if connected}
			{#key mountKey}
				<TerminalView
					{serverId}
					autostart={autoConnect}
					{active}
					{focusNonce}
					onStatusChange={handleStatus}
				/>
			{/key}
		{:else}
			<div
				class="flex h-full items-center justify-center p-6 text-xs text-muted-foreground"
				data-testid="terminal-session-disconnected"
			>
				Session disconnected.
			</div>
		{/if}
	</div>
</div>
