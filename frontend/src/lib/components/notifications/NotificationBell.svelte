<script lang="ts">
	import { goto } from '$app/navigation';
	import {
		AlertCircle,
		AlertTriangle,
		Bell,
		CheckCircle2,
		Info,
		Volume2,
		VolumeX
	} from '@lucide/svelte';
	import type { InAppNotification } from '$lib/api/notifications';
	import {
		isSafeInternalLink,
		notificationsStore,
		type NotificationsStore
	} from '$lib/stores/notifications.svelte';

	interface Props {
		compact?: boolean;
		align?: 'right' | 'left';
		popoverClass?: string;
		store?: NotificationsStore;
	}

	let {
		compact = false,
		align = 'right',
		popoverClass = 'z-40',
		store = notificationsStore
	}: Props = $props();

	let open = $state(false);
	let rootEl: HTMLDivElement | null = $state(null);
	const popoverId = 'suar-notifications-popover';

	const unreadBadgeText = $derived(
		store.unreadCount > 99 ? '99+' : String(store.unreadCount)
	);

	const unreadBadgeClass = $derived.by(() => {
		if (store.highestUnreadSeverity === 'critical') {
			return 'bg-destructive text-destructive-foreground';
		}
		if (store.highestUnreadSeverity === 'warning') {
			return 'bg-amber-500 text-amber-950';
		}
		return 'bg-muted-foreground text-background';
	});

	const desktopDisabled = $derived(
		store.desktopPermission === 'insecure' ||
			store.desktopPermission === 'unsupported' ||
			store.desktopPermission === 'denied'
	);

	const desktopStatusText = $derived.by(() => {
		switch (store.desktopPermission) {
			case 'insecure':
				return 'Requires HTTPS or localhost';
			case 'unsupported':
				return 'Not supported in this browser';
			case 'denied':
				return 'Blocked in browser site settings';
			case 'default':
				return 'Show OS alerts when tab is hidden';
			case 'granted':
				return 'Active for critical & firing alerts';
		}
	});

	const bellAriaLabel = $derived(
		store.unreadCount > 0
			? `Notifications (${store.unreadCount} unread)`
			: 'Notifications'
	);

	function formatRelativeTime(iso: string): string {
		const ts = Date.parse(iso);
		if (!Number.isFinite(ts)) return '';
		const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
		if (diffSec < 60) return `${diffSec}s ago`;
		const diffMin = Math.floor(diffSec / 60);
		if (diffMin < 60) return `${diffMin}m ago`;
		const diffHr = Math.floor(diffMin / 60);
		if (diffHr < 24) return `${diffHr}h ago`;
		const diffDay = Math.floor(diffHr / 24);
		return `${diffDay}d ago`;
	}

	function toggleOpen() {
		open = !open;
	}

	function close() {
		open = false;
	}

	async function handleItemClick(item: InAppNotification) {
		close();
		if (item.id > store.lastReadId) {
			void store.markReadUpTo(item.id);
		}
		if (isSafeInternalLink(item.linkPath)) {
			await goto(item.linkPath);
		}
	}

	function handleMarkAllRead() {
		void store.markAllRead();
	}

	function handleToggleDesktop() {
		if (desktopDisabled) return;
		void store.setDesktopEnabled(!store.desktopEnabled);
	}

	function handleToggleSound() {
		if (!store.sound.supported) return;
		void store.setSoundEnabled(!store.sound.enabled);
	}

	function handleArmSound() {
		void store.armSound();
	}

	function handleTestSound() {
		store.testSound();
	}

	$effect(() => {
		if (!open || typeof window === 'undefined') return;

		const onPointerDown = (event: PointerEvent) => {
			if (rootEl && event.target instanceof Node && !rootEl.contains(event.target)) {
				open = false;
			}
		};
		const onKeyDown = (event: KeyboardEvent) => {
			if (event.key === 'Escape') {
				open = false;
			}
		};

		window.addEventListener('pointerdown', onPointerDown, true);
		window.addEventListener('keydown', onKeyDown);
		return () => {
			window.removeEventListener('pointerdown', onPointerDown, true);
			window.removeEventListener('keydown', onKeyDown);
		};
	});
</script>

<div class="relative" bind:this={rootEl} data-testid="notification-bell-root">
	<button
		type="button"
		class="relative inline-flex h-8 w-8 items-center justify-center rounded-md border border-transparent text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring {compact
			? 'border-input bg-background'
			: ''}"
		aria-label={bellAriaLabel}
		aria-expanded={open}
		aria-controls={popoverId}
		data-testid="notification-bell-trigger"
		onclick={toggleOpen}
	>
		<Bell class="size-4" aria-hidden="true" />
		{#if store.unreadCount > 0}
			<span
				class="pointer-events-none absolute -top-1 -right-1 inline-flex min-w-[1.125rem] items-center justify-center rounded-full px-1 text-[10px] leading-4 font-semibold font-mono tabular-nums {unreadBadgeClass}"
				data-testid="notification-unread-badge"
			>
				{unreadBadgeText}
			</span>
		{/if}
		{#if store.reconnecting}
			<span
				class="pointer-events-none absolute right-0.5 bottom-0.5 size-2 rounded-full bg-amber-500 ring-2 ring-background"
				title="Live feed reconnecting"
				data-testid="notification-reconnecting-dot"
			></span>
		{/if}
	</button>

	{#if open}
		<div
			id={popoverId}
			role="region"
			aria-label="Notifications"
			data-testid="notification-popover"
			class="absolute {align === 'left'
				? 'left-0'
				: 'right-0'} mt-2 w-[360px] max-w-[calc(100vw-1.5rem)] overflow-hidden rounded-lg border border-border bg-popover text-popover-foreground shadow-lg {popoverClass}"
		>
			<!-- Header -->
			<div class="flex items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
				<div class="flex items-center gap-2">
					<h2 class="text-sm font-semibold text-foreground">Notifications</h2>
					{#if store.unreadCount > 0}
						<span
							class="inline-flex items-center rounded-full px-1.5 py-0.5 text-[11px] font-medium font-mono tabular-nums {unreadBadgeClass}"
							data-testid="notification-header-unread"
						>
							{unreadBadgeText}
						</span>
					{/if}
				</div>
				{#if store.unreadCount > 0}
					<button
						type="button"
						class="rounded px-2 py-1 text-xs font-medium text-primary transition-colors hover:bg-accent disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
						disabled={store.markingRead}
						data-testid="notification-mark-all-read"
						onclick={handleMarkAllRead}
					>
						Mark all read
					</button>
				{/if}
			</div>

			{#if store.markReadError}
				<div
					role="alert"
					data-testid="notification-mark-read-error"
					class="border-b border-destructive/30 bg-destructive/10 px-3.5 py-2 text-xs text-destructive"
				>
					{store.markReadError}
				</div>
			{/if}

			<!-- Scrollable Feed -->
			<div class="max-h-[340px] overflow-y-auto divide-y divide-border" data-testid="notification-feed">
				{#if store.items.length === 0}
					<div class="px-4 py-8 text-center" data-testid="notification-empty-state">
						<p class="text-xs text-muted-foreground">All quiet — no recent alerts.</p>
						<a
							href="/alerts"
							class="mt-2 inline-block text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
							onclick={close}
						>
							View alert history
						</a>
					</div>
				{:else}
					{#each store.items as item (item.id)}
						{@const isUnread = item.id > store.lastReadId}
						<button
							type="button"
							data-testid="notification-item"
							data-unread={isUnread ? 'true' : 'false'}
							onclick={() => void handleItemClick(item)}
							class="flex w-full items-start gap-2.5 px-3.5 py-2.5 text-left transition-colors hover:bg-accent/60 focus-visible:bg-accent/60 focus-visible:outline-none {isUnread
								? 'bg-accent/40 border-l-2 border-l-primary'
								: 'border-l-2 border-l-transparent'}"
						>
							<span class="mt-0.5 shrink-0" aria-hidden="true">
								{#if item.severity === 'critical'}
									<AlertCircle class="size-4 text-destructive" />
								{:else if item.severity === 'warning'}
									<AlertTriangle class="size-4 text-amber-500" />
								{:else if item.severity === 'resolved'}
									<CheckCircle2 class="size-4 text-emerald-500" />
								{:else}
									<Info class="size-4 text-muted-foreground" />
								{/if}
							</span>
							<span class="min-w-0 flex-1">
								<span class="flex items-baseline justify-between gap-2">
									<span class="truncate text-xs font-medium text-foreground">{item.title}</span>
									<span class="shrink-0 text-[11px] font-mono tabular-nums text-muted-foreground">
										{formatRelativeTime(item.createdAt)}
									</span>
								</span>
								{#if item.body}
									<span class="mt-0.5 block truncate text-xs text-muted-foreground">
										{item.body}
									</span>
								{/if}
							</span>
						</button>
					{/each}
				{/if}
			</div>

			<!-- Footer: Delivery Controls -->
			<div class="space-y-2.5 border-t border-border bg-muted/30 px-3.5 py-2.5 text-xs">
				<!-- Desktop Notifications -->
				<div class="flex items-start justify-between gap-2">
					<div class="min-w-0">
						<div class="font-medium text-foreground">Desktop notifications</div>
						<div class="text-[11px] text-muted-foreground" data-testid="desktop-notif-status">
							{desktopStatusText}
						</div>
					</div>
					<button
						type="button"
						role="switch"
						aria-label="Toggle desktop notifications"
						aria-checked={store.desktopEnabled}
						disabled={desktopDisabled}
						data-testid="desktop-notif-toggle"
						onclick={handleToggleDesktop}
						class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 {store.desktopEnabled
							? 'bg-primary'
							: 'bg-input'}"
					>
						<span
							class="pointer-events-none block size-4 rounded-full bg-background shadow-xs transition-transform {store.desktopEnabled
								? 'translate-x-4'
								: 'translate-x-0.5'}"
						></span>
					</button>
				</div>

				<!-- Alert Sound -->
				<div class="flex items-start justify-between gap-2">
					<div class="min-w-0">
						<div class="flex items-center gap-1.5 font-medium text-foreground">
							{#if store.sound.enabled}
								<Volume2 class="size-3.5 text-foreground" aria-hidden="true" />
							{:else}
								<VolumeX class="size-3.5 text-muted-foreground" aria-hidden="true" />
							{/if}
							<span>Alert sound</span>
						</div>
						<div class="mt-0.5 flex flex-wrap items-center gap-1.5" data-testid="sound-notif-status">
							{#if !store.sound.supported}
								<span class="text-[11px] text-muted-foreground">Not supported in this browser</span>
							{:else if !store.sound.enabled}
								<span class="text-[11px] text-muted-foreground">
									Soft chime for firing &amp; critical alerts
								</span>
							{:else if store.sound.needsArming}
								<button
									type="button"
									data-testid="sound-arm-badge"
									onclick={handleArmSound}
									class="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-800 hover:bg-amber-500/25 dark:text-amber-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
								>
									Click anywhere to arm
								</button>
							{:else}
								<span class="text-[11px] text-muted-foreground">Armed</span>
								<button
									type="button"
									data-testid="sound-test-button"
									onclick={handleTestSound}
									class="rounded border border-input bg-background px-1.5 py-0.5 text-[11px] font-medium text-foreground hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
								>
									Test
								</button>
							{/if}
						</div>
					</div>
					<button
						type="button"
						role="switch"
						aria-label="Toggle alert sound"
						aria-checked={store.sound.enabled}
						disabled={!store.sound.supported}
						data-testid="sound-notif-toggle"
						onclick={handleToggleSound}
						class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full border border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 {store.sound.enabled
							? 'bg-primary'
							: 'bg-input'}"
					>
						<span
							class="pointer-events-none block size-4 rounded-full bg-background shadow-xs transition-transform {store.sound.enabled
								? 'translate-x-4'
								: 'translate-x-0.5'}"
						></span>
					</button>
				</div>
			</div>
		</div>
	{/if}
</div>
