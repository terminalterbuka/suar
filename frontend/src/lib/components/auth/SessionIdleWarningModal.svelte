<script lang="ts">
	import { onMount } from 'svelte';
	import { Clock, Loader2, LogOut } from '@lucide/svelte';
	import { keepaliveSession } from '$lib/auth/sessions';
	import { Button } from '$lib/components/ui/button';

	let {
		idleTimeoutSeconds,
		initialLastActivityAt,
		sessionExpiresAt,
		activityVersion = 0,
		onSignOut,
		onExpired
	}: {
		idleTimeoutSeconds: number;
		initialLastActivityAt?: string;
		sessionExpiresAt?: string;
		activityVersion?: number;
		onSignOut: () => Promise<void> | void;
		onExpired: () => void;
	} = $props();

	const mountTimeMs = Date.now();
	let localServerOverrideMs = $state<number | null>(null);
	// Start at 0 so only real user input (click/keydown/pointerdown) can overtake serverActivityMs.
	let lastLocalInteractionMs = $state(0);
	let modalOpen = $state(false);
	let remainingSeconds = $state(0);
	let keepingAlive = $state(false);
	let errorMessage = $state<string | null>(null);

	let keepaliveInFlight = false;
	let expiredFired = false;
	let lastSeenActivityVersion = 0;

	const serverActivityMs = $derived.by(() => {
		const parsed = initialLastActivityAt ? Date.parse(initialLastActivityAt) : NaN;
		const baseMs = Number.isFinite(parsed) ? parsed : mountTimeMs;
		return localServerOverrideMs !== null ? Math.max(baseMs, localServerOverrideMs) : baseMs;
	});

	$effect(() => {
		if (activityVersion !== lastSeenActivityVersion) {
			lastSeenActivityVersion = activityVersion;
			const now = Date.now();
			localServerOverrideMs = now;
			lastLocalInteractionMs = now;
			errorMessage = null;
			if (modalOpen) {
				modalOpen = false;
			}
		}
	});

	function formatCountdown(totalSeconds: number): string {
		const clamped = Math.max(0, Math.floor(totalSeconds));
		const mins = Math.floor(clamped / 60);
		const secs = clamped % 60;
		return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
	}

	async function performKeepalive(fromUserClick: boolean): Promise<void> {
		if (keepaliveInFlight) return;
		keepaliveInFlight = true;
		if (fromUserClick) {
			keepingAlive = true;
			errorMessage = null;
		}
		try {
			const res = await keepaliveSession();
			const parsed = res.last_activity_at ? Date.parse(res.last_activity_at) : NaN;
			const updatedMs = Number.isFinite(parsed) ? parsed : Date.now();
			localServerOverrideMs = updatedMs;
			lastLocalInteractionMs = updatedMs;
			modalOpen = false;
			errorMessage = null;
		} catch (err) {
			if (fromUserClick) {
				errorMessage = err instanceof Error ? err.message : 'Unable to extend session.';
			}
		} finally {
			keepaliveInFlight = false;
			if (fromUserClick) {
				keepingAlive = false;
			}
		}
	}

	onMount(() => {
		const recordLocalInteraction = () => {
			if (!modalOpen) {
				lastLocalInteractionMs = Date.now();
			}
		};

		const checkIdle = () => {
			if (idleTimeoutSeconds <= 0 || expiredFired) return;
			const now = Date.now();
			const idleMs = idleTimeoutSeconds * 1000;
			const idleDeadline = serverActivityMs + idleMs;
			const absParsed = sessionExpiresAt ? Date.parse(sessionExpiresAt) : NaN;
			const deadline = Number.isFinite(absParsed) ? Math.min(idleDeadline, absParsed) : idleDeadline;
			const remainingMs = deadline - now;

			if (remainingMs <= 0) {
				expiredFired = true;
				modalOpen = false;
				onExpired();
				return;
			}

			const warningWindowMs = Math.min(120_000, Math.floor(idleMs / 2));
			if (remainingMs <= warningWindowMs) {
				const absRemaining = Number.isFinite(absParsed) ? absParsed - now : Infinity;
				if (!modalOpen && lastLocalInteractionMs > serverActivityMs && absRemaining > remainingMs) {
					void performKeepalive(false);
					return;
				}
				modalOpen = true;
				remainingSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
			} else if (modalOpen) {
				modalOpen = false;
			}
		};

		window.addEventListener('click', recordLocalInteraction, { passive: true });
		window.addEventListener('keydown', recordLocalInteraction, { passive: true });
		window.addEventListener('pointerdown', recordLocalInteraction, { passive: true });

		checkIdle();
		const intervalId = setInterval(checkIdle, 1000);

		return () => {
			clearInterval(intervalId);
			window.removeEventListener('click', recordLocalInteraction);
			window.removeEventListener('keydown', recordLocalInteraction);
			window.removeEventListener('pointerdown', recordLocalInteraction);
		};
	});
</script>

{#if modalOpen}
	<div
		class="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-xs"
		data-testid="session-idle-warning-modal"
	>
		<div
			role="alertdialog"
			aria-modal="true"
			aria-labelledby="session-idle-warning-title"
			aria-describedby="session-idle-warning-desc"
			class="w-full max-w-md rounded-lg border border-border bg-card p-6 shadow-lg"
		>
			<div class="flex items-start gap-3">
				<div class="flex size-9 shrink-0 items-center justify-center rounded-full border border-amber-300 bg-amber-100 text-orange-600 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-400">
					<Clock class="size-4" aria-hidden="true" />
				</div>
				<div class="space-y-1.5">
					<h2 id="session-idle-warning-title" class="text-base font-semibold text-foreground">
						Session expiring soon
					</h2>
					<p id="session-idle-warning-desc" class="text-sm text-muted-foreground">
						You have been inactive. Your session will sign out automatically in
						<span class="font-mono font-semibold text-foreground tabular-nums" data-testid="session-idle-countdown">
							{formatCountdown(remainingSeconds)}
						</span>.
					</p>
				</div>
			</div>

			{#if errorMessage}
				<p role="alert" class="mt-3 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
					{errorMessage}
				</p>
			{/if}

			<div class="mt-5 flex flex-wrap items-center justify-end gap-2">
				<Button
					type="button"
					variant="outline"
					size="sm"
					onclick={() => void onSignOut()}
					disabled={keepingAlive}
				>
					<LogOut class="size-3.5" aria-hidden="true" />
					<span>Sign out</span>
				</Button>
				<Button
					type="button"
					size="sm"
					data-testid="stay-signed-in-btn"
					onclick={() => void performKeepalive(true)}
					disabled={keepingAlive}
				>
					{#if keepingAlive}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{/if}
					<span>Stay signed in</span>
				</Button>
			</div>
		</div>
	</div>
{/if}
