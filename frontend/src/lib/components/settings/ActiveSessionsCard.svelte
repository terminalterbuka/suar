<script lang="ts">
	import {
		AlertCircle,
		Check,
		Laptop,
		Loader2,
		LogOut,
		RefreshCw,
		Trash2
	} from '@lucide/svelte';
	import { ApiError } from '$lib/api/client';
	import {
		listActiveSessions,
		parseUserAgentSummary,
		revokeOtherSessions,
		revokeSession,
		type ActiveSession
	} from '$lib/auth/sessions';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { formatAbsoluteTime, formatRelativeTime, formatUtcTime } from '$lib/fleet/format';

	let {
		reloadSignal = 0
	}: {
		reloadSignal?: number;
	} = $props();

	let sessions = $state<ActiveSession[]>([]);
	let idleTimeoutSeconds = $state(0);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionSuccess = $state<string | null>(null);
	let revokingId = $state<number | null>(null);
	let revokingOthers = $state(false);
	let now = $state(new Date());

	const hasOtherSessions = $derived(sessions.some((s) => !s.is_current));
	const idlePolicyLabel = $derived.by(() => {
		if (idleTimeoutSeconds <= 0) return 'Idle timeout disabled';
		const mins = Math.round(idleTimeoutSeconds / 60);
		return mins >= 60 && mins % 60 === 0
			? `Idle timeout: ${mins / 60}h`
			: `Idle timeout: ${mins}m`;
	});

	function formatError(err: unknown, fallback: string): string {
		if (err instanceof ApiError) {
			return err.message && !/^HTTP \d+$/.test(err.message) ? err.message : fallback;
		}
		return fallback;
	}

	async function loadSessions(signal?: AbortSignal): Promise<void> {
		loading = true;
		loadError = null;
		try {
			const res = await listActiveSessions(undefined, signal ? { signal } : undefined);
			if (signal?.aborted) return;
			sessions = res.sessions ?? [];
			idleTimeoutSeconds = res.idle_timeout_seconds ?? 0;
			now = new Date();
		} catch (err) {
			if (err instanceof ApiError && err.code === 'aborted') return;
			loadError = formatError(err, 'Failed to load active sessions.');
		} finally {
			if (!signal?.aborted) {
				loading = false;
			}
		}
	}

	$effect(() => {
		void reloadSignal;
		const controller = new AbortController();
		void loadSessions(controller.signal);
		return () => controller.abort();
	});

	async function handleRevokeOne(sessionId: number): Promise<void> {
		if (revokingId !== null || revokingOthers) return;
		revokingId = sessionId;
		actionError = null;
		actionSuccess = null;
		try {
			await revokeSession(sessionId);
			sessions = sessions.filter((s) => s.id !== sessionId);
			actionSuccess = 'Session revoked.';
		} catch (err) {
			actionError = formatError(err, 'Failed to revoke session.');
		} finally {
			revokingId = null;
		}
	}

	async function handleRevokeOthers(): Promise<void> {
		if (revokingOthers || revokingId !== null || !hasOtherSessions) return;
		revokingOthers = true;
		actionError = null;
		actionSuccess = null;
		try {
			const res = await revokeOtherSessions();
			sessions = sessions.filter((s) => s.is_current);
			actionSuccess =
				res.revoked_count === 1
					? 'Signed out 1 other session.'
					: `Signed out ${res.revoked_count} other sessions.`;
		} catch (err) {
			actionError = formatError(err, 'Failed to sign out other sessions.');
		} finally {
			revokingOthers = false;
		}
	}
</script>

<section
	aria-labelledby="active-sessions-heading"
	data-testid="active-sessions-card"
	class="rounded-lg border border-border bg-card"
>
	<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
		<div class="flex items-center gap-2">
			<Laptop class="size-4 text-muted-foreground" aria-hidden="true" />
			<div>
				<h3 id="active-sessions-heading" class="text-sm font-semibold text-foreground">
					Active Sessions
				</h3>
				<p class="text-[11px] text-muted-foreground" data-testid="active-sessions-policy">
					{idlePolicyLabel}
				</p>
			</div>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<Button
				type="button"
				variant="outline"
				size="xs"
				onclick={() => void loadSessions()}
				disabled={loading}
			>
				<RefreshCw class="size-3.5 {loading ? 'animate-spin' : ''}" aria-hidden="true" />
				<span>Refresh</span>
			</Button>
			<Button
				type="button"
				variant="outline"
				size="xs"
				data-testid="revoke-other-sessions-btn"
				onclick={() => void handleRevokeOthers()}
				disabled={loading || revokingOthers || revokingId !== null || !hasOtherSessions}
			>
				{#if revokingOthers}
					<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				{:else}
					<LogOut class="size-3.5" aria-hidden="true" />
				{/if}
				<span>Sign out other sessions</span>
			</Button>
		</div>
	</div>

	<div class="space-y-3 px-4 py-4">
		{#if actionError}
			<div
				role="alert"
				data-testid="active-sessions-error"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{actionError}</span>
			</div>
		{/if}
		{#if actionSuccess}
			<div
				role="status"
				data-testid="active-sessions-success"
				class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
			>
				<Check class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{actionSuccess}</span>
			</div>
		{/if}

		{#if loadError}
			<div
				role="alert"
				data-testid="active-sessions-load-error"
				class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
			>
				<AlertCircle class="size-3.5 shrink-0" aria-hidden="true" />
				<span>{loadError}</span>
			</div>
		{:else if loading && sessions.length === 0}
			<div class="flex items-center gap-2 py-2 text-xs text-muted-foreground">
				<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
				<span>Loading active sessions…</span>
			</div>
		{:else if sessions.length === 0}
			<p class="text-xs text-muted-foreground">No active sessions found.</p>
		{:else}
			<ul class="divide-y divide-border rounded-md border border-border">
				{#each sessions as session (session.id)}
					{@const ua = parseUserAgentSummary(session.user_agent)}
					{@const activeRel = formatRelativeTime(session.last_activity_at, now)}
					{@const createdAbs = formatAbsoluteTime(session.created_at)}
					{@const expiresAbs = formatAbsoluteTime(session.expires_at)}
					<li
						data-testid="active-session-row"
						class="flex flex-wrap items-center justify-between gap-3 px-3.5 py-3 text-xs"
					>
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-medium text-foreground">{ua.label}</span>
								{#if session.is_current}
									<Badge
										variant="secondary"
										data-testid="current-session-badge"
										class="border border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300"
									>
										Current
									</Badge>
								{/if}
							</div>
							<div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground">
								<span class="font-mono">{session.ip_address || 'Unknown IP'}</span>
								<span title={formatUtcTime(session.last_activity_at) ?? ''}>
									Last active: {activeRel ?? 'unknown'}
								</span>
								{#if createdAbs}
									<span title={formatUtcTime(session.created_at) ?? undefined}>Signed in: {createdAbs}</span>
								{/if}
								{#if expiresAbs}
									<span title={formatUtcTime(session.expires_at) ?? undefined}>Expires: {expiresAbs}</span>
								{/if}
							</div>
						</div>
						{#if !session.is_current}
							<Button
								type="button"
								variant="ghost"
								size="xs"
								data-testid={`revoke-session-btn-${session.id}`}
								onclick={() => void handleRevokeOne(session.id)}
								disabled={revokingId === session.id || revokingOthers}
								class="text-destructive hover:bg-destructive/10 hover:text-destructive"
							>
								{#if revokingId === session.id}
									<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
								{:else}
									<Trash2 class="size-3.5" aria-hidden="true" />
								{/if}
								<span>Revoke</span>
							</Button>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</section>
