<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		Activity,
		AlertCircle,
		AlertTriangle,
		Check,
		CheckCircle2,
		ChevronDown,
		ChevronRight,
		Copy,
		KeyRound,
		Loader2,
		RefreshCw,
		RotateCcw,
		ShieldAlert,
		ShieldCheck,
		ShieldOff
	} from '@lucide/svelte';
	import {
		acceptServerSecurityBaseline,
		acknowledgeServerAuthWatch,
		deleteServerSecurityWaiver,
		formatGuardEngineLabel,
		formatSecurityApiError,
		getServerAuthWatch,
		getServerSecurity,
		shortSha256,
		triggerServerAuthWatchScan,
		triggerServerSecurityAudit,
		truncateFingerprint,
		upsertServerSecurityWaiver,
		type AuthorizedKeyStatus,
		type SecurityBaselineScope,
		type SecurityCheckStatus,
		type SecurityFindingSeverity,
		type SecurityPostureGrade,
		type ServerAuthWatchResponse,
		type ServerSecurityResponse,
		type ServerSecurityWaiver
	} from '$lib/api/security';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	let {
		serverId,
		serverName = '',
		canAudit = false,
		canManageWaivers = false,
		compact = false,
		onUpdated,
		onAuthWatchUpdated
	}: {
		serverId: number;
		serverName?: string;
		canAudit?: boolean;
		canManageWaivers?: boolean;
		compact?: boolean;
		onUpdated?: (res: ServerSecurityResponse) => void;
		onAuthWatchUpdated?: (res: ServerAuthWatchResponse) => void;
	} = $props();

	let loading = $state(false);
	let error = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let data = $state<ServerSecurityResponse | null>(null);
	let auditBusy = $state(false);

	// Waiver inline form state.
	let waivingCode = $state<string | null>(null);
	let waiverReason = $state('');
	let waiverExpiresLocal = $state('');
	let waiverFormError = $state<string | null>(null);
	let waiverBusy = $state(false);
	let revokingCode = $state<string | null>(null);
	let baselineBusyScope = $state<SecurityBaselineScope | null>(null);
	let copiedFp = $state<string | null>(null);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	let showAuthorizedKeys = $state(true);
	let showPersistence = $state(true);
	let showAllChecks = $state(true);
	let requestSeq = 0;

	// Auth & Login Watch state (v3.5.0).
	let authLoading = $state(false);
	let authError = $state<string | null>(null);
	let authActionError = $state<string | null>(null);
	let authActionNotice = $state<string | null>(null);
	let authWatch = $state<ServerAuthWatchResponse | null>(null);
	let authScanBusy = $state(false);
	let authAckBusy = $state(false);
	let showAuthWatch = $state(true);
	let authRequestSeq = 0;

	const snapshot = $derived(data?.snapshot ?? null);
	const authSnapshot = $derived(authWatch?.snapshot ?? null);
	const authorizedKeys = $derived(snapshot?.authorized_keys ?? []);
	const persistenceItems = $derived(snapshot?.persistence_items ?? []);
	const postureDriftEntries = $derived(snapshot?.drift_summary ?? []);
	const persistenceDriftEntries = $derived(snapshot?.persistence_drift_summary ?? []);
	const waiverMap = $derived.by(() => {
		const map = new Map<string, ServerSecurityWaiver>();
		for (const w of data?.waivers ?? snapshot?.waivers ?? []) {
			map.set(w.finding_code, w);
		}
		return map;
	});

	function clearCopyTimer(): void {
		if (copyTimer) {
			clearTimeout(copyTimer);
			copyTimer = null;
		}
	}

	onDestroy(() => {
		clearCopyTimer();
	});

	function gradeBadgeClass(grade: SecurityPostureGrade): string {
		switch (grade) {
			case 'A':
			case 'B':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'C':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'D':
			case 'F':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
		}
	}

	function severityBadgeClass(sev: SecurityFindingSeverity): string {
		switch (sev) {
			case 'critical':
			case 'high':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			case 'medium':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function checkStatusBadgeClass(status: SecurityCheckStatus): string {
		switch (status) {
			case 'pass':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'fail':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			case 'restricted':
			case 'info':
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function keyStatusBadgeClass(status: AuthorizedKeyStatus | undefined): string {
		switch (status) {
			case 'trusted':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'revoked':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function driftChangeBadgeClass(change: string): string {
		switch (change) {
			case 'added':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			case 'modified':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	async function loadSecurity(requestedId: number, signal?: AbortSignal): Promise<void> {
		const seq = ++requestSeq;
		loading = true;
		error = null;
		try {
			const res = await getServerSecurity(requestedId, fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== requestSeq || serverId !== requestedId) return;
			data = res;
		} catch (err) {
			if (signal?.aborted || seq !== requestSeq || serverId !== requestedId) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatSecurityApiError(err, 'Unable to load server security posture.');
		} finally {
			if (!signal?.aborted && seq === requestSeq && serverId === requestedId) {
				loading = false;
			}
		}
	}

	async function loadAuthWatch(requestedId: number, signal?: AbortSignal): Promise<void> {
		const seq = ++authRequestSeq;
		authLoading = true;
		authError = null;
		try {
			const res = await getServerAuthWatch(requestedId, fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== authRequestSeq || serverId !== requestedId) return;
			authWatch = res;
		} catch (err) {
			if (signal?.aborted || seq !== authRequestSeq || serverId !== requestedId) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			authError = formatSecurityApiError(err, 'Unable to load auth & login watch telemetry.');
		} finally {
			if (!signal?.aborted && seq === authRequestSeq && serverId === requestedId) {
				authLoading = false;
			}
		}
	}

	$effect(() => {
		const targetId = serverId;
		data = null;
		error = null;
		actionError = null;
		actionNotice = null;
		auditBusy = false;
		waivingCode = null;
		waiverReason = '';
		waiverExpiresLocal = '';
		waiverFormError = null;
		waiverBusy = false;
		revokingCode = null;
		baselineBusyScope = null;
		copiedFp = null;
		clearCopyTimer();
		authWatch = null;
		authError = null;
		authActionError = null;
		authActionNotice = null;
		authScanBusy = false;
		authAckBusy = false;

		if (!targetId || targetId <= 0) {
			loading = false;
			authLoading = false;
			return;
		}

		const controller = new AbortController();
		void loadSecurity(targetId, controller.signal);
		void loadAuthWatch(targetId, controller.signal);
		return () => {
			requestSeq++;
			authRequestSeq++;
			controller.abort();
		};
	});

	async function handleAuditNow(): Promise<void> {
		const targetId = serverId;
		if (!targetId || !canAudit || auditBusy) return;
		auditBusy = true;
		actionError = null;
		actionNotice = null;
		try {
			const res = await triggerServerSecurityAudit(targetId);
			if (serverId !== targetId) return;
			data = res;
			actionNotice = 'Security audit completed and posture refreshed.';
			onUpdated?.(res);
		} catch (err) {
			if (serverId !== targetId) return;
			actionError = formatSecurityApiError(err, 'Unable to run server security audit.');
		} finally {
			if (serverId === targetId) {
				auditBusy = false;
			}
		}
	}

	function openWaiverForm(code: string): void {
		waivingCode = code;
		waiverReason = '';
		waiverExpiresLocal = '';
		waiverFormError = null;
		actionError = null;
		actionNotice = null;
	}

	function closeWaiverForm(): void {
		waivingCode = null;
		waiverReason = '';
		waiverExpiresLocal = '';
		waiverFormError = null;
	}

	async function handleSubmitWaiver(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		const targetId = serverId;
		const code = waivingCode;
		if (!targetId || !code || !canManageWaivers || waiverBusy) return;

		const trimmedReason = waiverReason.trim();
		if (trimmedReason.length < 3 || trimmedReason.length > 500) {
			waiverFormError = 'Reason must be between 3 and 500 characters.';
			return;
		}

		let expiresIso: string | null = null;
		if (waiverExpiresLocal.trim() !== '') {
			const parsed = new Date(waiverExpiresLocal);
			if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
				waiverFormError = 'Expiration date must be a valid future date and time.';
				return;
			}
			expiresIso = parsed.toISOString();
		}

		waiverBusy = true;
		waiverFormError = null;
		actionError = null;
		actionNotice = null;
		try {
			const res = await upsertServerSecurityWaiver(targetId, {
				finding_code: code,
				reason: trimmedReason,
				expires_at: expiresIso
			});
			if (serverId !== targetId) return;
			data = res;
			closeWaiverForm();
			actionNotice = `Waiver saved for ${code}. Effective score recomputed.`;
			onUpdated?.(res);
		} catch (err) {
			if (serverId !== targetId) return;
			waiverFormError = formatSecurityApiError(err, 'Unable to save waiver.');
		} finally {
			if (serverId === targetId) {
				waiverBusy = false;
			}
		}
	}

	async function handleRevokeWaiver(code: string): Promise<void> {
		const targetId = serverId;
		if (!targetId || !canManageWaivers || revokingCode) return;
		revokingCode = code;
		actionError = null;
		actionNotice = null;
		try {
			const res = await deleteServerSecurityWaiver(targetId, code);
			if (serverId !== targetId) return;
			data = res;
			actionNotice = `Waiver revoked for ${code}. Effective score recomputed.`;
			onUpdated?.(res);
		} catch (err) {
			if (serverId !== targetId) return;
			actionError = formatSecurityApiError(err, 'Unable to revoke waiver.');
		} finally {
			if (serverId === targetId) {
				revokingCode = null;
			}
		}
	}

	async function handleAcceptBaseline(scope: SecurityBaselineScope): Promise<void> {
		const targetId = serverId;
		if (!targetId || !canManageWaivers || baselineBusyScope !== null) return;
		baselineBusyScope = scope;
		actionError = null;
		actionNotice = null;
		try {
			const res = await acceptServerSecurityBaseline(targetId, scope);
			if (serverId !== targetId) return;
			data = res;
			if (scope === 'posture') {
				actionNotice = 'Security posture baseline accepted.';
			} else if (scope === 'persistence') {
				actionNotice = 'Persistence watch baseline accepted.';
			} else {
				actionNotice = 'All security baselines accepted.';
			}
			onUpdated?.(res);
		} catch (err) {
			if (serverId !== targetId) return;
			actionError = formatSecurityApiError(err, 'Unable to accept security baseline.');
		} finally {
			if (serverId === targetId) {
				baselineBusyScope = null;
			}
		}
	}

	async function handleCopyFingerprint(fp: string): Promise<void> {
		try {
			if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(fp);
				copiedFp = fp;
				clearCopyTimer();
				copyTimer = setTimeout(() => {
					copiedFp = null;
					copyTimer = null;
				}, 2000);
			}
		} catch {
			// Ignore clipboard permission errors in restricted contexts.
		}
	}

	async function handleAuthWatchScan(): Promise<void> {
		const targetId = serverId;
		if (!targetId || !canAudit || authScanBusy) return;
		authScanBusy = true;
		authActionError = null;
		authActionNotice = null;
		try {
			const res = await triggerServerAuthWatchScan(targetId);
			if (serverId !== targetId) return;
			authWatch = res;
			authActionNotice = 'Auth & login watch scan completed.';
			onAuthWatchUpdated?.(res);
			if (data) onUpdated?.(data);
		} catch (err) {
			if (serverId !== targetId) return;
			authActionError = formatSecurityApiError(err, 'Unable to run auth watch scan.');
		} finally {
			if (serverId === targetId) {
				authScanBusy = false;
			}
		}
	}

	async function handleAcknowledgeAuthWatch(): Promise<void> {
		const targetId = serverId;
		if (!targetId || !canManageWaivers || authAckBusy) return;
		authAckBusy = true;
		authActionError = null;
		authActionNotice = null;
		try {
			const res = await acknowledgeServerAuthWatch(targetId);
			if (serverId !== targetId) return;
			authWatch = res;
			authActionNotice = 'Auth anomalies acknowledged and current login baseline trusted.';
			onAuthWatchUpdated?.(res);
			if (data) onUpdated?.(data);
		} catch (err) {
			if (serverId !== targetId) return;
			authActionError = formatSecurityApiError(err, 'Unable to acknowledge auth watch anomalies.');
		} finally {
			if (serverId === targetId) {
				authAckBusy = false;
			}
		}
	}
</script>

<div class="space-y-4" data-testid="server-security-panel">
	{#if actionError}
		<div
			role="alert"
			data-testid="security-action-error"
			class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2.5 text-sm text-destructive"
		>
			<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
			<span>{actionError}</span>
		</div>
	{/if}

	{#if actionNotice}
		<div
			role="status"
			data-testid="security-action-notice"
			class="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-sm text-emerald-700 dark:text-emerald-300"
		>
			<CheckCircle2 class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
			<span>{actionNotice}</span>
		</div>
	{/if}

	{#if loading && !data}
		<div class="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
			<Loader2 class="size-4 animate-spin" aria-hidden="true" />
			<span>Loading security posture…</span>
		</div>
	{:else if error && !data}
		<div
			role="alert"
			class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive"
		>
			<div class="flex items-center gap-2">
				<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
				<span>{error}</span>
			</div>
			<Button type="button" variant="outline" size="sm" onclick={() => void loadSecurity(serverId)}>
				<RefreshCw class="mr-1.5 size-3.5" aria-hidden="true" />
				Retry
			</Button>
		</div>
	{:else if data && !data.audited}
		<Card.Root data-testid="security-unaudited-state">
			<Card.Content class="flex flex-col items-center justify-center gap-3 py-10 text-center">
				<ShieldAlert class="size-8 text-muted-foreground" aria-hidden="true" />
				<div class="space-y-1">
					<p class="text-sm font-medium text-foreground">
						{serverName ? `${serverName} has not been audited yet` : 'This server has not been audited yet'}
					</p>
					<p class="max-w-md text-xs text-muted-foreground">
						Suar runs a read-only 16-check Linux hardening and patch/reboot exposure audit automatically every 6 hours, or you can run one on demand.
					</p>
				</div>
				{#if canAudit}
					<Button
						type="button"
						size="sm"
						disabled={auditBusy}
						onclick={() => void handleAuditNow()}
						data-testid="security-run-first-audit"
					>
						{#if auditBusy}
							<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
							Auditing…
						{:else}
							<ShieldCheck class="mr-1.5 size-3.5" aria-hidden="true" />
							Run First Audit
						{/if}
					</Button>
				{/if}
			</Card.Content>
		</Card.Root>
	{:else if snapshot}
		<!-- Summary Header -->
		<div
			class="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-border bg-card p-4"
			data-testid="security-summary-header"
		>
			<div class="flex flex-wrap items-center gap-4">
				<div
					class={`flex size-14 shrink-0 items-center justify-center rounded-lg border text-2xl font-bold font-mono ${gradeBadgeClass(snapshot.grade)}`}
					data-testid="security-grade-badge"
				>
					{snapshot.grade}
				</div>
				<div class="space-y-1">
					<div class="flex flex-wrap items-center gap-2">
						<span class="font-mono text-lg font-semibold tabular-nums" data-testid="security-score-value">
							{snapshot.score}/100
						</span>
						{#if snapshot.raw_score !== snapshot.score}
							<Badge variant="outline" class="font-mono text-[11px] tabular-nums" data-testid="security-raw-score-badge">
								Raw {snapshot.raw_score}/100
							</Badge>
						{/if}
						<Badge variant="outline" class="font-mono text-[11px] tabular-nums">
							{snapshot.checks_passed}/{snapshot.checks_total} passed
						</Badge>
						{#if snapshot.checks_restricted > 0}
							<Badge
								variant="outline"
								class="border-border bg-muted/50 text-[11px] text-muted-foreground font-mono tabular-nums"
								data-testid="security-restricted-badge"
							>
								{snapshot.checks_restricted} restricted (non-root)
							</Badge>
						{/if}
					</div>
					<p class="text-xs text-muted-foreground font-mono tabular-nums">
						Audited {formatAbsoluteTime(snapshot.audited_at)}
					</p>
				</div>
			</div>

			{#if canAudit}
				<Button
					type="button"
					variant="outline"
					size="sm"
					disabled={auditBusy}
					onclick={() => void handleAuditNow()}
					data-testid="security-audit-now-btn"
				>
					{#if auditBusy}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
						Auditing…
					{:else}
						<RefreshCw class="mr-1.5 size-3.5" aria-hidden="true" />
						Audit Now
					{/if}
				</Button>
			{/if}
		</div>

		<!-- Combined Accept All Baselines bar when both posture and persistence have drifted -->
		{#if snapshot.drift_detected && snapshot.persistence_drift_detected && canManageWaivers}
			<div
				class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs"
				data-testid="security-drift-combined-bar"
			>
				<div class="flex items-center gap-2 text-amber-900 dark:text-amber-200">
					<AlertTriangle class="size-4 shrink-0" aria-hidden="true" />
					<span>Both security posture and persistence watch drifted from their accepted baselines.</span>
				</div>
				<Button
					type="button"
					size="sm"
					variant="outline"
					disabled={baselineBusyScope !== null}
					onclick={() => void handleAcceptBaseline('all')}
					data-testid="accept-baseline-all-btn"
					class="h-7 text-xs"
				>
					{#if baselineBusyScope === 'all'}
						<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
						Accepting…
					{:else}
						<CheckCircle2 class="mr-1.5 size-3.5" aria-hidden="true" />
						Accept All Baselines
					{/if}
				</Button>
			</div>
		{/if}

		<!-- Posture Drift Banner -->
		{#if snapshot.drift_detected}
			<div
				role="region"
				aria-label="Security posture drift"
				data-testid="security-posture-drift-banner"
				class="space-y-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-4"
			>
				<div class="flex flex-wrap items-start justify-between gap-3">
					<div class="space-y-0.5">
						<div class="flex items-center gap-2 text-sm font-semibold text-amber-900 dark:text-amber-200">
							<AlertTriangle class="size-4 shrink-0" aria-hidden="true" />
							<span>Posture Drift Detected</span>
							<Badge variant="outline" class="border-amber-500/40 bg-background/70 font-mono text-[11px] tabular-nums text-amber-900 dark:text-amber-200">
								{postureDriftEntries.length} change{postureDriftEntries.length === 1 ? '' : 's'}
							</Badge>
						</div>
						<p class="text-xs text-amber-900/90 dark:text-amber-200/90">
							Security posture facts changed compared to the accepted baseline. Review each delta before accepting.
						</p>
					</div>
					{#if canManageWaivers}
						<Button
							type="button"
							variant="outline"
							size="sm"
							disabled={baselineBusyScope !== null}
							onclick={() => void handleAcceptBaseline('posture')}
							data-testid="accept-baseline-posture-btn"
							class="h-8 bg-background/80 text-xs"
						>
							{#if baselineBusyScope === 'posture'}
								<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
								Accepting…
							{:else}
								<CheckCircle2 class="mr-1.5 size-3.5" aria-hidden="true" />
								Accept Posture Baseline
							{/if}
						</Button>
					{/if}
				</div>

				{#if postureDriftEntries.length > 0}
					<ul class="space-y-1.5">
						{#each postureDriftEntries as entry, i (`${entry.field}-${i}`)}
							<li class="flex flex-wrap items-center gap-2 rounded border border-border/70 bg-background/90 px-3 py-2 text-xs">
								<Badge variant="outline" class={`text-[10px] uppercase ${severityBadgeClass(entry.severity)}`}>
									{entry.severity}
								</Badge>
								<span class="font-mono font-medium text-foreground">{entry.field}</span>
								<span class="font-mono text-muted-foreground">{entry.previous || '(none)'}</span>
								<span class="text-muted-foreground" aria-hidden="true">→</span>
								<span class="font-mono font-medium text-foreground">{entry.current || '(none)'}</span>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/if}

		<!-- Persistence Drift Banner -->
		{#if snapshot.persistence_drift_detected}
			<div
				role="region"
				aria-label="Persistence watch drift"
				data-testid="security-persistence-drift-banner"
				class="space-y-3 rounded-lg border border-destructive/40 bg-destructive/10 p-4"
			>
				<div class="flex flex-wrap items-start justify-between gap-3">
					<div class="space-y-0.5">
						<div class="flex items-center gap-2 text-sm font-semibold text-destructive">
							<Activity class="size-4 shrink-0" aria-hidden="true" />
							<span>Persistence Watch Drift Detected</span>
							<Badge variant="outline" class="border-destructive/40 bg-background/80 font-mono text-[11px] tabular-nums text-destructive">
								{persistenceDriftEntries.length} change{persistenceDriftEntries.length === 1 ? '' : 's'}
							</Badge>
						</div>
						<p class="text-xs text-destructive/90">
							Tracked startup, cron, systemd, or ld.so.preload artifacts changed since the accepted persistence baseline.
						</p>
					</div>
					{#if canManageWaivers}
						<Button
							type="button"
							variant="outline"
							size="sm"
							disabled={baselineBusyScope !== null}
							onclick={() => void handleAcceptBaseline('persistence')}
							data-testid="accept-baseline-persistence-btn"
							class="h-8 bg-background/80 text-xs"
						>
							{#if baselineBusyScope === 'persistence'}
								<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
								Accepting…
							{:else}
								<CheckCircle2 class="mr-1.5 size-3.5" aria-hidden="true" />
								Accept Persistence Baseline
							{/if}
						</Button>
					{/if}
				</div>

				{#if persistenceDriftEntries.length > 0}
					<ul class="space-y-1.5">
						{#each persistenceDriftEntries as entry, i (`${entry.kind}-${entry.path}-${i}`)}
							<li class="flex flex-wrap items-center gap-2 rounded border border-border/70 bg-background/90 px-3 py-2 text-xs">
								<Badge variant="outline" class={`text-[10px] uppercase ${driftChangeBadgeClass(entry.change)}`}>
									{entry.change}
								</Badge>
								<Badge variant="outline" class={`text-[10px] uppercase ${severityBadgeClass(entry.severity)}`}>
									{entry.severity}
								</Badge>
								<span class="font-mono text-[11px] uppercase text-muted-foreground">{entry.kind}</span>
								<span class="break-all font-mono font-medium text-foreground">{entry.path}</span>
								{#if entry.previous_sha256 || entry.current_sha256}
									<span class="font-mono text-[11px] tabular-nums text-muted-foreground">
										{shortSha256(entry.previous_sha256)} → {shortSha256(entry.current_sha256)}
									</span>
								{/if}
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/if}

		<!-- Patch & Kernel Reboot Exposure Card -->
		<Card.Root data-testid="security-patch-exposure-card">
			<Card.Header class={compact ? 'pb-3' : undefined}>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<Card.Title class="text-sm">Patch &amp; Kernel Reboot Exposure</Card.Title>
					<div class="flex flex-wrap items-center gap-1.5">
						{#if snapshot.patch_exposure.kernel_mismatch}
							<Badge
								variant="outline"
								class="border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300"
								data-testid="security-kernel-mismatch-badge"
							>
								Kernel mismatch
							</Badge>
						{/if}
						{#if snapshot.patch_exposure.reboot_required}
							<Badge
								variant="outline"
								class={snapshot.patch_exposure.reboot_pending_days >= 7
									? 'border-destructive/30 bg-destructive/10 text-[11px] text-destructive font-mono tabular-nums'
									: 'border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300 font-mono tabular-nums'}
								data-testid="security-reboot-badge"
							>
								Reboot required · {snapshot.patch_exposure.reboot_pending_days}d
							</Badge>
						{:else}
							<Badge
								variant="outline"
								class="border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300"
							>
								No reboot pending
							</Badge>
						{/if}
					</div>
				</div>
			</Card.Header>
			<Card.Content>
				<dl class="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
						<dt class="text-muted-foreground">Operating System</dt>
						<dd class="mt-0.5 truncate font-medium text-foreground" title={snapshot.patch_exposure.os_pretty || 'Unknown'}>
							{snapshot.patch_exposure.os_pretty || 'Unknown'}
						</dd>
					</div>
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
						<dt class="text-muted-foreground">Security / Total Updates</dt>
						<dd class="mt-0.5 font-mono font-medium tabular-nums text-foreground">
							{snapshot.patch_exposure.security_updates} security / {snapshot.patch_exposure.total_updates} total
							{#if snapshot.patch_exposure.package_manager && snapshot.patch_exposure.package_manager !== 'unknown'}
								<span class="text-muted-foreground"> ({snapshot.patch_exposure.package_manager})</span>
							{/if}
						</dd>
					</div>
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
						<dt class="text-muted-foreground">Running Kernel</dt>
						<dd class="mt-0.5 truncate font-mono text-foreground" title={snapshot.patch_exposure.running_kernel || 'Unknown'}>
							{snapshot.patch_exposure.running_kernel || 'Unknown'}
						</dd>
					</div>
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
						<dt class="text-muted-foreground">Latest Installed Kernel</dt>
						<dd class="mt-0.5 truncate font-mono text-foreground" title={snapshot.patch_exposure.latest_installed_kernel || 'Unknown'}>
							{snapshot.patch_exposure.latest_installed_kernel || 'Unknown'}
						</dd>
					</div>
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
						<dt class="text-muted-foreground">Auto-Updates</dt>
						<dd class="mt-0.5 truncate font-mono text-foreground">
							{snapshot.patch_exposure.auto_updates || 'unknown'}
						</dd>
					</div>
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
						<dt class="text-muted-foreground">Brute-force Guard</dt>
						<dd class="mt-0.5 font-mono text-foreground">
							{snapshot.patch_exposure.bruteforce_guard || 'none'}
						</dd>
					</div>
					<div class="rounded-md border border-border/70 bg-muted/20 p-2.5 sm:col-span-2">
						<dt class="text-muted-foreground">/proc Visibility</dt>
						<dd class="mt-0.5 font-medium text-foreground">
							{snapshot.patch_exposure.proc_restricted ? 'Restricted (hidepid / CageFS)' : 'Standard'}
						</dd>
					</div>
				</dl>
			</Card.Content>
		</Card.Root>

		<!-- Findings & Waivers -->
		<Card.Root data-testid="security-findings-card">
			<Card.Header class={compact ? 'pb-3' : undefined}>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<Card.Title class="text-sm">Findings &amp; Remediation ({snapshot.findings.length})</Card.Title>
					{#if snapshot.open_critical > 0 || snapshot.open_high > 0}
						<div class="flex items-center gap-1.5 font-mono text-xs tabular-nums">
							{#if snapshot.open_critical > 0}
								<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-destructive">
									{snapshot.open_critical} critical
								</Badge>
							{/if}
							{#if snapshot.open_high > 0}
								<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300">
									{snapshot.open_high} high
								</Badge>
							{/if}
						</div>
					{/if}
				</div>
			</Card.Header>
			<Card.Content class="space-y-3">
				{#if snapshot.findings.length === 0}
					<div class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-3 text-sm text-emerald-700 dark:text-emerald-300">
						<CheckCircle2 class="size-4 shrink-0" aria-hidden="true" />
						<span>No security findings detected. All evaluated hardening checks passed.</span>
					</div>
				{:else}
					{#each snapshot.findings as finding (finding.code)}
						{@const isWaived = finding.status === 'waived'}
						{@const waiver = waiverMap.get(finding.code)}
						<div
							class={`space-y-2.5 rounded-md border p-3 ${
								isWaived ? 'border-border bg-muted/20' : 'border-border bg-background'
							}`}
							data-testid={`security-finding-${finding.code}`}
						>
							<div class="flex flex-wrap items-start justify-between gap-2">
								<div class="space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<Badge variant="outline" class={`text-[11px] uppercase ${severityBadgeClass(finding.severity)}`}>
											{finding.severity}
										</Badge>
										{#if isWaived}
											<Badge variant="outline" class="border-border bg-muted text-[11px] text-muted-foreground">
												Waived
											</Badge>
										{:else}
											<Badge variant="outline" class="border-border text-[11px] text-foreground">
												Open
											</Badge>
										{/if}
										<span class="text-sm font-medium text-foreground">{finding.title}</span>
									</div>
									<p class="font-mono text-[11px] text-muted-foreground">{finding.code}</p>
								</div>

								{#if canManageWaivers}
									<div class="flex items-center gap-1.5">
										{#if isWaived}
											<Button
												type="button"
												variant="outline"
												size="sm"
												disabled={revokingCode === finding.code}
												onclick={() => void handleRevokeWaiver(finding.code)}
												data-testid={`revoke-waiver-${finding.code}`}
											>
												{#if revokingCode === finding.code}
													<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
													Revoking…
												{:else}
													<RotateCcw class="mr-1.5 size-3.5" aria-hidden="true" />
													Revoke Waiver
												{/if}
											</Button>
										{:else if waivingCode !== finding.code}
											<Button
												type="button"
												variant="outline"
												size="sm"
												onclick={() => openWaiverForm(finding.code)}
												data-testid={`waive-finding-${finding.code}`}
											>
												<ShieldOff class="mr-1.5 size-3.5" aria-hidden="true" />
												Waive
											</Button>
										{/if}
									</div>
								{/if}
							</div>

							<p class="text-xs text-foreground">{finding.detail}</p>

							<div class="rounded bg-muted/50 px-2.5 py-2 font-mono text-[11px] text-foreground">
								{finding.remediation}
							</div>

							{#if isWaived && waiver}
								<div
									class="flex flex-wrap items-center gap-x-4 gap-y-1 rounded border border-border/70 bg-background/70 px-2.5 py-1.5 text-xs text-muted-foreground"
									data-testid={`waiver-detail-${finding.code}`}
								>
									<span>
										<strong class="font-medium text-foreground">Waiver reason:</strong> {waiver.reason}
									</span>
									{#if waiver.expires_at}
										<span class="font-mono text-[11px] tabular-nums">
											Expires {formatAbsoluteTime(waiver.expires_at)}
										</span>
									{:else}
										<span class="text-[11px]">No expiration</span>
									{/if}
								</div>
							{/if}

							{#if canManageWaivers && waivingCode === finding.code}
								<form
									autocomplete="off"
									onsubmit={handleSubmitWaiver}
									class="space-y-3 rounded-md border border-border bg-muted/20 p-3"
									data-testid={`waiver-form-${finding.code}`}
								>
									{#if waiverFormError}
										<div
											role="alert"
											class="flex items-center gap-1.5 text-xs text-destructive"
											data-testid="waiver-form-error"
										>
											<AlertTriangle class="size-3.5 shrink-0" aria-hidden="true" />
											<span>{waiverFormError}</span>
										</div>
									{/if}
									<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
										<div class="space-y-1 sm:col-span-2">
											<label for={`waiver-reason-${finding.code}`} class="block text-xs font-medium text-foreground">
												Reason (3–500 characters)
											</label>
											<input
												id={`waiver-reason-${finding.code}`}
												type="text"
												maxlength="500"
												bind:value={waiverReason}
												disabled={waiverBusy}
												placeholder="e.g. Managed upstream by cloud security group"
												class="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
											/>
										</div>
										<div class="space-y-1">
											<label for={`waiver-expires-${finding.code}`} class="block text-xs font-medium text-foreground">
												Expires At (optional)
											</label>
											<input
												id={`waiver-expires-${finding.code}`}
												type="datetime-local"
												bind:value={waiverExpiresLocal}
												disabled={waiverBusy}
												class="h-8 w-full rounded-md border border-input bg-background px-2.5 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
											/>
										</div>
									</div>
									<div class="flex justify-end gap-2">
										<Button type="button" variant="outline" size="sm" disabled={waiverBusy} onclick={closeWaiverForm}>
											Cancel
										</Button>
										<Button type="submit" size="sm" disabled={waiverBusy} data-testid="waiver-submit-btn">
											{#if waiverBusy}
												<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
												Saving…
											{:else}
												Save Waiver
											{/if}
										</Button>
									</div>
								</form>
							{/if}
						</div>
					{/each}
				{/if}
			</Card.Content>
		</Card.Root>

		<!-- Auth & Login Watch (v3.5.0) -->
		<Card.Root data-testid="security-auth-watch-card">
			<Card.Header class={compact ? 'pb-3' : undefined}>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<button
						type="button"
						class="inline-flex items-center gap-1.5 text-left text-sm font-semibold text-foreground hover:text-primary"
						onclick={() => (showAuthWatch = !showAuthWatch)}
						aria-expanded={showAuthWatch}
						data-testid="toggle-auth-watch-btn"
					>
						{#if showAuthWatch}
							<ChevronDown class="size-4" aria-hidden="true" />
						{:else}
							<ChevronRight class="size-4" aria-hidden="true" />
						{/if}
						<ShieldAlert class="size-3.5 text-muted-foreground" aria-hidden="true" />
						<span>Auth &amp; Login Watch</span>
					</button>
					<div class="flex flex-wrap items-center gap-1.5">
						{#if authSnapshot?.anomaly_detected}
							<Badge
								variant="outline"
								class="border-destructive/40 bg-destructive/10 font-mono text-[11px] tabular-nums text-destructive"
								data-testid="auth-watch-anomaly-count-badge"
							>
								{authSnapshot.anomalies.length} anomal{authSnapshot.anomalies.length === 1 ? 'y' : 'ies'}
							</Badge>
						{:else if authWatch?.audited}
							<Badge
								variant="outline"
								class="border-emerald-500/30 bg-emerald-500/10 text-[11px] text-emerald-700 dark:text-emerald-300"
							>
								Clean
							</Badge>
						{/if}
						{#if authSnapshot?.log_source_restricted}
							<Badge
								variant="outline"
								class="border-border bg-muted/50 text-[11px] text-muted-foreground"
								data-testid="auth-log-restricted-badge"
							>
								Restricted (non-root)
							</Badge>
						{/if}
						{#if canAudit}
							<Button
								type="button"
								variant="outline"
								size="sm"
								class="h-7 px-2.5 text-xs"
								disabled={authScanBusy}
								onclick={() => void handleAuthWatchScan()}
								data-testid="auth-watch-scan-now-btn"
							>
								{#if authScanBusy}
									<Loader2 class="mr-1.5 size-3 animate-spin" aria-hidden="true" />
									Scanning…
								{:else}
									<RefreshCw class="mr-1.5 size-3" aria-hidden="true" />
									Scan Now
								{/if}
							</Button>
						{/if}
					</div>
				</div>
			</Card.Header>

			{#if showAuthWatch}
				<Card.Content class="space-y-4">
					{#if authActionError}
						<div
							role="alert"
							data-testid="auth-watch-action-error"
							class="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<AlertCircle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
							<span>{authActionError}</span>
						</div>
					{/if}

					{#if authActionNotice}
						<div
							role="status"
							data-testid="auth-watch-action-notice"
							class="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300"
						>
							<CheckCircle2 class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
							<span>{authActionNotice}</span>
						</div>
					{/if}

					{#if authLoading && !authWatch}
						<div class="flex items-center justify-center gap-2 py-6 text-xs text-muted-foreground">
							<Loader2 class="size-4 animate-spin" aria-hidden="true" />
							<span>Loading auth &amp; login watch telemetry…</span>
						</div>
					{:else if authError && !authWatch}
						<div
							role="alert"
							class="flex items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
						>
							<span>{authError}</span>
							<Button type="button" variant="outline" size="sm" class="h-7 text-xs" onclick={() => void loadAuthWatch(serverId)}>
								Retry
							</Button>
						</div>
					{:else if authWatch && !authWatch.audited}
						<div class="flex flex-col items-center justify-center gap-2 py-6 text-center" data-testid="auth-watch-unaudited">
							<p class="text-xs text-muted-foreground">
								No auth &amp; login watch scan recorded yet. Suar scans automatically every 15 minutes.
							</p>
						</div>
					{:else if authSnapshot}
						<!-- Anomaly Banner -->
						{#if authSnapshot.anomaly_detected}
							<div
								role="region"
								aria-label="Auth watch anomalies"
								data-testid="auth-watch-anomaly-banner"
								class="space-y-3 rounded-lg border border-destructive/40 bg-destructive/10 p-3.5"
							>
								<div class="flex flex-wrap items-start justify-between gap-3">
									<div class="space-y-0.5">
										<div class="flex items-center gap-2 text-sm font-semibold text-destructive">
											<AlertTriangle class="size-4 shrink-0" aria-hidden="true" />
											<span>Authentication Anomalies Detected</span>
										</div>
										<p class="text-xs text-destructive/90">
											Review unfamiliar login source IPs, new Linux accounts, or guard status drops before trusting the baseline.
										</p>
									</div>
									{#if canManageWaivers}
										<Button
											type="button"
											variant="outline"
											size="sm"
											disabled={authAckBusy}
											onclick={() => void handleAcknowledgeAuthWatch()}
											data-testid="auth-watch-ack-btn"
											class="h-8 bg-background/80 text-xs"
										>
											{#if authAckBusy}
												<Loader2 class="mr-1.5 size-3.5 animate-spin" aria-hidden="true" />
												Acknowledging…
											{:else}
												<CheckCircle2 class="mr-1.5 size-3.5" aria-hidden="true" />
												Acknowledge &amp; Trust
											{/if}
										</Button>
									{/if}
								</div>

								<ul class="space-y-2">
									{#each authSnapshot.anomalies as anom, idx (`${anom.code}-${anom.subject ?? ''}-${idx}`)}
										<li class="space-y-1 rounded border border-border/70 bg-background/90 p-2.5 text-xs">
											<div class="flex flex-wrap items-center gap-1.5">
												<Badge variant="outline" class={`text-[10px] uppercase ${severityBadgeClass(anom.severity)}`}>
													{anom.severity}
												</Badge>
												<span class="font-medium text-foreground">{anom.title}</span>
												{#if anom.subject}
													<span class="font-mono text-[11px] text-muted-foreground">{anom.subject}</span>
												{/if}
											</div>
											<p class="text-foreground">{anom.detail}</p>
											<p class="font-mono text-[11px] text-muted-foreground">{anom.remediation}</p>
										</li>
									{/each}
								</ul>
							</div>
						{/if}

						<!-- Traffic & Guard Summary -->
						<dl class="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
							<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
								<dt class="text-muted-foreground">Failed Logins (1h / 24h)</dt>
								<dd class="mt-0.5 font-mono font-medium tabular-nums text-foreground">
									{#if authSnapshot.log_source_restricted}
										<span class="text-muted-foreground">Restricted (wtmp only)</span>
									{:else}
										{authSnapshot.failed_logins_1h} / {authSnapshot.failed_logins_24h}
									{/if}
								</dd>
							</div>
							<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
								<dt class="text-muted-foreground">Accepted Logins (24h)</dt>
								<dd class="mt-0.5 font-mono font-medium tabular-nums text-foreground">
									{authSnapshot.accepted_logins_24h}
								</dd>
							</div>
							<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
								<dt class="text-muted-foreground">Log Source</dt>
								<dd class="mt-0.5 font-mono text-foreground">
									{authSnapshot.log_source || 'wtmp_only'}
								</dd>
							</div>
							<div class="rounded-md border border-border/70 bg-muted/20 p-2.5">
								<dt class="text-muted-foreground">Brute-Force Guard</dt>
								<dd class="mt-0.5 space-y-1">
									<div class="flex flex-wrap items-center gap-1.5 font-mono tabular-nums">
										<span class="font-medium text-foreground">
											{formatGuardEngineLabel(authSnapshot.guard_status.engine)}
										</span>
										{#if authSnapshot.guard_status.restricted}
											<Badge
												variant="outline"
												class="border-border bg-muted/50 text-[10px] text-muted-foreground"
												data-testid="auth-guard-restricted-badge"
											>
												Restricted
											</Badge>
										{:else if authSnapshot.guard_status.active}
											<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-[10px] text-emerald-700 dark:text-emerald-300">
												Active · {authSnapshot.guard_status.banned_count} banned
											</Badge>
										{:else}
											<Badge variant="outline" class="border-border bg-muted/40 text-[10px] text-muted-foreground">
												Inactive
											</Badge>
										{/if}
									</div>
									{#if authSnapshot.guard_status.jails && authSnapshot.guard_status.jails.length > 0}
										<div class="truncate font-mono text-[11px] text-muted-foreground" title={authSnapshot.guard_status.jails.join(', ')}>
											Jails: {authSnapshot.guard_status.jails.join(', ')}
										</div>
									{/if}
									{#if authSnapshot.guard_status.note}
										<div class="text-[11px] text-muted-foreground">{authSnapshot.guard_status.note}</div>
									{/if}
								</dd>
							</div>
						</dl>

						<!-- New Linux Users Detected -->
						{#if authSnapshot.new_users_detected.length > 0}
							<div class="space-y-2 rounded-md border border-destructive/30 bg-destructive/5 p-3" data-testid="auth-watch-new-users">
								<div class="text-xs font-semibold text-destructive">
									New Linux Users Detected ({authSnapshot.new_users_detected.length})
								</div>
								<div class="overflow-x-auto">
									<table class="w-full text-left text-xs">
										<thead class="border-b border-border text-[11px] uppercase tracking-wide text-muted-foreground">
											<tr>
												<th class="py-1.5 pr-3 font-medium">Username</th>
												<th class="py-1.5 pr-3 font-medium">UID</th>
												<th class="py-1.5 pr-3 font-medium">Shell</th>
												<th class="py-1.5 font-medium">Source</th>
											</tr>
										</thead>
										<tbody class="divide-y divide-border/60">
											{#each authSnapshot.new_users_detected as nu (`${nu.username}-${nu.uid}`)}
												<tr>
													<td class="py-1.5 pr-3 font-mono font-medium text-foreground">{nu.username}</td>
													<td class="py-1.5 pr-3 font-mono tabular-nums">
														{#if nu.uid === 0}
															<Badge
																variant="outline"
																class="border-destructive/40 bg-destructive/10 text-[10px] text-destructive"
																data-testid="auth-new-user-uid0-badge"
															>
																UID 0 · critical
															</Badge>
														{:else}
															<span class="text-foreground">{nu.uid}</span>
														{/if}
													</td>
													<td class="py-1.5 pr-3 font-mono text-muted-foreground">{nu.shell || '—'}</td>
													<td class="py-1.5 font-mono text-muted-foreground">{nu.source}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							</div>
						{/if}

						<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
							<!-- Recent Accepted Logins -->
							<div class="rounded-md border border-border" data-testid="auth-watch-recent-logins">
								<div class="border-b border-border bg-muted/30 px-3 py-2 text-xs font-medium text-foreground">
									Recent Accepted Logins ({authSnapshot.recent_logins.length})
								</div>
								{#if authSnapshot.recent_logins.length === 0}
									<div class="px-3 py-5 text-center text-xs text-muted-foreground">
										No accepted logins observed in the last 24 hours.
									</div>
								{:else}
									<div class="overflow-x-auto">
										<table class="w-full text-left text-xs">
											<thead class="border-b border-border/70 text-[11px] uppercase tracking-wide text-muted-foreground">
												<tr>
													<th class="px-3 py-1.5 font-medium">User</th>
													<th class="px-2 py-1.5 font-medium">Source IP</th>
													<th class="px-2 py-1.5 font-medium">Method</th>
													<th class="px-3 py-1.5 font-medium">Observed</th>
												</tr>
											</thead>
											<tbody class="divide-y divide-border/60">
												{#each authSnapshot.recent_logins as login, idx (`${login.os_user}-${login.source_ip}-${idx}`)}
													<tr>
														<td class="px-3 py-1.5 font-mono font-medium text-foreground">{login.os_user}</td>
														<td class="px-2 py-1.5 font-mono">
															<div class="flex flex-wrap items-center gap-1">
																<span class="text-foreground">{login.source_ip}</span>
																{#if login.is_new_ip}
																	<Badge variant="outline" class="border-destructive/40 bg-destructive/10 text-[10px] text-destructive">
																		New IP
																	</Badge>
																{/if}
																{#if login.is_trusted}
																	<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-[10px] text-emerald-700 dark:text-emerald-300">
																		Trusted CIDR
																	</Badge>
																{/if}
															</div>
														</td>
														<td class="px-2 py-1.5 font-mono text-muted-foreground">{login.auth_method || 'ssh'}</td>
														<td class="px-3 py-1.5 font-mono text-[11px] tabular-nums text-muted-foreground">
															{login.observed_at || '—'}
														</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
							</div>

							<!-- Top Failed Source IPs -->
							<div class="rounded-md border border-border" data-testid="auth-watch-top-failed-ips">
								<div class="border-b border-border bg-muted/30 px-3 py-2 text-xs font-medium text-foreground">
									Top Failed Source IPs ({authSnapshot.top_failed_ips.length})
								</div>
								{#if authSnapshot.log_source_restricted}
									<div class="px-3 py-5 text-center text-xs text-muted-foreground">
										Auth logs are unreadable under the non-root SSH account; failed login IP counters are unavailable.
									</div>
								{:else if authSnapshot.top_failed_ips.length === 0}
									<div class="px-3 py-5 text-center text-xs text-muted-foreground">
										No failed SSH login attempts observed in the last 24 hours.
									</div>
								{:else}
									<div class="overflow-x-auto">
										<table class="w-full text-left text-xs">
											<thead class="border-b border-border/70 text-[11px] uppercase tracking-wide text-muted-foreground">
												<tr>
													<th class="px-3 py-1.5 font-medium">Source IP</th>
													<th class="px-2 py-1.5 text-right font-medium">1h</th>
													<th class="px-3 py-1.5 text-right font-medium">24h</th>
												</tr>
											</thead>
											<tbody class="divide-y divide-border/60">
												{#each authSnapshot.top_failed_ips as item (item.ip)}
													<tr>
														<td class="px-3 py-1.5 font-mono text-foreground">{item.ip}</td>
														<td class="px-2 py-1.5 text-right font-mono tabular-nums text-foreground">{item.count_1h}</td>
														<td class="px-3 py-1.5 text-right font-mono tabular-nums text-muted-foreground">{item.count_24h}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
							</div>
						</div>

						<p class="font-mono text-[11px] tabular-nums text-muted-foreground">
							Auth watch scanned {formatAbsoluteTime(authSnapshot.audited_at)}
						</p>
					{/if}
				</Card.Content>
			{/if}
		</Card.Root>

		<!-- Authorized Keys on Server -->
		<Card.Root data-testid="security-authorized-keys-card">
			<Card.Header class={compact ? 'pb-3' : undefined}>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<button
						type="button"
						class="inline-flex items-center gap-1.5 text-left text-sm font-semibold text-foreground hover:text-primary"
						onclick={() => (showAuthorizedKeys = !showAuthorizedKeys)}
						aria-expanded={showAuthorizedKeys}
						data-testid="toggle-authorized-keys-btn"
					>
						{#if showAuthorizedKeys}
							<ChevronDown class="size-4" aria-hidden="true" />
						{:else}
							<ChevronRight class="size-4" aria-hidden="true" />
						{/if}
						<KeyRound class="size-3.5 text-muted-foreground" aria-hidden="true" />
						<span>Authorized Keys on Server ({authorizedKeys.length})</span>
					</button>
					<div class="flex flex-wrap items-center gap-1.5">
						{#if snapshot.authorized_keys_restricted}
							<Badge
								variant="outline"
								class="border-border bg-muted/50 text-[11px] text-muted-foreground"
								data-testid="authorized-keys-restricted-badge"
							>
								Restricted (non-root)
							</Badge>
						{/if}
						{#if snapshot.authorized_keys_truncated}
							<Badge
								variant="outline"
								class="border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300"
							>
								Truncated (200 cap)
							</Badge>
						{/if}
					</div>
				</div>
			</Card.Header>
			{#if showAuthorizedKeys}
				<Card.Content class="p-0">
					{#if authorizedKeys.length === 0}
						<div class="px-4 py-6 text-center text-xs text-muted-foreground">
							{#if snapshot.authorized_keys_restricted}
								No readable authorized_keys entries were collected under the non-root SSH account.
							{:else}
								No SSH authorized_keys entries observed on this server.
							{/if}
						</div>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full text-left text-xs">
								<thead class="border-y border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
									<tr>
										<th class="px-4 py-2 font-medium">User / Path</th>
										<th class="px-3 py-2 font-medium">Status</th>
										<th class="px-3 py-2 font-medium">Fingerprint</th>
										<th class="px-3 py-2 font-medium">Key</th>
										<th class="px-4 py-2 font-medium">Options &amp; Comment</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each authorizedKeys as k, idx (`${k.os_user}-${k.source_path}-${k.fingerprint_sha256}-${idx}`)}
										{@const keyStatus = k.status ?? 'unclassified'}
										<tr>
											<td class="px-4 py-2">
												<div class="flex items-center gap-1.5 font-mono font-medium text-foreground">
													<span>{k.os_user}</span>
													{#if k.os_user === 'root'}
														<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-[10px] text-amber-800 dark:text-amber-300">
															root
														</Badge>
													{/if}
												</div>
												<div class="max-w-[200px] truncate font-mono text-[11px] text-muted-foreground" title={k.source_path}>
													{k.source_path}
												</div>
											</td>
											<td class="px-3 py-2">
												<div class="space-y-0.5">
													<Badge variant="outline" class={`text-[11px] capitalize ${keyStatusBadgeClass(keyStatus)}`}>
														{keyStatus}
													</Badge>
													{#if k.label}
														<div class="text-[11px] font-medium text-foreground">{k.label}</div>
													{/if}
													{#if k.owner}
														<div class="text-[11px] text-muted-foreground">{k.owner}</div>
													{/if}
												</div>
											</td>
											<td class="px-3 py-2">
												<div class="flex items-center gap-1">
													<span class="font-mono text-[11px] text-foreground" title={k.fingerprint_sha256}>
														{truncateFingerprint(k.fingerprint_sha256, 22)}
													</span>
													<button
														type="button"
														onclick={() => void handleCopyFingerprint(k.fingerprint_sha256)}
														aria-label={`Copy fingerprint ${k.fingerprint_sha256}`}
														class="inline-flex size-6 items-center justify-center rounded border border-border/70 bg-background text-muted-foreground hover:bg-muted hover:text-foreground"
													>
														{#if copiedFp === k.fingerprint_sha256}
															<Check class="size-3 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
														{:else}
															<Copy class="size-3" aria-hidden="true" />
														{/if}
													</button>
												</div>
											</td>
											<td class="px-3 py-2 font-mono tabular-nums">
												<div class="flex flex-wrap items-center gap-1">
													<span class="text-foreground">{k.key_type}</span>
													{#if k.key_bits > 0}
														<span class="text-muted-foreground">{k.key_bits}b</span>
													{/if}
													{#if k.is_weak}
														<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-[10px] text-destructive">
															Weak
														</Badge>
													{/if}
												</div>
											</td>
											<td class="max-w-[240px] px-4 py-2">
												{#if k.options_flags}
													<div class="truncate font-mono text-[11px] text-amber-800 dark:text-amber-300" title={k.options_flags}>
														{k.options_flags}
													</div>
												{/if}
												<div class="truncate text-foreground" title={k.comment || '—'}>
													{k.comment || '—'}
												</div>
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</Card.Content>
			{/if}
		</Card.Root>

		<!-- Persistence Inventory -->
		<Card.Root data-testid="security-persistence-card">
			<Card.Header class={compact ? 'pb-3' : undefined}>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<button
						type="button"
						class="inline-flex items-center gap-1.5 text-left text-sm font-semibold text-foreground hover:text-primary"
						onclick={() => (showPersistence = !showPersistence)}
						aria-expanded={showPersistence}
						data-testid="toggle-persistence-btn"
					>
						{#if showPersistence}
							<ChevronDown class="size-4" aria-hidden="true" />
						{:else}
							<ChevronRight class="size-4" aria-hidden="true" />
						{/if}
						<Activity class="size-3.5 text-muted-foreground" aria-hidden="true" />
						<span>Persistence Inventory ({persistenceItems.length})</span>
					</button>
					<div class="flex flex-wrap items-center gap-1.5">
						{#if snapshot.persistence_restricted}
							<Badge
								variant="outline"
								class="border-border bg-muted/50 text-[11px] text-muted-foreground"
								data-testid="persistence-restricted-badge"
							>
								Restricted (non-root)
							</Badge>
						{/if}
						{#if snapshot.persistence_truncated}
							<Badge
								variant="outline"
								class="border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-800 dark:text-amber-300"
							>
								Truncated (150 cap)
							</Badge>
						{/if}
					</div>
				</div>
			</Card.Header>
			{#if showPersistence}
				<Card.Content class="p-0">
					{#if persistenceItems.length === 0}
						<div class="px-4 py-6 text-center text-xs text-muted-foreground">
							{#if snapshot.persistence_restricted}
								No readable persistence entries were collected under the non-root SSH account.
							{:else}
								No tracked persistence artifacts observed on this server.
							{/if}
						</div>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full text-left text-xs">
								<thead class="border-y border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
									<tr>
										<th class="px-4 py-2 font-medium">Kind</th>
										<th class="px-3 py-2 font-medium">Path</th>
										<th class="px-3 py-2 font-medium">Owner</th>
										<th class="px-3 py-2 font-medium">Summary</th>
										<th class="px-4 py-2 font-medium">SHA-256</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border">
									{#each persistenceItems as item, idx (`${item.kind}-${item.path}-${idx}`)}
										<tr class={item.kind === 'preload' ? 'bg-destructive/5' : undefined}>
											<td class="px-4 py-2">
												{#if item.kind === 'preload'}
													<Badge
														variant="outline"
														class="border-destructive/40 bg-destructive/10 font-mono text-[11px] uppercase text-destructive"
														data-testid="persistence-preload-badge"
													>
														preload · critical
													</Badge>
												{:else}
													<Badge variant="outline" class="border-border bg-muted/40 font-mono text-[11px] uppercase text-muted-foreground">
														{item.kind}
													</Badge>
												{/if}
											</td>
											<td class="max-w-[240px] truncate px-3 py-2 font-mono text-foreground" title={item.path}>
												{item.path}
											</td>
											<td class="px-3 py-2 font-mono text-muted-foreground">
												{item.owner || '—'}
											</td>
											<td class="max-w-[260px] truncate px-3 py-2 font-mono text-foreground" title={item.exec_summary || '—'}>
												{item.exec_summary || '—'}
											</td>
											<td class="px-4 py-2 font-mono text-[11px] tabular-nums text-muted-foreground" title={item.sha256}>
												{shortSha256(item.sha256)}
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</Card.Content>
			{/if}
		</Card.Root>

		<!-- All 16 Hardening Checks -->
		<Card.Root data-testid="security-all-checks-card">
			<Card.Header class={compact ? 'pb-3' : undefined}>
				<div class="flex items-center justify-between gap-2">
					<button
						type="button"
						class="inline-flex items-center gap-1.5 text-left text-sm font-semibold text-foreground hover:text-primary"
						onclick={() => (showAllChecks = !showAllChecks)}
						aria-expanded={showAllChecks}
						data-testid="toggle-all-checks-btn"
					>
						{#if showAllChecks}
							<ChevronDown class="size-4" aria-hidden="true" />
						{:else}
							<ChevronRight class="size-4" aria-hidden="true" />
						{/if}
						<span>All Checks ({snapshot.checks.length})</span>
					</button>
					<span class="font-mono text-xs text-muted-foreground tabular-nums">
						{snapshot.checks_passed} pass · {snapshot.checks_failed} fail · {snapshot.checks_restricted} restricted
					</span>
				</div>
			</Card.Header>
			{#if showAllChecks}
				<Card.Content class="p-0">
					<div class="overflow-x-auto">
						<table class="w-full text-left text-xs">
							<thead class="border-y border-border bg-muted/30 text-[11px] uppercase tracking-wide text-muted-foreground">
								<tr>
									<th class="px-4 py-2 font-medium">Check</th>
									<th class="px-3 py-2 font-medium">Category</th>
									<th class="px-3 py-2 font-medium">Status</th>
									<th class="px-3 py-2 font-medium">Observed</th>
									<th class="px-4 py-2 font-medium">Expected</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each snapshot.checks as chk (chk.code)}
									<tr>
										<td class="px-4 py-2">
											<div class="font-medium text-foreground">{chk.title}</div>
											<div class="font-mono text-[11px] text-muted-foreground">{chk.code}</div>
										</td>
										<td class="px-3 py-2 font-mono text-muted-foreground">{chk.category}</td>
										<td class="px-3 py-2">
											<Badge variant="outline" class={`text-[11px] capitalize ${checkStatusBadgeClass(chk.status)}`}>
												{chk.status}
											</Badge>
										</td>
										<td class="max-w-[200px] truncate px-3 py-2 font-mono text-foreground" title={chk.observed || '—'}>
											{chk.observed || '—'}
										</td>
										<td class="max-w-[180px] truncate px-4 py-2 font-mono text-muted-foreground" title={chk.expected || '—'}>
											{chk.expected || '—'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</Card.Content>
			{/if}
		</Card.Root>
	{/if}
</div>
