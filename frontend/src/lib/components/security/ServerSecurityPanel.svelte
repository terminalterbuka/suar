<script lang="ts">
	import {
		AlertCircle,
		AlertTriangle,
		CheckCircle2,
		ChevronDown,
		ChevronRight,
		Loader2,
		RefreshCw,
		RotateCcw,
		ShieldAlert,
		ShieldCheck,
		ShieldOff
	} from '@lucide/svelte';
	import {
		deleteServerSecurityWaiver,
		formatSecurityApiError,
		getServerSecurity,
		triggerServerSecurityAudit,
		upsertServerSecurityWaiver,
		type SecurityCheckStatus,
		type SecurityFindingSeverity,
		type SecurityPostureGrade,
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
		onUpdated
	}: {
		serverId: number;
		serverName?: string;
		canAudit?: boolean;
		canManageWaivers?: boolean;
		compact?: boolean;
		onUpdated?: (res: ServerSecurityResponse) => void;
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

	let showAllChecks = $state(true);
	let requestSeq = 0;

	const snapshot = $derived(data?.snapshot ?? null);
	const waiverMap = $derived.by(() => {
		const map = new Map<string, ServerSecurityWaiver>();
		for (const w of data?.waivers ?? snapshot?.waivers ?? []) {
			map.set(w.finding_code, w);
		}
		return map;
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

		if (!targetId || targetId <= 0) {
			loading = false;
			return;
		}

		const controller = new AbortController();
		void loadSecurity(targetId, controller.signal);
		return () => {
			requestSeq++;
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
