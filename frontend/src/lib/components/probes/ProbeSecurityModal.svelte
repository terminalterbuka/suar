<script lang="ts">
	import {
		AlertCircle,
		AlertTriangle,
		CheckCircle2,
		Loader2,
		RefreshCw,
		ShieldCheck,
		X,
		Zap
	} from '@lucide/svelte';
	import {
		acceptProbeSecurityBaseline,
		formatProbeApiError,
		formatSecurityAuditMode,
		getProbeSecurity,
		runProbeNow,
		type EndpointProbe,
		type ProbeSecurityResponse,
		type SecurityAuditMode,
		type SecurityDriftSeverity,
		type SecurityFindingSeverity,
		type SecurityGrade,
		type SecurityHeaderStatus
	} from '$lib/api/probes';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	let {
		probe,
		canManage = false,
		onClose,
		onUpdated
	}: {
		probe: EndpointProbe | null;
		canManage?: boolean;
		onClose: () => void;
		onUpdated?: (probeId: number, patch: Partial<EndpointProbe>) => void;
	} = $props();

	let loading = $state(false);
	let error = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let data = $state<ProbeSecurityResponse | null>(null);
	let acceptBusy = $state(false);
	let runBusy = $state(false);
	let requestSeq = 0;

	const currentMode = $derived<SecurityAuditMode>(
		data?.security_audit_mode ?? probe?.security_audit_mode ?? 'off'
	);

	function gradeBadgeClass(grade: SecurityGrade): string {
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

	function severityBadgeClass(sev: SecurityFindingSeverity | SecurityDriftSeverity): string {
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

	function headerStatusBadgeClass(status: SecurityHeaderStatus): string {
		switch (status) {
			case 'pass':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'warn':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'fail':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	async function fetchSecurity(requestedProbeId: number, signal?: AbortSignal): Promise<void> {
		const seq = ++requestSeq;
		loading = true;
		error = null;
		try {
			const res = await getProbeSecurity(requestedProbeId, fetch, signal ? { signal } : undefined);
			if (signal?.aborted || seq !== requestSeq || probe?.id !== requestedProbeId) return;
			data = res;
		} catch (err) {
			if (signal?.aborted || seq !== requestSeq || probe?.id !== requestedProbeId) return;
			if (err instanceof DOMException && err.name === 'AbortError') return;
			error = formatProbeApiError(err, 'Unable to load security audit details.');
		} finally {
			if (!signal?.aborted && seq === requestSeq && probe?.id === requestedProbeId) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const targetId = probe?.id ?? null;
		data = null;
		error = null;
		actionError = null;
		actionNotice = null;
		acceptBusy = false;
		runBusy = false;

		if (!targetId) {
			loading = false;
			return;
		}

		const controller = new AbortController();
		void fetchSecurity(targetId, controller.signal);
		return () => {
			requestSeq++;
			controller.abort();
		};
	});

	async function handleAcceptBaseline(): Promise<void> {
		const targetId = probe?.id;
		if (!targetId || !canManage || acceptBusy) return;
		acceptBusy = true;
		actionError = null;
		actionNotice = null;
		try {
			const updated = await acceptProbeSecurityBaseline(targetId);
			if (probe?.id !== targetId) return;
			data = updated;
			actionNotice = 'Accepted current posture as the new security baseline.';
			if (updated.snapshot) {
				onUpdated?.(targetId, {
					security_audit_mode: updated.security_audit_mode,
					security_grade: updated.snapshot.grade,
					security_score: updated.snapshot.score,
					security_drift_detected: updated.snapshot.drift_detected,
					security_audited_at: updated.snapshot.audited_at
				});
			}
		} catch (err) {
			if (probe?.id !== targetId) return;
			actionError = formatProbeApiError(err, 'Unable to accept security baseline.');
		} finally {
			if (probe?.id === targetId) {
				acceptBusy = false;
			}
		}
	}

	async function handleRunCheckNow(): Promise<void> {
		const targetId = probe?.id;
		if (!targetId || !canManage || runBusy) return;
		runBusy = true;
		actionError = null;
		actionNotice = null;
		try {
			const runRes = await runProbeNow(targetId);
			if (probe?.id !== targetId) return;
			onUpdated?.(targetId, {
				...runRes.probe
			});
			await fetchSecurity(targetId);
			if (probe?.id !== targetId) return;
			actionNotice = 'Completed probe check and refreshed security audit.';
		} catch (err) {
			if (probe?.id !== targetId) return;
			actionError = formatProbeApiError(err, 'Unable to run probe check.');
		} finally {
			if (probe?.id === targetId) {
				runBusy = false;
			}
		}
	}
</script>

<ModalShell
	open={Boolean(probe)}
	title={probe ? `Security Audit — ${probe.name}` : 'Security Audit'}
	titleId="probe-security-modal-title"
	descriptionText={probe ? `${probe.probeType.toUpperCase()} • ${probe.target}` : ''}
	size="2xl"
	busy={acceptBusy || runBusy}
	testId="probe-security-modal"
	{onClose}
>
	{#if probe}
		<Card.Content class="max-h-[75vh] space-y-4 overflow-y-auto px-5 py-4 text-xs">
			{#if actionNotice}
				<div
					role="status"
					class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-emerald-800 dark:text-emerald-200"
				>
					<CheckCircle2 class="size-4 shrink-0" aria-hidden="true" />
					<span>{actionNotice}</span>
				</div>
			{/if}

			{#if actionError}
				<div
					role="alert"
					class="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive"
				>
					<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
					<span>{actionError}</span>
				</div>
			{/if}

			{#if loading && !data}
				<div
					class="flex items-center justify-center py-12 text-muted-foreground"
					data-testid="probe-security-loading"
				>
					<Loader2 class="mr-2 size-4 animate-spin" aria-hidden="true" />
					<span>Loading security audit…</span>
				</div>
			{:else if error && !data}
				<div
					role="alert"
					data-testid="probe-security-error"
					class="flex flex-col items-start gap-3 rounded-md border border-destructive/30 bg-destructive/10 p-4 text-destructive"
				>
					<div class="flex items-center gap-2">
						<AlertCircle class="size-4 shrink-0" aria-hidden="true" />
						<span>{error}</span>
					</div>
					<Button
						type="button"
						variant="outline"
						size="sm"
						onclick={() => void fetchSecurity(probe.id)}
					>
						<RefreshCw class="size-3.5" aria-hidden="true" />
						<span>Retry</span>
					</Button>
				</div>
			{:else if data && (!data.audited || !data.snapshot)}
				<div
					class="rounded-md border border-border bg-muted/20 p-6 text-center"
					data-testid="probe-security-unaudited"
				>
					<ShieldCheck class="mx-auto mb-2.5 size-6 text-muted-foreground" aria-hidden="true" />
					<p class="text-sm font-medium text-foreground">No security audit recorded yet</p>
					{#if currentMode === 'off'}
						<p class="mt-1 text-xs text-muted-foreground">
							Security auditing is currently turned off for this probe. Edit the probe and enable
							<span class="font-medium text-foreground">Passive</span> or
							<span class="font-medium text-foreground">Full</span> mode to inspect TLS posture and security headers.
						</p>
					{:else}
						<p class="mt-1 text-xs text-muted-foreground">
							Mode is set to <span class="font-medium text-foreground">{formatSecurityAuditMode(currentMode)}</span>.
							Waiting for the first completed probe check to generate a security snapshot.
						</p>
						{#if canManage}
							<div class="mt-4">
								<Button
									type="button"
									size="sm"
									disabled={runBusy}
									data-testid="security-run-check-now"
									onclick={() => void handleRunCheckNow()}
								>
									{#if runBusy}
										<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
									{:else}
										<Zap class="size-3.5" aria-hidden="true" />
									{/if}
									<span>{runBusy ? 'Running check…' : 'Run Check Now'}</span>
								</Button>
							</div>
						{/if}
					{/if}
				</div>
			{:else if data?.snapshot}
				{@const snap = data.snapshot}

				<!-- Summary Header -->
				<div
					class="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-muted/20 p-3.5"
					data-testid="probe-security-summary"
				>
					<div class="flex items-center gap-3">
						<span
							data-testid="probe-security-grade"
							class="inline-flex size-11 items-center justify-center rounded-md border font-mono text-xl font-bold {gradeBadgeClass(snap.grade)}"
						>
							{snap.grade}
						</span>
						<div class="space-y-0.5">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-mono text-base font-semibold tabular-nums text-foreground">
									{snap.score}/100
								</span>
								<Badge variant="outline" class="text-[11px]">
									{formatSecurityAuditMode(currentMode)}
								</Badge>
								{#if snap.drift_detected}
									<Badge
										variant="outline"
										class="border-amber-500/40 bg-amber-500/15 text-[11px] text-amber-800 dark:text-amber-300"
									>
										Drift detected
									</Badge>
								{/if}
							</div>
							<p class="font-mono text-[11px] tabular-nums text-muted-foreground">
								Audited {formatAbsoluteTime(snap.audited_at) ?? snap.audited_at}
							</p>
						</div>
					</div>
					<div class="text-right font-mono text-[11px] text-muted-foreground">
						<span>Baseline</span>
						<div class="truncate text-foreground" title={snap.baseline_hash || undefined}>
							{snap.baseline_hash ? snap.baseline_hash.slice(0, 12) : '—'}
						</div>
					</div>
				</div>

				<!-- Drift Banner -->
				{#if snap.drift_detected}
					<div
						role="alert"
						data-testid="security-drift-banner"
						class="space-y-2.5 rounded-md border border-amber-500/40 bg-amber-500/10 p-3.5 text-amber-900 dark:text-amber-200"
					>
						<div class="flex flex-wrap items-start justify-between gap-2">
							<div class="flex items-start gap-2">
								<AlertTriangle class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
								<div>
									<p class="font-semibold">Security posture regression detected</p>
									<p class="text-[11px]">
										One or more TLS or security header checks regressed compared to the accepted baseline.
									</p>
								</div>
							</div>
							{#if canManage}
								<Button
									type="button"
									size="sm"
									variant="outline"
									disabled={acceptBusy}
									data-testid="accept-security-baseline-btn"
									class="h-7 border-amber-500/50 bg-background text-xs text-foreground hover:bg-muted"
									onclick={() => void handleAcceptBaseline()}
								>
									{#if acceptBusy}
										<Loader2 class="size-3 animate-spin" aria-hidden="true" />
									{/if}
									<span>{acceptBusy ? 'Accepting…' : 'Accept as Baseline'}</span>
								</Button>
							{/if}
						</div>

						{#if snap.drift_summary.length > 0}
							<ul class="space-y-1 border-t border-amber-500/25 pt-2 text-[11px]">
								{#each snap.drift_summary as entry (entry.field)}
									<li class="flex flex-wrap items-center gap-2">
										<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase {severityBadgeClass(entry.severity)}">
											{entry.severity}
										</Badge>
										<span class="font-mono font-medium">{entry.field}:</span>
										<span class="font-mono">{entry.previous} → {entry.current}</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}

				<!-- TLS & Certificate Section -->
				{#if snap.tls_summary.applicable}
					{@const tls = snap.tls_summary}
					<div class="space-y-2.5 rounded-md border border-border p-3.5" data-testid="probe-security-tls">
						<h3 class="font-semibold text-foreground">TLS &amp; Certificate</h3>
						<dl class="grid grid-cols-1 gap-x-4 gap-y-2.5 sm:grid-cols-2">
							<div>
								<dt class="text-[11px] text-muted-foreground">Negotiated TLS</dt>
								<dd class="mt-0.5 font-mono text-foreground">{tls.negotiated_version || '—'}</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Cipher Suite</dt>
								<dd class="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-foreground">
									<span class="break-all">{tls.cipher_suite || '—'}</span>
									{#if tls.weak_cipher}
										<Badge variant="outline" class="border-amber-500/40 bg-amber-500/15 px-1.5 py-0 text-[10px] text-amber-800 dark:text-amber-300">
											Weak
										</Badge>
									{/if}
								</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Legacy TLS 1.0 / 1.1</dt>
								<dd class="mt-0.5">
									{#if tls.legacy_tls_accepted}
										<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-destructive">
											Accepted — {tls.legacy_tls_version || 'Legacy TLS'}
										</Badge>
									{:else if tls.legacy_tls_checked}
										<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
											Checked &amp; Disabled
										</Badge>
									{:else}
										<span class="text-muted-foreground">Not checked (Passive)</span>
									{/if}
								</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Verification &amp; Chain</dt>
								<dd class="mt-0.5 flex flex-wrap items-center gap-1.5">
									{#if tls.verification_skipped}
										<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300">
											Skipped
										</Badge>
									{:else if tls.verified}
										<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
											Verified
										</Badge>
									{:else}
										<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-destructive">
											Failed
										</Badge>
									{/if}
									{#if !tls.chain_complete}
										<Badge variant="outline" class="border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300">
											Incomplete Chain
										</Badge>
									{/if}
								</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Subject CN</dt>
								<dd class="mt-0.5 truncate font-mono text-foreground" title={tls.subject_cn || undefined}>
									{tls.subject_cn || '—'}
								</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Issuer CN</dt>
								<dd class="mt-0.5 truncate font-mono text-foreground" title={tls.issuer_cn || undefined}>
									{tls.issuer_cn || '—'}
								</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Key / Signature</dt>
								<dd class="mt-0.5 font-mono text-foreground">
									{tls.key_algorithm || '—'}{#if tls.signature_algorithm} / {tls.signature_algorithm}{/if}
								</dd>
							</div>
							<div>
								<dt class="text-[11px] text-muted-foreground">Certificate Expiry</dt>
								<dd class="mt-0.5 font-mono tabular-nums text-foreground">
									{#if tls.not_after}
										{formatAbsoluteTime(tls.not_after) ?? tls.not_after}
										{#if tls.days_remaining !== undefined}
											<span class="ml-1 text-muted-foreground">({tls.days_remaining}d)</span>
										{/if}
									{:else}
										—
									{/if}
								</dd>
							</div>
						</dl>
					</div>
				{/if}

				<!-- Security Headers Section -->
				{#if snap.header_summary.applicable}
					<div class="space-y-2.5 rounded-md border border-border p-3.5" data-testid="probe-security-headers">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<h3 class="font-semibold text-foreground">Security Headers</h3>
							{#if snap.header_summary.https_upgraded !== null && snap.header_summary.https_upgraded !== undefined}
								{#if snap.header_summary.https_upgraded}
									<Badge variant="outline" class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
										HTTP → HTTPS: 301/308 Upgraded
									</Badge>
								{:else}
									<Badge variant="outline" class="border-destructive/30 bg-destructive/10 text-destructive">
										HTTP → HTTPS: No HTTPS Redirect
									</Badge>
								{/if}
							{/if}
						</div>

						<div class="overflow-x-auto rounded-md border border-border">
							<table class="w-full text-left text-xs">
								<thead class="border-b border-border bg-muted/30 text-[11px] text-muted-foreground">
									<tr>
										<th class="px-3 py-2 font-medium">Header</th>
										<th class="px-3 py-2 font-medium whitespace-nowrap">Status</th>
										<th class="px-3 py-2 font-medium">Observed Value / Note</th>
									</tr>
								</thead>
								<tbody class="divide-y divide-border/60">
									{#each snap.header_summary.checks as chk (chk.name)}
										<tr>
											<td class="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] font-medium text-foreground">
												{chk.name}
											</td>
											<td class="whitespace-nowrap px-3 py-1.5">
												<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase {headerStatusBadgeClass(chk.status)}">
													{chk.status}
												</Badge>
											</td>
											<td class="max-w-[320px] px-3 py-1.5">
												{#if chk.value}
													<div class="truncate font-mono text-[11px] text-foreground" title={chk.value}>
														{chk.value}
													</div>
												{/if}
												{#if chk.note}
													<div class="text-[11px] text-muted-foreground">{chk.note}</div>
												{:else if !chk.value}
													<span class="text-muted-foreground">—</span>
												{/if}
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					</div>
				{/if}

				<!-- Findings & Remediation Section -->
				<div class="space-y-2.5 rounded-md border border-border p-3.5" data-testid="probe-security-findings">
					<h3 class="font-semibold text-foreground">Findings &amp; Remediation</h3>
					{#if snap.findings.length === 0}
						<div class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-emerald-800 dark:text-emerald-200">
							<CheckCircle2 class="size-4 shrink-0" aria-hidden="true" />
							<span>No security findings detected.</span>
						</div>
					{:else}
						<div class="space-y-2.5">
							{#each snap.findings as finding (finding.code)}
								<div class="space-y-1.5 rounded-md border border-border bg-muted/15 p-3">
									<div class="flex flex-wrap items-center justify-between gap-2">
										<div class="flex flex-wrap items-center gap-2">
											<Badge variant="outline" class="px-1.5 py-0 text-[10px] uppercase {severityBadgeClass(finding.severity)}">
												{finding.severity}
											</Badge>
											<span class="font-medium text-foreground">{finding.title}</span>
										</div>
										<span class="font-mono text-[10px] text-muted-foreground">{finding.code}</span>
									</div>
									<p class="text-[11px] text-muted-foreground">{finding.detail}</p>
									{#if finding.remediation}
										<div class="rounded border border-border/70 bg-background px-2.5 py-1.5 font-mono text-[11px] text-foreground">
											{finding.remediation}
										</div>
									{/if}
								</div>
							{/each}
						</div>
					{/if}
				</div>
			{/if}
		</Card.Content>
		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
			<Button type="button" variant="outline" size="sm" disabled={acceptBusy || runBusy} onclick={onClose}>
				<X class="size-3.5" aria-hidden="true" />
				<span>Close</span>
			</Button>
			{#if canManage && currentMode !== 'off' && data?.audited}
				<Button
					type="button"
					size="sm"
					disabled={runBusy || acceptBusy}
					data-testid="security-footer-run-check"
					onclick={() => void handleRunCheckNow()}
				>
					{#if runBusy}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{:else}
						<Zap class="size-3.5" aria-hidden="true" />
					{/if}
					<span>{runBusy ? 'Running…' : 'Run Check Now'}</span>
				</Button>
			{/if}
		</Card.Footer>
	{/if}
</ModalShell>
