<script lang="ts">
	import { Loader2, ShieldAlert, X, Zap } from '@lucide/svelte';
	import type { EndpointProbe, ProbeResult, ProbeSLAResponse, ProbeSLAWindow } from '$lib/api/probes';
	import { formatProbeStatus } from '$lib/api/probes';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	let {
		probe,
		sla = null,
		loading = false,
		slaLoading = false,
		slaError = null,
		canManage = false,
		checking = false,
		onCheckNow,
		onClose
	}: {
		probe: EndpointProbe | null;
		sla?: ProbeSLAResponse | null;
		loading?: boolean;
		slaLoading?: boolean;
		slaError?: string | null;
		canManage?: boolean;
		checking?: boolean;
		onCheckNow?: (probe: EndpointProbe) => void;
		onClose: () => void;
	} = $props();

	const latestTlsResult = $derived<ProbeResult | null>(
		probe?.history.find((r) => r.tlsNotAfter !== null || r.tlsSubject !== '' || r.tlsIssuer !== '') ?? null
	);

	const isSsrfBlocked = $derived(probe?.lastErrorCode === 'ssrf_blocked');

	const slaWindows = $derived<Array<{ key: '24h' | '7d' | '30d'; label: string; data: ProbeSLAWindow }>>(
		sla
			? [
					{ key: '24h', label: '24h', data: sla.window_24h },
					{ key: '7d', label: '7d', data: sla.window_7d },
					{ key: '30d', label: '30d', data: sla.window_30d }
				]
			: []
	);

	function badgeClass(status: string, enabled = true): string {
		if (!enabled) {
			return 'border-slate-500/30 bg-slate-500/10 text-slate-600 dark:border-slate-400/30 dark:bg-slate-500/15 dark:text-slate-300';
		}
		switch (status) {
			case 'up':
				return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'degraded':
				return 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300';
			case 'down':
				return 'border-destructive/30 bg-destructive/10 text-destructive';
			default:
				return 'border-border bg-muted/40 text-muted-foreground';
		}
	}

	function slaToneClass(pct: number | null): string {
		if (pct === null) return 'text-muted-foreground';
		if (pct >= 99.9) return 'text-emerald-700 dark:text-emerald-400';
		if (pct >= 99.0) return 'text-amber-700 dark:text-amber-400';
		return 'text-destructive';
	}

	function formatSlaPct(pct: number | null): string {
		return pct === null ? '—' : `${pct.toFixed(2)}%`;
	}
</script>

<ModalShell
	open={Boolean(probe)}
	title={probe ? probe.name : 'Probe details'}
	titleId="probe-detail-modal-title"
	descriptionText={probe ? `${probe.probeType.toUpperCase()} • ${probe.target}` : ''}
	size="xl"
	{onClose}
>
	{#if probe}
		<Card.Content class="max-h-[75vh] space-y-4 overflow-y-auto px-5 py-4 text-xs">
			{#if isSsrfBlocked}
				<div
					role="alert"
					data-testid="probe-ssrf-notice"
					class="flex items-start gap-2.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-amber-900 dark:text-amber-200"
				>
					<ShieldAlert class="mt-0.5 size-4 shrink-0" aria-hidden="true" />
					<div class="space-y-1">
						<p class="font-medium">Blocked by anti-SSRF policy</p>
						<p class="text-[11px] leading-relaxed">
							Private or internal target addresses are blocked by default. To allow trusted LAN/RFC1918
							subnets selectively, configure <code class="font-mono font-semibold">SUAR_PROBE_ALLOWED_CIDRS</code>
							on the Suar backend. Loopback and cloud metadata addresses remain permanently blocked.
						</p>
					</div>
				</div>
			{/if}

			<div class="grid grid-cols-2 gap-3 rounded-md border border-border bg-muted/20 p-3 sm:grid-cols-4">
				<div>
					<p class="text-[11px] text-muted-foreground">Status</p>
					<Badge variant="outline" class="mt-1 {badgeClass(probe.lastStatus, probe.enabled)}">
						{probe.enabled ? formatProbeStatus(probe.lastStatus) : 'Paused'}
					</Badge>
				</div>
				<div>
					<p class="text-[11px] text-muted-foreground">Interval / Timeout</p>
					<p class="mt-1 font-mono font-medium tabular-nums text-foreground">
						{probe.intervalSec}s / {probe.timeoutMs}ms
					</p>
				</div>
				<div>
					<p class="text-[11px] text-muted-foreground">HTTP / TLS</p>
					<p class="mt-1 font-medium text-foreground">
						{#if probe.probeType === 'http' || probe.probeType === 'https'}
							{probe.httpMethod} {probe.expectedStatusMin}–{probe.expectedStatusMax}
						{:else if probe.probeType === 'tls'}
							TLS verify: {probe.tlsVerify ? 'On' : 'Off'}
						{:else}
							TCP connect
						{/if}
					</p>
				</div>
				<div>
					<p class="text-[11px] text-muted-foreground">SNI / Thresholds</p>
					<p class="mt-1 truncate font-medium text-foreground">
						{#if probe.probeType === 'http' || probe.probeType === 'https' || probe.probeType === 'tls'}
							{probe.sniServerName || 'default'} • {probe.tlsWarnDays}d / {probe.tlsCritDays}d
						{:else}
							—
						{/if}
					</p>
				</div>
			</div>

			<div class="space-y-2.5 rounded-md border border-border p-3" data-testid="probe-sla-breakdown">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h3 class="font-semibold text-foreground">Service SLA</h3>
						<p class="text-[11px] text-muted-foreground">
							Planned maintenance checks are excluded from SLA availability and latency.
						</p>
					</div>
					{#if slaLoading}
						<span class="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
							<Loader2 class="size-3 animate-spin" aria-hidden="true" />
							<span>Loading SLA…</span>
						</span>
					{/if}
				</div>

				{#if slaError}
					<div
						role="alert"
						class="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-[11px] text-destructive"
					>
						{slaError}
					</div>
				{:else if slaWindows.length > 0}
					<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
						{#each slaWindows as win (win.key)}
							<div
								class="rounded-md border border-border/80 bg-muted/20 px-3 py-2.5"
								data-testid={`probe-sla-window-${win.key}`}
							>
								<div class="flex items-baseline justify-between gap-2">
									<span class="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
										{win.label}
									</span>
									<span class="font-mono text-base font-semibold tabular-nums {slaToneClass(win.data.uptime_pct)}">
										{formatSlaPct(win.data.uptime_pct)}
									</span>
								</div>
								<dl class="mt-2 grid grid-cols-2 gap-x-2 gap-y-1 text-[11px]">
									<div class="flex items-center justify-between gap-1">
										<dt class="text-muted-foreground">Up</dt>
										<dd class="font-mono tabular-nums text-emerald-700 dark:text-emerald-300">{win.data.up_checks}</dd>
									</div>
									<div class="flex items-center justify-between gap-1">
										<dt class="text-muted-foreground">Degraded</dt>
										<dd class="font-mono tabular-nums text-amber-700 dark:text-amber-300">{win.data.degraded_checks}</dd>
									</div>
									<div class="flex items-center justify-between gap-1">
										<dt class="text-muted-foreground">Down</dt>
										<dd class="font-mono tabular-nums text-destructive">{win.data.down_checks}</dd>
									</div>
									<div class="flex items-center justify-between gap-1">
										<dt class="text-muted-foreground">Avg lat</dt>
										<dd class="font-mono tabular-nums text-foreground">
											{win.data.avg_latency_ms !== null ? `${win.data.avg_latency_ms}ms` : '—'}
										</dd>
									</div>
								</dl>
								<p class="mt-1.5 border-t border-border/60 pt-1 text-[10px] font-mono tabular-nums text-muted-foreground">
									{win.data.maintenance_checks} maintenance excluded
								</p>
							</div>
						{/each}
					</div>
				{:else if !slaLoading}
					<p class="text-[11px] text-muted-foreground">SLA metrics unavailable.</p>
				{/if}
			</div>

			{#if latestTlsResult}
				<div class="space-y-2 rounded-md border border-border p-3" data-testid="probe-tls-metadata">
					<h3 class="font-semibold text-foreground">TLS Certificate Metadata</h3>
					<dl class="grid grid-cols-1 gap-2 sm:grid-cols-2">
						<div>
							<dt class="text-[11px] text-muted-foreground">Subject</dt>
							<dd class="truncate font-mono text-foreground">{latestTlsResult.tlsSubject || '—'}</dd>
						</div>
						<div>
							<dt class="text-[11px] text-muted-foreground">Issuer</dt>
							<dd class="truncate font-mono text-foreground">{latestTlsResult.tlsIssuer || '—'}</dd>
						</div>
						<div>
							<dt class="text-[11px] text-muted-foreground">Valid from</dt>
							<dd class="font-mono tabular-nums text-foreground">
								{latestTlsResult.tlsNotBefore ? (formatAbsoluteTime(latestTlsResult.tlsNotBefore) ?? latestTlsResult.tlsNotBefore) : '—'}
							</dd>
						</div>
						<div>
							<dt class="text-[11px] text-muted-foreground">Valid until</dt>
							<dd class="font-mono tabular-nums text-foreground">
								{latestTlsResult.tlsNotAfter ? (formatAbsoluteTime(latestTlsResult.tlsNotAfter) ?? latestTlsResult.tlsNotAfter) : '—'}
								{#if latestTlsResult.tlsDaysRemaining !== null}
									<span class="ml-1 text-muted-foreground">({latestTlsResult.tlsDaysRemaining}d)</span>
								{/if}
							</dd>
						</div>
					</dl>
					{#if latestTlsResult.tlsSans.length > 0}
						<div>
							<p class="text-[11px] text-muted-foreground">SANs</p>
							<div class="mt-1 flex flex-wrap gap-1">
								{#each latestTlsResult.tlsSans as san (san)}
									<span class="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-foreground">
										{san}
									</span>
								{/each}
							</div>
						</div>
					{/if}
				</div>
			{/if}

			<div class="space-y-2">
				<div class="flex items-center justify-between">
					<h3 class="font-semibold text-foreground">Recent Check History</h3>
					{#if loading}
						<span class="text-[11px] text-muted-foreground">Refreshing…</span>
					{/if}
				</div>
				{#if probe.history.length === 0}
					<p class="rounded-md border border-border bg-muted/20 px-3 py-6 text-center text-muted-foreground">
						No check results recorded yet.
					</p>
				{:else}
					<div class="overflow-x-auto rounded-md border border-border">
						<table class="w-full text-left text-xs">
							<thead class="border-b border-border bg-muted/30 text-[11px] text-muted-foreground">
								<tr>
									<th class="px-3 py-2 font-medium">Checked</th>
									<th class="px-3 py-2 font-medium">Status</th>
									<th class="px-3 py-2 text-right font-medium">HTTP</th>
									<th class="px-3 py-2 text-right font-medium">Latency</th>
									<th class="px-3 py-2 font-medium">Details</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border/60">
								{#each probe.history as row (row.id)}
									<tr>
										<td class="whitespace-nowrap px-3 py-1.5 font-mono tabular-nums text-muted-foreground">
											{formatAbsoluteTime(row.checkedAt) ?? row.checkedAt}
										</td>
										<td class="px-3 py-1.5">
											<div class="inline-flex items-center gap-1.5">
												<Badge variant="outline" class={badgeClass(row.status)}>
													{formatProbeStatus(row.status)}
												</Badge>
												{#if row.inMaintenance}
													<Badge
														variant="outline"
														class="border-slate-500/30 bg-slate-500/10 px-1.5 py-0 text-[10px] text-slate-600 dark:text-slate-300"
													>
														Maint
													</Badge>
												{/if}
											</div>
										</td>
										<td class="px-3 py-1.5 text-right font-mono tabular-nums text-foreground">
											{row.httpStatus ?? '—'}
										</td>
										<td class="px-3 py-1.5 text-right font-mono tabular-nums text-foreground">
											{row.latencyMs}ms
										</td>
										<td class="max-w-[260px] truncate px-3 py-1.5 text-muted-foreground" title={row.errorMessage || row.errorCode || undefined}>
											{row.errorMessage || row.errorCode || 'OK'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			</div>
		</Card.Content>
		<Card.Footer class="flex justify-end gap-2 border-t border-border px-5 py-3">
			<Button type="button" variant="outline" size="sm" onclick={onClose}>
				<X class="size-3.5" aria-hidden="true" />
				<span>Close</span>
			</Button>
			{#if canManage && onCheckNow}
				<Button
					type="button"
					size="sm"
					disabled={checking}
					data-testid="probe-detail-check-now"
					onclick={() => onCheckNow(probe)}
				>
					{#if checking}
						<Loader2 class="size-3.5 animate-spin" aria-hidden="true" />
					{:else}
						<Zap class="size-3.5" aria-hidden="true" />
					{/if}
					<span>{checking ? 'Checking…' : 'Check now'}</span>
				</Button>
			{/if}
		</Card.Footer>
	{/if}
</ModalShell>
