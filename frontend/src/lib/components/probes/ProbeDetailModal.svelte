<script lang="ts">
	import { ShieldAlert, X } from '@lucide/svelte';
	import type { EndpointProbe, ProbeResult } from '$lib/api/probes';
	import { formatProbeStatus } from '$lib/api/probes';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import ModalShell from '$lib/components/ui/ModalShell.svelte';
	import { formatAbsoluteTime } from '$lib/fleet/format';

	let {
		probe,
		loading = false,
		onClose
	}: {
		probe: EndpointProbe | null;
		loading?: boolean;
		onClose: () => void;
	} = $props();

	const latestTlsResult = $derived<ProbeResult | null>(
		probe?.history.find((r) => r.tlsNotAfter !== null || r.tlsSubject !== '' || r.tlsIssuer !== '') ?? null
	);

	const isSsrfBlocked = $derived(probe?.lastErrorCode === 'ssrf_blocked');

	function badgeClass(status: string): string {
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
					<Badge variant="outline" class="mt-1 {badgeClass(probe.lastStatus)}">
						{formatProbeStatus(probe.lastStatus)}
					</Badge>
				</div>
				<div>
					<p class="text-[11px] text-muted-foreground">Interval / Timeout</p>
					<p class="mt-1 font-medium tabular-nums text-foreground">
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
							<dd class="tabular-nums text-foreground">
								{latestTlsResult.tlsNotBefore ? (formatAbsoluteTime(latestTlsResult.tlsNotBefore) ?? latestTlsResult.tlsNotBefore) : '—'}
							</dd>
						</div>
						<div>
							<dt class="text-[11px] text-muted-foreground">Valid until</dt>
							<dd class="tabular-nums text-foreground">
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
										<td class="whitespace-nowrap px-3 py-1.5 tabular-nums text-muted-foreground">
											{formatAbsoluteTime(row.checkedAt) ?? row.checkedAt}
										</td>
										<td class="px-3 py-1.5">
											<Badge variant="outline" class={badgeClass(row.status)}>
												{formatProbeStatus(row.status)}
											</Badge>
										</td>
										<td class="px-3 py-1.5 text-right tabular-nums text-foreground">
											{row.httpStatus ?? '—'}
										</td>
										<td class="px-3 py-1.5 text-right tabular-nums text-foreground">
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
		<Card.Footer class="justify-end border-t border-border px-5 py-3">
			<Button type="button" variant="outline" size="sm" onclick={onClose}>
				<X class="size-3.5" aria-hidden="true" />
				<span>Close</span>
			</Button>
		</Card.Footer>
	{/if}
</ModalShell>
