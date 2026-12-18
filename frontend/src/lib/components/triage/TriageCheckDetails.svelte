<script lang="ts">
	import type { TriageCheckResult } from '$lib/triage/types';

	let { result }: { result: TriageCheckResult } = $props();

	type Rec = Record<string, unknown>;

	function obj(v: unknown): Rec | null {
		return v && typeof v === 'object' && !Array.isArray(v) ? (v as Rec) : null;
	}
	function num(v: unknown): number | null {
		return typeof v === 'number' && Number.isFinite(v) ? v : null;
	}
	function str(v: unknown): string {
		return typeof v === 'string' ? v : '';
	}
	function ipRows(v: unknown): Array<{ ip: string; count: number }> {
		if (!Array.isArray(v)) return [];
		return v
			.map((item) => obj(item))
			.filter((item): item is Rec => item !== null)
			.map((item) => ({ ip: str(item.ip), count: num(item.count) ?? 0 }))
			.filter((row) => row.ip !== '');
	}

	const details = $derived(obj(result.details) ?? {});
	const hasDetails = $derived(Object.keys(details).length > 0);
	const unsupported = $derived(details.supported === false);
	const restricted = $derived(result.status === 'restricted' || details.restricted === true);
	const rawJson = $derived.by(() => {
		try {
			return JSON.stringify(result.details ?? {}, null, 2);
		} catch {
			return String(result.details);
		}
	});

	const units = $derived.by(() => {
		const list = Array.isArray(details.units) ? details.units : [];
		return list.map((u) => {
			if (typeof u === 'string') return { unit: u, load: '', active: '', sub: '', description: '' };
			const o = obj(u) ?? {};
			return {
				unit: str(o.unit),
				load: str(o.load),
				active: str(o.active),
				sub: str(o.sub),
				description: str(o.description)
			};
		});
	});

	const authLog = $derived(obj(details.authLog) ?? {});
	const connections = $derived(obj(details.connections) ?? {});
	const fail2ban = $derived(obj(details.fail2ban) ?? {});
	const authIPs = $derived(ipRows(authLog.topSourceIPs));
	const connIPs = $derived(ipRows(connections.topRemoteIPs));

	const sampleLines = $derived(
		Array.isArray(details.sampleLines) ? details.sampleLines.filter((l): l is string => typeof l === 'string') : []
	);
</script>

<div class="mt-2 space-y-2 border-t border-border/70 pt-2" data-testid={`triage-details-${result.checkId}`}>
	{#if unsupported}
		<p class="text-[11px] text-muted-foreground" data-testid="triage-details-unsupported">
			Not supported on this host{str(details.reason) ? `: ${str(details.reason)}` : '.'}
		</p>
	{:else if restricted}
		<p class="text-[11px] text-muted-foreground" data-testid="triage-details-restricted">
			Data unavailable: the SSH monitoring user lacks read permission{str(details.source)
				? ` for ${str(details.source)}`
				: ''}. See the hint above for the least-privilege fix.
		</p>
	{:else if result.checkId === 'failed_services'}
		<div class="flex flex-wrap gap-3 text-[11px] text-muted-foreground" data-testid="triage-summary-failed-services">
			<span>Failed units: <strong class="tabular-nums text-foreground">{num(details.failedCount) ?? units.length}</strong></span>
			{#if details.truncated === true}<span>Output truncated</span>{/if}
		</div>
		{#if units.length === 0}
			<p class="text-[11px] text-muted-foreground" data-testid="triage-empty">No failed systemd units.</p>
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full text-left text-[11px]" data-testid="triage-table-failed-services">
					<thead class="text-[10px] uppercase tracking-wide text-muted-foreground">
						<tr>
							<th class="py-1 pr-3 font-medium">Unit</th>
							<th class="py-1 pr-3 font-medium">Load</th>
							<th class="py-1 pr-3 font-medium">Active</th>
							<th class="py-1 pr-3 font-medium">Sub</th>
							<th class="py-1 font-medium">Description</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-border/60">
						{#each units as u, i (`${u.unit}-${i}`)}
							<tr>
								<td class="py-1 pr-3 font-mono text-foreground">{u.unit}</td>
								<td class="py-1 pr-3">{u.load || '—'}</td>
								<td class="py-1 pr-3">{u.active || '—'}</td>
								<td class="py-1 pr-3">{u.sub || '—'}</td>
								<td class="py-1 text-muted-foreground">{u.description || '—'}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	{:else if result.checkId === 'bruteforce'}
		<dl class="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4" data-testid="triage-summary-bruteforce">
			<div><dt class="text-muted-foreground">Failed logins</dt><dd class="tabular-nums font-semibold text-foreground">{num(authLog.failedAttempts) ?? 0}</dd></div>
			<div><dt class="text-muted-foreground">Unique IPs</dt><dd class="tabular-nums font-semibold text-foreground">{num(authLog.uniqueIPs) ?? authIPs.length}</dd></div>
			<div><dt class="text-muted-foreground">SYN-RECV</dt><dd class="tabular-nums font-semibold text-foreground">{num(connections.synRecvCount) ?? 0}</dd></div>
			<div><dt class="text-muted-foreground">Max conns / IP</dt><dd class="tabular-nums font-semibold text-foreground">{num(connections.maxConnectionsPerIP) ?? 0}</dd></div>
		</dl>
		<p class="text-[10px] text-muted-foreground">
			Source: {str(authLog.source) || 'n/a'} · Window: {result.windowHours}h · fail2ban:
			{fail2ban.available === false ? 'not available' : `${num(fail2ban.currentlyBanned) ?? 0} banned`}
		</p>
		{#if authIPs.length === 0 && connIPs.length === 0}
			<p class="text-[11px] text-muted-foreground" data-testid="triage-empty">No brute-force or connection anomalies.</p>
		{:else}
			<div class="grid gap-3 sm:grid-cols-2">
				{#each [{ title: 'Failed login sources', rows: authIPs, col: 'Attempts', id: 'auth' }, { title: 'Top remote connections', rows: connIPs, col: 'Sockets', id: 'conn' }] as group (group.id)}
					{#if group.rows.length > 0}
						<table class="w-full text-left text-[11px]" data-testid={`triage-table-bruteforce-${group.id}`}>
							<caption class="pb-1 text-left text-[10px] uppercase tracking-wide text-muted-foreground">{group.title}</caption>
							<thead class="text-[10px] uppercase tracking-wide text-muted-foreground">
								<tr><th class="py-1 pr-3 font-medium">IP</th><th class="py-1 text-right font-medium">{group.col}</th></tr>
							</thead>
							<tbody class="divide-y divide-border/60">
								{#each group.rows as row (row.ip)}
									<tr><td class="py-1 pr-3 font-mono text-foreground">{row.ip}</td><td class="py-1 text-right tabular-nums">{row.count.toLocaleString('en-US')}</td></tr>
								{/each}
							</tbody>
						</table>
					{/if}
				{/each}
			</div>
		{/if}
	{:else if result.checkId === 'dmesg'}
		<div class="flex flex-wrap gap-3 text-[11px] text-muted-foreground" data-testid="triage-summary-dmesg">
			<span>Matched: <strong class="tabular-nums text-foreground">{num(details.matchedLines) ?? sampleLines.length}</strong></span>
			<span>Critical: <strong class="tabular-nums text-foreground">{num(details.criticalMatches) ?? 0}</strong></span>
			{#if str(details.source)}<span>Source: {str(details.source)}</span>{/if}
			{#if num(details.filteredOutOldCount)}<span>Older than window: {num(details.filteredOutOldCount)}</span>{/if}
			{#if details.truncated === true}<span>Output truncated</span>{/if}
		</div>
		{#if sampleLines.length === 0}
			<p class="text-[11px] text-muted-foreground" data-testid="triage-empty">No kernel errors in this window.</p>
		{:else}
			<ol class="max-h-48 space-y-0.5 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] leading-relaxed" data-testid="triage-list-dmesg">
				{#each sampleLines as line, i (i)}
					<li class="break-all whitespace-pre-wrap text-foreground">{line}</li>
				{/each}
			</ol>
		{/if}
	{/if}

	{#if hasDetails}
		<details class="text-[11px]" data-testid="triage-raw-json">
			<summary class="cursor-pointer select-none text-muted-foreground hover:text-foreground">Show raw JSON</summary>
			<pre class="mt-1 max-h-48 overflow-auto rounded bg-background/80 p-2 font-mono text-[11px] whitespace-pre-wrap text-foreground">{rawJson}</pre>
		</details>
	{/if}
</div>
